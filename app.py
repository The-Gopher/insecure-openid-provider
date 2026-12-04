"""Insecure OpenID Connect Identity Provider.

This server is intended for automated testing only.  It deliberately omits
all security measures (no password, trivially-guessable signing key, etc.)
so that test suites can authenticate without real credentials.

Usage::

    gunicorn app:app              # uses users.csv in the current directory
    USERS_CSV=my.csv gunicorn app:app
    ISSUER=https://auth.example gunicorn app:app
    SQLITE_DB=/tmp/oidc.db gunicorn app:app   # default /data/oidc.db
"""

import json
import logging
import os
import secrets
import time
import urllib.parse
from datetime import timedelta
from functools import lru_cache

from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import RSAKey
from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

from sqlite_store import AuthCodeStore, SQLiteDB, SQLiteSessionInterface

from users.base import UserSource
from users.composite_source import CompositeUserSource
from users.csv_source import CSVUserSource
from users.http_source import HTTPUserSource

app = Flask(__name__)
# Honor X-Forwarded-Proto/Host from a single upstream proxy that terminates TLS.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.secret_key = os.environ.get("SECRET_KEY", "insecure-testing-secret")
# Persistent login cookie survives browser restarts
app.permanent_session_lifetime = timedelta(days=30)
# Sessions and auth codes live in SQLite (SQLITE_DB); the cookie only holds an opaque id
_db = SQLiteDB()
app.session_interface = SQLiteSessionInterface(_db)

# Session key under which the currently-logged-in user's sub is stored
LOGIN_SESSION_KEY = "logged_in_sub"

# ---------------------------------------------------------------------------
# Stores (intentionally simple — this is a testing tool)
# ---------------------------------------------------------------------------
# authorization_code -> {sub, client_id, redirect_uri, nonce, scope, exp}
_auth_codes = AuthCodeStore(_db)
# Kept for backward-compatibility with test fixtures; access tokens are now self-contained JWTs
_access_tokens: dict = {}
# refresh_token -> {sub, client_id, scope}. Issued when the scope asks for
# offline_access; never expires, and is lost when the process restarts.
_refresh_tokens: dict = {}

# How many recently-selected users to show at the top of the login list
RECENT_USERS_LIMIT = 5
# How long (seconds) an authorization code stays valid
AUTH_CODE_TTL = 60
# How long (seconds) an access token stays valid
ACCESS_TOKEN_TTL = 3600
# How long (seconds) an id_token stays valid
ID_TOKEN_TTL = 3600


# ---------------------------------------------------------------------------
# RSA key pair — loaded from disk (persisted) or generated once per process
# ---------------------------------------------------------------------------

_SIGNING_KEY_FILE_DEFAULT = "/data/signing_key.json"


@lru_cache(maxsize=1)
def _signing_key() -> RSAKey:
    key_file = os.environ.get("SIGNING_KEY_FILE", _SIGNING_KEY_FILE_DEFAULT)

    if os.path.isfile(key_file):
        try:
            with open(key_file) as f:
                key_data = json.load(f)
            key = RSAKey.import_key(key_data)
            key.ensure_kid()
            return key
        except (json.JSONDecodeError, ValueError, KeyError, TypeError, OSError, JoseError) as exc:
            logging.warning(
                "Signing key at %s is invalid or unreadable (%s); generating a new one.",
                key_file,
                exc,
            )

    key = RSAKey.generate_key(2048)
    key.ensure_kid()

    try:
        dir_name = os.path.dirname(os.path.abspath(key_file))
        os.makedirs(dir_name, mode=0o700, exist_ok=True)
        with open(key_file, "w") as f:
            json.dump(key.as_dict(private=True), f)
        os.chmod(key_file, 0o600)
    except OSError as exc:
        logging.warning("Could not persist signing key to %s: %s", key_file, exc)

    return key


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_user_source() -> UserSource:
    csv_path = os.environ.get("USERS_CSV", "users.csv")
    csv_source = CSVUserSource(csv_path)
    api_url = os.environ.get("USERS_API_URL")
    if api_url:
        return CompositeUserSource(csv_source, HTTPUserSource(api_url))
    return csv_source


def _issuer() -> str:
    return os.environ.get("ISSUER", "http://localhost:5000")


def _now() -> int:
    return int(time.time())


def _purge_expired() -> None:
    _auth_codes.purge_expired(_now())


def _make_id_token(sub: str, client_id: str, nonce: str | None, extra_claims: dict | None = None) -> str:
    key = _signing_key()
    now = _now()
    payload = {
        "iss": _issuer(),
        "sub": sub,
        "aud": client_id,
        "iat": now,
        "exp": now + ID_TOKEN_TTL,
    }
    if nonce:
        payload["nonce"] = nonce
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode({"alg": "RS256", "kid": key.kid}, payload, key)


def _audience(requested: str | None) -> str | None:
    """The requested API audience, else DEFAULT_AUDIENCE (Auth0's tenant default)."""
    return requested or os.environ.get("DEFAULT_AUDIENCE") or None


def _make_access_token(sub: str, scope: str, audience: str | None = None) -> str:
    key = _signing_key()
    now = _now()
    payload = {
        "iss": _issuer(),
        "sub": sub,
        "iat": now,
        "exp": now + ACCESS_TOKEN_TTL,
        "scope": scope,
    }
    aud = _audience(audience)
    if aud:
        payload["aud"] = aud
    return jwt.encode({"alg": "RS256", "kid": key.kid}, payload, key)


def _jwks_for_key() -> dict:
    jwk = _signing_key().as_dict(private=False)
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    return jwk


def _is_allowed_redirect_uri(redirect_uri: str) -> bool:
    """Accept web redirects and native-app private-use schemes.

    Native apps (e.g. react-native-auth0 on Android) receive the code on a
    reverse-DNS custom scheme such as ``com.example.app.auth0://...``. RFC 8252
    section 7.1 requires such schemes to contain a period, which also keeps out
    ``javascript:``, ``data:`` and the like.
    """
    scheme = urllib.parse.urlsplit(redirect_uri).scheme.lower()
    return scheme in ("http", "https") or "." in scheme


def _issue_auth_code(
    sub: str, client_id: str, redirect_uri: str, state: str, nonce: str, scope: str, audience: str = ""
) -> str | None:
    """Mint a one-time code and return the relying-party redirect URL, or None if redirect_uri is invalid."""
    if not _is_allowed_redirect_uri(redirect_uri):
        return None

    _purge_expired()
    code = secrets.token_urlsafe(24)
    _auth_codes[code] = {
        "sub": sub,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "nonce": nonce or None,
        "scope": scope,
        "audience": audience or None,
        "exp": _now() + AUTH_CODE_TTL,
    }

    # Encode the query: `state` is opaque to us and often base64, so it can carry
    # '+', '/' and '='. Appended raw, a '+' reads back as a space on the client
    # and the relying party rejects the callback as a state mismatch.
    params = {"code": code}
    if state:
        params["state"] = state
    parts = urllib.parse.urlsplit(redirect_uri)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True) + list(params.items())
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))


# ---------------------------------------------------------------------------
# OpenID Connect discovery & JWKS
# ---------------------------------------------------------------------------

def external_url_for(endpoint: str) -> str:
    return url_for(endpoint, _external=True)

@app.route("/.well-known/openid-configuration", methods=["GET", "OPTIONS"])
def openid_configuration():
    if request.method == "GET":
        base = _issuer()
        response = jsonify(
            {
                "issuer": base,
                "authorization_endpoint":  external_url_for("authorize"),
                "token_endpoint": external_url_for("token"),
                "userinfo_endpoint": external_url_for("userinfo"),
                "jwks_uri": external_url_for("jwks"),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "scopes_supported": ["openid", "profile", "email", "offline_access"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
                "claims_supported": [
                    "sub",
                    "iss",
                    "aud",
                    "iat",
                    "exp",
                    "name",
                    "email",
                    "nonce",
                ],
            }
        )
    else:
        response = app.make_default_options_response()

    headers = response.headers

    headers["Access-Control-Allow-Origin"] = "*"
    headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
    headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"

    return response


@app.get("/.well-known/jwks.json")
def jwks():
    return jsonify({"keys": [_jwks_for_key()]})


# ---------------------------------------------------------------------------
# Authorize endpoint
# ---------------------------------------------------------------------------

@app.get("/authorize")
def authorize():
    response_type = request.args.get("response_type", "")
    if response_type != "code":
        return (
            jsonify({"error": "unsupported_response_type"}),
            400,
        )

    source = _get_user_source()

    # Single sign-on: if a user is already logged in and the request carries
    # a redirect_uri, skip the tile screen and issue a code immediately.
    logged_in_sub = session.get(LOGIN_SESSION_KEY)
    redirect_uri = request.args.get("redirect_uri", "")
    if logged_in_sub and redirect_uri:
        if source.get_user(logged_in_sub) is not None:
            location = _issue_auth_code(
                logged_in_sub,
                request.args.get("client_id", ""),
                redirect_uri,
                request.args.get("state", ""),
                request.args.get("nonce", ""),
                request.args.get("scope", "openid"),
                request.args.get("audience", ""),
            )
            if location is None:
                return jsonify({"error": "invalid_redirect_uri"}), 400
            return redirect(location)
        # Stale session — referenced user no longer exists
        session.pop(LOGIN_SESSION_KEY, None)

    all_users = source.get_users()

    # Pull recently-selected subs from the session and move them to the top
    recent_subs: list = session.get("recent_users", [])
    recent_map = {u.sub: u for u in all_users}
    recent_users = [recent_map[s] for s in recent_subs if s in recent_map]
    other_users = [u for u in all_users if u.sub not in set(recent_subs)]

    return render_template(
        "login.html",
        recent_users=recent_users,
        other_users=other_users,
        params=request.args.to_dict(),
    )


@app.post("/authorize")
def authorize_submit():
    sub = request.form.get("sub")
    client_id = request.form.get("client_id", "")
    redirect_uri = request.form.get("redirect_uri", "")
    state = request.form.get("state", "")
    nonce = request.form.get("nonce", "")
    scope = request.form.get("scope", "openid")

    if not sub:
        return jsonify({"error": "missing sub"}), 400

    source = _get_user_source()
    user = source.get_user(sub)
    if user is None:
        return jsonify({"error": "unknown user"}), 400

    if not redirect_uri:
        return jsonify({"error": "missing redirect_uri"}), 400

    # Record selection in the session for the "recently used" list
    recent: list = session.get("recent_users", [])
    if sub in recent:
        recent.remove(sub)
    recent.insert(0, sub)
    session["recent_users"] = recent[:RECENT_USERS_LIMIT]

    # Establish a persistent login so future visits skip the tile screen
    session.permanent = True
    session[LOGIN_SESSION_KEY] = sub

    location = _issue_auth_code(
        sub, client_id, redirect_uri, state, nonce, scope, request.form.get("audience", "")
    )
    if location is None:
        return jsonify({"error": "invalid_redirect_uri"}), 400
    return redirect(location)


# ---------------------------------------------------------------------------
# Token endpoint
# ---------------------------------------------------------------------------


@app.route("/oauth/token", methods=["GET", "POST", "OPTIONS"])
def token():
    _purge_expired()

    if request.method == "POST":
        # Browser clients post a form; Auth0's native SDKs post JSON.
        params = request.get_json(silent=True) if request.is_json else None
        if not isinstance(params, dict):
            params = request.form

        grant_type = params.get("grant_type", "")
        if grant_type == "refresh_token":
            return _cors_token_response(_refresh_token_grant(params))
        if grant_type != "authorization_code":
            return jsonify({"error": "unsupported_grant_type"}), 400

        code = params.get("code", "")
        redirect_uri = params.get("redirect_uri", "")

        code_data = _auth_codes.pop(code, None)
        if code_data is None:
            return jsonify({"error": "invalid_grant"}), 400

        if code_data["exp"] < _now():
            return (
                jsonify(
                    {"error": "invalid_grant", "error_description": "code expired"}
                ),
                400,
            )

        if redirect_uri and code_data["redirect_uri"] != redirect_uri:
            return (
                jsonify(
                    {
                        "error": "invalid_grant",
                        "error_description": "redirect_uri mismatch",
                    }
                ),
                400,
            )

        sub = code_data["sub"]
        scope = code_data["scope"]

        source = _get_user_source()
        user = source.get_user(sub)
        extra = user.claims() if user else {}
        extra.pop("sub", None)

        id_token = _make_id_token(
            sub, code_data["client_id"], code_data["nonce"], extra
        )
        access_token = _make_access_token(sub, scope, code_data.get("audience"))

        body = {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL,
            "id_token": id_token,
            "scope": scope,
        }
        if "offline_access" in scope.split():
            refresh_token = secrets.token_urlsafe(32)
            _refresh_tokens[refresh_token] = {
                "sub": sub,
                "client_id": code_data["client_id"],
                "scope": scope,
                "audience": code_data.get("audience"),
            }
            body["refresh_token"] = refresh_token
        response = jsonify(body)
    else:
        response = app.make_default_options_response()

    return _cors_token_response(response)


def _refresh_token_grant(params):
    """Exchange a refresh token for fresh access and id tokens.

    Like Auth0 without rotation, the response carries no new refresh token: the
    client keeps using the one it has.
    """
    token_data = _refresh_tokens.get(params.get("refresh_token", ""))
    if token_data is None:
        return jsonify({"error": "invalid_grant"}), 400

    sub = token_data["sub"]
    scope = token_data["scope"]
    user = _get_user_source().get_user(sub)
    if user is None:
        return jsonify({"error": "invalid_grant", "error_description": "unknown user"}), 400
    extra = user.claims()
    extra.pop("sub", None)

    return jsonify(
        {
            "access_token": _make_access_token(sub, scope, token_data.get("audience")),
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL,
            "id_token": _make_id_token(sub, token_data["client_id"], None, extra),
            "scope": scope,
        }
    )


def _cors_token_response(response):
    response = app.make_response(response)
    # Allow CORS preflight requests to the token endpoint, which is commonly used in testing scenarios.
    headers = response.headers

    headers["Access-Control-Allow-Origin"] = request.headers.get("Origin", "*")
    headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
    headers["Access-Control-Allow-Credentials"] = "true"
    headers["Access-Control-Allow-Headers"] = (
        "Content-Type, Authorization, auth0-client"
    )
    headers["Vary"] = "Origin"

    return response

# ---------------------------------------------------------------------------
# UserInfo endpoint
# ---------------------------------------------------------------------------

@app.get("/userinfo")
@app.post("/userinfo")
def userinfo():
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        bearer = auth_header[7:].strip()
    else:
        bearer = request.form.get("access_token", "") or request.args.get("access_token", "")

    if not bearer:
        return jsonify({"error": "unauthorized"}), 401

    try:
        key = _signing_key()
        token_obj = jwt.decode(bearer, key)
        claims = token_obj.claims
        if claims.get("exp", 0) < _now():
            return jsonify({"error": "invalid_token"}), 401
        sub = claims["sub"]
    except (JoseError, KeyError, ValueError) as exc:
        logging.debug("Access token validation failed: %s: %s", type(exc).__name__, exc)
        return jsonify({"error": "invalid_token"}), 401

    source = _get_user_source()
    user = source.get_user(sub)
    if user is None:
        return jsonify({"error": "unknown_user"}), 404

    return jsonify(user.claims())


# ---------------------------------------------------------------------------
# Home page
# ---------------------------------------------------------------------------

@app.get("/")
def home():
    from_url = request.args.get("from_url")
    sub = session.get(LOGIN_SESSION_KEY)
    current_user = _get_user_source().get_user(sub) if sub else None
    return render_template("home.html", from_url=from_url, current_user=current_user)


# ---------------------------------------------------------------------------
# Logout
# ---------------------------------------------------------------------------

@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.pop(LOGIN_SESSION_KEY, None)
    return redirect(url_for("home"))


@app.get("/v2/logout")
def auth0_logout():
    """Auth0's logout path, which its SDKs call with a returnTo URL.

    Native apps wait for the browser to land on returnTo (their custom-scheme
    callback); without this route the request fell through to the catch-all and
    stopped on the home page, so the app's logout never resolved.
    """
    session.pop(LOGIN_SESSION_KEY, None)
    return_to = request.args.get("returnTo", "")
    if return_to and _is_allowed_redirect_uri(return_to):
        return redirect(return_to)
    return redirect(url_for("home"))


# ---------------------------------------------------------------------------
# Catch-all — redirect unknown paths to home with the original URL
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def not_found(exc):
    original = request.url
    return redirect(url_for("home", from_url=original))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    port = int(os.environ.get("FLASK_PORT", 6000))
    app.run(debug=debug, port=port)