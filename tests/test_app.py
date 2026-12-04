"""Integration tests for the OpenID Connect provider Flask application."""

import base64
import json
import os
import urllib.parse

import pytest
from joserfc import jwt as jose_jwt
from joserfc.jwk import RSAKey

import app as oidc_app
from sqlite_store import AuthCodeStore, SQLiteDB, SQLiteSessionInterface


def _decode_jwt_payload(token: str) -> dict:
    """Decode JWT payload without signature verification (for assertion helpers)."""
    payload_b64 = token.split(".")[1]
    payload_b64 += "=" * (4 - len(payload_b64) % 4)
    return json.loads(base64.urlsafe_b64decode(payload_b64))


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def application(tmp_path):
    """Return a configured Flask test application with a minimal user CSV."""
    csv_file = tmp_path / "users.csv"
    csv_file.write_text("sub,name,email\nalice,Alice Smith,alice@example.com\nbob,Bob Jones,bob@example.com\n")
    oidc_app.app.config["TESTING"] = True
    oidc_app.app.config["SECRET_KEY"] = "test-secret"
    db = SQLiteDB(str(tmp_path / "oidc.db"))
    oidc_app.app.session_interface = SQLiteSessionInterface(db)
    oidc_app._auth_codes = AuthCodeStore(db)
    oidc_app._access_tokens.clear()
    oidc_app._refresh_tokens.clear()
    oidc_app.app.config["ENV_USERS_CSV"] = str(csv_file)

    import os
    old = os.environ.get("USERS_CSV")
    os.environ["USERS_CSV"] = str(csv_file)
    yield oidc_app.app
    if old is None:
        os.environ.pop("USERS_CSV", None)
    else:
        os.environ["USERS_CSV"] = old


@pytest.fixture()
def client(application):
    return application.test_client()


_AUTHORIZE_PARAMS = {
    "response_type": "code",
    "client_id": "test-client",
    "redirect_uri": "http://localhost:9999/callback",
    "scope": "openid profile email",
    "state": "mystate",
    "nonce": "mynonce",
}


def _authorize_url(extra=None):
    params = {**_AUTHORIZE_PARAMS, **(extra or {})}
    return "/authorize?" + urllib.parse.urlencode(params)


# Base64 state, as auth0-spa-js sends it, plus characters that need escaping.
_RESERVED_STATE = "ZGFsdHd5+VmRvXw/a==&x y"


def _do_login(client, sub="alice", state=None):
    """Complete the authorize flow for *sub* and return (code, state)."""
    data = {**_AUTHORIZE_PARAMS, "sub": sub}
    if state is not None:
        data["state"] = state
    resp = client.post(
        "/authorize",
        data=data,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    location = resp.headers["Location"]
    parsed = urllib.parse.urlparse(location)
    qs = urllib.parse.parse_qs(parsed.query)
    return qs["code"][0], qs.get("state", [None])[0]


# ---------------------------------------------------------------------------
# Discovery endpoint
# ---------------------------------------------------------------------------

class TestDiscovery:
    def test_returns_200(self, client):
        resp = client.get("/.well-known/openid-configuration")
        assert resp.status_code == 200

    def test_contains_required_keys(self, client):
        data = client.get("/.well-known/openid-configuration").get_json()
        for key in ("issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
            assert key in data, f"missing key: {key}"

    def test_code_response_type_supported(self, client):
        data = client.get("/.well-known/openid-configuration").get_json()
        assert "code" in data["response_types_supported"]


# ---------------------------------------------------------------------------
# JWKS endpoint
# ---------------------------------------------------------------------------

class TestJWKS:
    def test_returns_200(self, client):
        resp = client.get("/.well-known/jwks.json")
        assert resp.status_code == 200

    def test_has_rsa_key(self, client):
        data = client.get("/.well-known/jwks.json").get_json()
        assert len(data["keys"]) == 1
        key = data["keys"][0]
        assert key["kty"] == "RSA"
        assert key["alg"] == "RS256"
        assert "n" in key and "e" in key


# ---------------------------------------------------------------------------
# Authorize endpoint — GET (login page)
# ---------------------------------------------------------------------------

class TestAuthorizeGet:
    def test_returns_login_page(self, client):
        resp = client.get(_authorize_url())
        assert resp.status_code == 200
        assert b"Alice Smith" in resp.data
        assert b"Bob Jones" in resp.data

    def test_rejects_unsupported_response_type(self, client):
        resp = client.get(_authorize_url({"response_type": "token"}))
        assert resp.status_code == 400

    def test_user_buttons_have_data_testid(self, client):
        resp = client.get(_authorize_url())
        html = resp.data.decode()
        assert 'data-testid="user-alice"' in html
        assert 'data-testid="user-bob"' in html

    def test_recent_users_section_shown_after_login(self, client):
        # First login as alice to create a recent entry; log out so SSO
        # doesn't auto-redirect past the tile screen we want to inspect.
        _do_login(client, "alice")
        client.post("/logout")
        resp = client.get(_authorize_url())
        html = resp.data.decode()
        assert 'data-testid="recent-users"' in html

    def test_alice_appears_in_recent_after_login(self, client):
        _do_login(client, "alice")
        client.post("/logout")
        resp = client.get(_authorize_url())
        html = resp.data.decode()
        # recent-users section must contain alice's button
        recent_section_start = html.find('data-testid="recent-users"')
        all_section_start = html.find('data-testid="all-users"')
        recent_section = html[recent_section_start:all_section_start] if all_section_start > recent_section_start else html[recent_section_start:]
        assert 'data-testid="user-alice"' in recent_section


# ---------------------------------------------------------------------------
# Authorize endpoint — POST (user selection)
# ---------------------------------------------------------------------------

class TestAuthorizePost:
    def test_redirects_with_code_and_state(self, client):
        code, state = _do_login(client, "alice")
        assert code
        assert state == "mystate"

    def test_state_with_reserved_characters_round_trips(self, client):
        _, state = _do_login(client, "alice", state=_RESERVED_STATE)
        assert state == _RESERVED_STATE

    def test_redirect_uri_with_query_keeps_it(self, client):
        resp = client.post(
            "/authorize",
            data={**_AUTHORIZE_PARAMS, "sub": "alice", "redirect_uri": "http://localhost:9999/callback?x=1"},
            follow_redirects=False,
        )
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(resp.headers["Location"]).query)
        assert qs["x"] == ["1"]
        assert qs["state"] == ["mystate"]

    def test_redirect_uri_with_fragment_puts_code_in_query(self, client):
        resp = client.post(
            "/authorize",
            data={**_AUTHORIZE_PARAMS, "sub": "alice", "redirect_uri": "http://localhost:9999/callback#frag"},
            follow_redirects=False,
        )
        parsed = urllib.parse.urlparse(resp.headers["Location"])
        assert parsed.fragment == "frag"
        qs = urllib.parse.parse_qs(parsed.query)
        assert qs["code"]
        assert qs["state"] == ["mystate"]

    def test_missing_sub_returns_400(self, client):
        resp = client.post("/authorize", data={**_AUTHORIZE_PARAMS})
        assert resp.status_code == 400

    def test_unknown_user_returns_400(self, client):
        resp = client.post("/authorize", data={**_AUTHORIZE_PARAMS, "sub": "nobody"})
        assert resp.status_code == 400

    def test_missing_redirect_uri_returns_400(self, client):
        params = {k: v for k, v in _AUTHORIZE_PARAMS.items() if k != "redirect_uri"}
        resp = client.post("/authorize", data={**params, "sub": "alice"})
        assert resp.status_code == 400


# ---------------------------------------------------------------------------
# Token endpoint
# ---------------------------------------------------------------------------

class TestToken:
    def test_returns_tokens(self, client):
        code, _ = _do_login(client, "alice")
        resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
                "client_id": _AUTHORIZE_PARAMS["client_id"],
            },
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert "access_token" in data
        assert "id_token" in data
        assert data["token_type"] == "Bearer"

    def test_id_token_contains_sub(self, client):
        code, _ = _do_login(client, "alice")
        resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
                "client_id": _AUTHORIZE_PARAMS["client_id"],
            },
        )
        id_token = resp.get_json()["id_token"]
        payload = _decode_jwt_payload(id_token)
        assert payload["sub"] == "alice"

    def test_id_token_contains_nonce(self, client):
        code, _ = _do_login(client, "alice")
        resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
                "client_id": _AUTHORIZE_PARAMS["client_id"],
            },
        )
        payload = _decode_jwt_payload(resp.get_json()["id_token"])
        assert payload.get("nonce") == "mynonce"

    def test_invalid_code_returns_400(self, client):
        resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": "invalid-code",
                "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
            },
        )
        assert resp.status_code == 400

    def test_code_can_only_be_used_once(self, client):
        code, _ = _do_login(client, "alice")
        token_params = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
        }
        client.post("/oauth/token", data=token_params)
        resp2 = client.post("/oauth/token", data=token_params)
        assert resp2.status_code == 400

    def test_unsupported_grant_type(self, client):
        resp = client.post("/oauth/token", data={"grant_type": "client_credentials"})
        assert resp.status_code == 400

    def test_id_token_verifiable_with_jwks(self, client):
        code, _ = _do_login(client, "alice")
        resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
                "client_id": _AUTHORIZE_PARAMS["client_id"],
            },
        )
        id_token = resp.get_json()["id_token"]

        jwks_data = client.get("/.well-known/jwks.json").get_json()
        pub_key = RSAKey.import_key(jwks_data["keys"][0])
        token = jose_jwt.decode(id_token, pub_key)
        assert token.claims["sub"] == "alice"

    def test_access_token_is_rs256_jwt(self, client):
        code, _ = _do_login(client, "alice")
        resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
                "client_id": _AUTHORIZE_PARAMS["client_id"],
            },
        )
        access_token = resp.get_json()["access_token"]

        # Must be a three-part JWT
        assert access_token.count(".") == 2

        # Header must declare RS256
        header_b64 = access_token.split(".")[0]
        header_b64 += "=" * (4 - len(header_b64) % 4)
        header = json.loads(base64.urlsafe_b64decode(header_b64))
        assert header["alg"] == "RS256"

        # Signature must be verifiable with the public key from JWKS
        jwks_data = client.get("/.well-known/jwks.json").get_json()
        pub_key = RSAKey.import_key(jwks_data["keys"][0])
        token = jose_jwt.decode(access_token, pub_key)
        assert token.claims["sub"] == "alice"
        assert "scope" in token.claims


# ---------------------------------------------------------------------------
# Native apps (Auth0 SDKs): custom-scheme redirects, JSON token requests,
# refresh tokens and /v2/logout
# ---------------------------------------------------------------------------

# What react-native-auth0 sends on Android: <applicationId>.auth0://<domain>/android/<applicationId>/callback
_NATIVE_REDIRECT_URI = "com.example.app.auth0://oidc.example/android/com.example.app/callback"


def _native_login(client, scope="openid profile email offline_access"):
    resp = client.post(
        "/authorize",
        data={**_AUTHORIZE_PARAMS, "sub": "alice", "redirect_uri": _NATIVE_REDIRECT_URI, "scope": scope},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(resp.headers["Location"]).query)
    return qs["code"][0]


def _native_token(client, code):
    """Exchange *code* the way the Auth0 Android SDK does: a JSON body with a PKCE verifier."""
    return client.post(
        "/oauth/token",
        json={
            "grant_type": "authorization_code",
            "client_id": _AUTHORIZE_PARAMS["client_id"],
            "code": code,
            "code_verifier": "ignored-by-this-provider",
            "redirect_uri": _NATIVE_REDIRECT_URI,
        },
    )


class TestNativeAppRedirect:
    def test_custom_scheme_redirect_receives_code_and_state(self, client):
        resp = client.post(
            "/authorize",
            data={**_AUTHORIZE_PARAMS, "sub": "alice", "redirect_uri": _NATIVE_REDIRECT_URI},
            follow_redirects=False,
        )
        assert resp.status_code == 302
        location = urllib.parse.urlsplit(resp.headers["Location"])
        assert f"{location.scheme}://{location.netloc}{location.path}" == _NATIVE_REDIRECT_URI
        qs = urllib.parse.parse_qs(location.query)
        assert qs["code"]
        assert qs["state"] == ["mystate"]

    def test_sso_redirects_to_custom_scheme(self, client):
        _do_login(client, "alice")
        resp = client.get(_authorize_url({"redirect_uri": _NATIVE_REDIRECT_URI}), follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["Location"].startswith(_NATIVE_REDIRECT_URI + "?")

    @pytest.mark.parametrize(
        "redirect_uri",
        ["javascript:alert(1)", "data:text/html,hi", "myapp://callback", "file:///etc/passwd"],
    )
    def test_rejects_schemes_that_are_neither_web_nor_reverse_dns(self, client, redirect_uri):
        resp = client.post(
            "/authorize",
            data={**_AUTHORIZE_PARAMS, "sub": "alice", "redirect_uri": redirect_uri},
            follow_redirects=False,
        )
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "invalid_redirect_uri"


class TestTokenJsonBody:
    def test_json_code_exchange_returns_tokens(self, client):
        resp = _native_token(client, _native_login(client))
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["token_type"] == "Bearer"
        payload = _decode_jwt_payload(data["id_token"])
        assert payload["sub"] == "alice"
        assert payload["aud"] == _AUTHORIZE_PARAMS["client_id"]
        assert payload["nonce"] == "mynonce"

    def test_json_redirect_uri_mismatch_returns_400(self, client):
        code = _native_login(client)
        resp = client.post(
            "/oauth/token",
            json={"grant_type": "authorization_code", "code": code, "redirect_uri": "com.other.app://cb"},
        )
        assert resp.status_code == 400

    def test_json_unsupported_grant_type(self, client):
        resp = client.post("/oauth/token", json={"grant_type": "client_credentials"})
        assert resp.status_code == 400


class TestRefreshToken:
    def test_offline_access_issues_refresh_token(self, client):
        data = _native_token(client, _native_login(client)).get_json()
        assert data["refresh_token"]

    def test_no_refresh_token_without_offline_access(self, client):
        data = _native_token(client, _native_login(client, scope="openid profile email")).get_json()
        assert "refresh_token" not in data

    def test_refresh_returns_new_tokens_for_same_user(self, client):
        refresh_token = _native_token(client, _native_login(client)).get_json()["refresh_token"]
        resp = client.post(
            "/oauth/token",
            json={"grant_type": "refresh_token", "client_id": "test-client", "refresh_token": refresh_token},
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert "refresh_token" not in data
        id_claims = _decode_jwt_payload(data["id_token"])
        assert id_claims["sub"] == "alice"
        assert id_claims["aud"] == "test-client"
        assert id_claims["email"] == "alice@example.com"
        assert _decode_jwt_payload(data["access_token"])["sub"] == "alice"

    def test_refresh_token_is_reusable(self, client):
        refresh_token = _native_token(client, _native_login(client)).get_json()["refresh_token"]
        params = {"grant_type": "refresh_token", "refresh_token": refresh_token}
        assert client.post("/oauth/token", data=params).status_code == 200
        assert client.post("/oauth/token", data=params).status_code == 200

    def test_unknown_refresh_token_returns_400(self, client):
        resp = client.post("/oauth/token", json={"grant_type": "refresh_token", "refresh_token": "nope"})
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "invalid_grant"

    def test_refresh_response_has_cors_headers(self, client):
        refresh_token = _native_token(client, _native_login(client)).get_json()["refresh_token"]
        resp = client.post(
            "/oauth/token",
            json={"grant_type": "refresh_token", "refresh_token": refresh_token},
            headers={"Origin": "https://app.example"},
        )
        assert resp.headers["Access-Control-Allow-Origin"] == "https://app.example"

    def test_discovery_advertises_refresh_grant(self, client):
        data = client.get("/.well-known/openid-configuration").get_json()
        assert "refresh_token" in data["grant_types_supported"]
        assert "offline_access" in data["scopes_supported"]


class TestAuth0Logout:
    def test_clears_login_and_redirects_to_return_to(self, client):
        _do_login(client, "alice")
        return_to = "com.example.app.auth0://oidc.example/android/com.example.app/callback"
        resp = client.get(
            "/v2/logout?" + urllib.parse.urlencode({"returnTo": return_to, "client_id": "test-client"}),
            follow_redirects=False,
        )
        assert resp.status_code == 302
        assert resp.headers["Location"] == return_to
        with client.session_transaction() as s:
            assert "logged_in_sub" not in s

    def test_without_return_to_redirects_home(self, client):
        resp = client.get("/v2/logout", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/")

    def test_disallowed_return_to_redirects_home(self, client):
        resp = client.get("/v2/logout?returnTo=javascript:alert(1)", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/")


# ---------------------------------------------------------------------------
# UserInfo endpoint
# ---------------------------------------------------------------------------

class TestUserInfo:
    def _get_access_token(self, client, sub="alice"):
        code, _ = _do_login(client, sub)
        resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
                "client_id": _AUTHORIZE_PARAMS["client_id"],
            },
        )
        return resp.get_json()["access_token"]

    def test_returns_user_claims(self, client):
        token = self._get_access_token(client, "alice")
        resp = client.get("/userinfo", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["sub"] == "alice"
        assert data["name"] == "Alice Smith"
        assert data["email"] == "alice@example.com"

    def test_invalid_token_returns_401(self, client):
        resp = client.get("/userinfo", headers={"Authorization": "Bearer invalid"})
        assert resp.status_code == 401

    def test_missing_token_returns_401(self, client):
        resp = client.get("/userinfo")
        assert resp.status_code == 401


# ---------------------------------------------------------------------------
# CORS headers
# ---------------------------------------------------------------------------

TOKEN_ALLOW_HEADERS = "Content-Type, Authorization, auth0-client"
TOKEN_ALLOW_METHODS = "POST, OPTIONS"
DISCOVERY_ALLOW_HEADERS = "Content-Type, Authorization"
DISCOVERY_ALLOW_METHODS = "GET, OPTIONS"


def _assert_token_cors(resp, expected_origin):
    assert resp.headers.get("Access-Control-Allow-Origin") == expected_origin
    assert resp.headers.get("Access-Control-Allow-Methods") == TOKEN_ALLOW_METHODS
    assert resp.headers.get("Access-Control-Allow-Headers") == TOKEN_ALLOW_HEADERS
    assert resp.headers.get("Access-Control-Allow-Credentials") == "true"
    vary_values = {v.strip() for v in resp.headers.get("Vary", "").split(",")}
    assert "Origin" in vary_values


def _assert_discovery_cors(resp):
    assert resp.headers.get("Access-Control-Allow-Origin") == "*"
    assert resp.headers.get("Access-Control-Allow-Methods") == DISCOVERY_ALLOW_METHODS
    assert resp.headers.get("Access-Control-Allow-Headers") == DISCOVERY_ALLOW_HEADERS


class TestTokenCORS:

    def _post_token(self, client, headers=None):
        code, _ = _do_login(client, "alice")
        return client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
                "client_id": _AUTHORIZE_PARAMS["client_id"],
            },
            headers=headers or {},
        )

    def test_preflight_without_origin_returns_wildcard(self, client):
        resp = client.options("/oauth/token")
        assert resp.status_code == 200
        _assert_token_cors(resp, expected_origin="*")

    def test_preflight_with_origin_echoes_origin(self, client):
        resp = client.options("/oauth/token", headers={"Origin": "https://app.example.com"})
        assert resp.status_code == 200
        _assert_token_cors(resp, expected_origin="https://app.example.com")

    def test_preflight_echoes_arbitrary_origin(self, client):
        # The provider is intentionally permissive — any Origin is echoed back.
        resp = client.options("/oauth/token", headers={"Origin": "https://evil.example"})
        assert resp.status_code == 200
        _assert_token_cors(resp, expected_origin="https://evil.example")

    def test_post_with_origin_echoes_origin(self, client):
        resp = self._post_token(client, headers={"Origin": "https://app.example.com"})
        assert resp.status_code == 200
        _assert_token_cors(resp, expected_origin="https://app.example.com")

    def test_post_without_origin_returns_wildcard(self, client):
        resp = self._post_token(client)
        assert resp.status_code == 200
        _assert_token_cors(resp, expected_origin="*")


class TestDiscoveryCORS:

    def test_get_sets_cors_headers(self, client):
        resp = client.get("/.well-known/openid-configuration")
        assert resp.status_code == 200
        _assert_discovery_cors(resp)

    def test_get_with_origin_still_returns_wildcard(self, client):
        resp = client.get(
            "/.well-known/openid-configuration",
            headers={"Origin": "https://app.example.com"},
        )
        assert resp.status_code == 200
        _assert_discovery_cors(resp)

    def test_preflight_without_origin(self, client):
        resp = client.options("/.well-known/openid-configuration")
        assert resp.status_code == 200
        _assert_discovery_cors(resp)

    def test_preflight_with_origin(self, client):
        resp = client.options(
            "/.well-known/openid-configuration",
            headers={"Origin": "https://app.example.com"},
        )
        assert resp.status_code == 200
        _assert_discovery_cors(resp)


# ---------------------------------------------------------------------------
# Home page
# ---------------------------------------------------------------------------

class TestHomePage:
    def test_returns_200(self, client):
        resp = client.get("/")
        assert resp.status_code == 200

    def test_contains_title(self, client):
        resp = client.get("/")
        assert b"Insecure OpenID Provider" in resp.data

    def test_no_from_notice_by_default(self, client):
        resp = client.get("/")
        assert b'data-testid="from-notice"' not in resp.data

    def test_from_notice_shown_when_param_present(self, client):
        resp = client.get("/?from_url=http%3A%2F%2Flocalhost%2Funknown")
        html = resp.data.decode()
        assert 'data-testid="from-notice"' in html
        assert "http://localhost/unknown" in html

    def test_shows_not_signed_in_by_default(self, client):
        html = client.get("/").data.decode()
        assert 'data-testid="login-status-signed-out"' in html
        assert "Not signed in" in html

    def test_shows_signed_in_after_login(self, client):
        _do_login(client, "alice")
        html = client.get("/").data.decode()
        assert 'data-testid="login-status-signed-in"' in html
        assert "Alice Smith" in html
        assert 'data-testid="logout-button"' in html


# ---------------------------------------------------------------------------
# Persistent login session + logout
# ---------------------------------------------------------------------------

class TestLoginSession:
    def test_post_authorize_sets_logged_in_sub(self, client):
        _do_login(client, "alice")
        with client.session_transaction() as s:
            assert s.get("logged_in_sub") == "alice"

    def test_session_is_marked_permanent(self, client):
        _do_login(client, "alice")
        with client.session_transaction() as s:
            assert s.permanent is True


class TestLogout:
    def test_get_logout_clears_login_and_redirects_home(self, client):
        _do_login(client, "alice")
        resp = client.get("/logout", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/")
        with client.session_transaction() as s:
            assert "logged_in_sub" not in s

    def test_post_logout_clears_login_and_redirects_home(self, client):
        _do_login(client, "alice")
        resp = client.post("/logout", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/")
        with client.session_transaction() as s:
            assert "logged_in_sub" not in s

    def test_logout_preserves_recent_users(self, client):
        _do_login(client, "alice")
        client.post("/logout")
        with client.session_transaction() as s:
            assert "alice" in s.get("recent_users", [])

    def test_home_shows_signed_out_after_logout(self, client):
        _do_login(client, "alice")
        client.post("/logout")
        html = client.get("/").data.decode()
        assert 'data-testid="login-status-signed-out"' in html

    def test_logout_when_not_logged_in_is_noop_redirect(self, client):
        resp = client.get("/logout", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/")


# ---------------------------------------------------------------------------
# SQLite-backed session store
# ---------------------------------------------------------------------------

class TestSQLiteSessionStore:
    def _session_cookie(self, client):
        return client.get_cookie(oidc_app.app.config["SESSION_COOKIE_NAME"])

    def test_cookie_holds_opaque_id_not_session_data(self, client):
        _do_login(client, "alice")
        cookie = self._session_cookie(client)
        assert cookie is not None
        assert "alice" not in cookie.value
        assert "." not in cookie.value  # not a signed itsdangerous payload

    def test_session_row_written_to_database(self, client, tmp_path):
        import sqlite3
        _do_login(client, "alice")
        sid = self._session_cookie(client).value
        conn = sqlite3.connect(tmp_path / "oidc.db")
        row = conn.execute("SELECT data FROM sessions WHERE sid = ?", (sid,)).fetchone()
        assert row is not None
        assert "alice" in row[0]

    def test_login_survives_server_restart(self, client, tmp_path):
        _do_login(client, "alice")
        # Simulate a restart: a fresh interface (new connection) on the same file
        oidc_app.app.session_interface = SQLiteSessionInterface(SQLiteDB(str(tmp_path / "oidc.db")))
        resp = client.get(_authorize_url(), follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["Location"].startswith(_AUTHORIZE_PARAMS["redirect_uri"])

    def test_unknown_session_id_starts_fresh(self, client):
        client.set_cookie(oidc_app.app.config["SESSION_COOKIE_NAME"], "bogus-id")
        html = client.get("/").data.decode()
        assert 'data-testid="login-status-signed-out"' in html

    def test_expired_session_is_ignored(self, client, tmp_path):
        import sqlite3
        _do_login(client, "alice")
        sid = self._session_cookie(client).value
        conn = sqlite3.connect(tmp_path / "oidc.db")
        conn.execute("UPDATE sessions SET expires = 0 WHERE sid = ?", (sid,))
        conn.commit()
        html = client.get("/").data.decode()
        assert 'data-testid="login-status-signed-out"' in html

    def test_unwritable_db_path_falls_back_to_memory(self, application, monkeypatch):
        monkeypatch.setenv("SQLITE_DB", "/nonexistent_dir_xyz/oidc.db")
        application.session_interface = SQLiteSessionInterface(SQLiteDB())
        client = application.test_client()
        _do_login(client, "alice")
        with client.session_transaction() as s:
            assert s.get("logged_in_sub") == "alice"


# ---------------------------------------------------------------------------
# SQLite-backed authorization codes
# ---------------------------------------------------------------------------

class TestSQLiteAuthCodes:
    def _redeem(self, client, code):
        return client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
                "client_id": _AUTHORIZE_PARAMS["client_id"],
            },
        )

    def test_code_row_written_to_database(self, client, tmp_path):
        import sqlite3
        code, _ = _do_login(client, "alice")
        conn = sqlite3.connect(tmp_path / "oidc.db")
        row = conn.execute("SELECT data FROM auth_codes WHERE code = ?", (code,)).fetchone()
        assert row is not None
        assert json.loads(row[0])["sub"] == "alice"

    def test_code_redeems_after_server_restart(self, client, tmp_path):
        code, _ = _do_login(client, "alice")
        # Simulate a restart: a fresh store (new connection) on the same file
        oidc_app._auth_codes = AuthCodeStore(SQLiteDB(str(tmp_path / "oidc.db")))
        resp = self._redeem(client, code)
        assert resp.status_code == 200
        assert _decode_jwt_payload(resp.get_json()["id_token"])["sub"] == "alice"

    def test_redeemed_code_is_deleted(self, client, tmp_path):
        import sqlite3
        code, _ = _do_login(client, "alice")
        assert self._redeem(client, code).status_code == 200
        conn = sqlite3.connect(tmp_path / "oidc.db")
        assert conn.execute("SELECT 1 FROM auth_codes WHERE code = ?", (code,)).fetchone() is None
        assert self._redeem(client, code).status_code == 400

    def test_expired_codes_are_purged(self, client, tmp_path):
        import sqlite3
        code, _ = _do_login(client, "alice")
        conn = sqlite3.connect(tmp_path / "oidc.db")
        conn.execute("UPDATE auth_codes SET expires = 0 WHERE code = ?", (code,))
        conn.commit()
        _do_login(client, "bob")
        assert conn.execute("SELECT 1 FROM auth_codes WHERE code = ?", (code,)).fetchone() is None


# ---------------------------------------------------------------------------
# Single sign-on: GET /authorize auto-redirects when already logged in
# ---------------------------------------------------------------------------

class TestSSO:
    def test_get_authorize_auto_redirects_when_logged_in(self, client):
        _do_login(client, "alice")
        resp = client.get(_authorize_url(), follow_redirects=False)
        assert resp.status_code == 302
        location = resp.headers["Location"]
        assert location.startswith(_AUTHORIZE_PARAMS["redirect_uri"])
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
        assert "code" in qs
        assert qs.get("state", [None])[0] == _AUTHORIZE_PARAMS["state"]

    def test_get_authorize_auto_redirect_encodes_state(self, client):
        _do_login(client, "alice")
        resp = client.get(_authorize_url({"state": _RESERVED_STATE}), follow_redirects=False)
        assert resp.status_code == 302
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(resp.headers["Location"]).query)
        assert qs["state"] == [_RESERVED_STATE]

    def test_get_authorize_issues_fresh_code_each_time(self, client):
        _do_login(client, "alice")
        codes = set()
        for _ in range(2):
            resp = client.get(_authorize_url(), follow_redirects=False)
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(resp.headers["Location"]).query)
            codes.add(qs["code"][0])
        assert len(codes) == 2

    def test_sso_code_redeems_at_token_endpoint(self, client):
        _do_login(client, "alice")
        resp = client.get(_authorize_url(), follow_redirects=False)
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(resp.headers["Location"]).query)
        code = qs["code"][0]
        token_resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
                "client_id": _AUTHORIZE_PARAMS["client_id"],
            },
        )
        assert token_resp.status_code == 200
        payload = _decode_jwt_payload(token_resp.get_json()["id_token"])
        assert payload["sub"] == "alice"

    def test_no_sso_without_redirect_uri(self, client):
        _do_login(client, "alice")
        params = {k: v for k, v in _AUTHORIZE_PARAMS.items() if k != "redirect_uri"}
        resp = client.get("/authorize?" + urllib.parse.urlencode(params))
        assert resp.status_code == 200
        # Tile page rendered, not a redirect
        assert b"Alice Smith" in resp.data

    def test_no_sso_when_not_logged_in(self, client):
        # Tile page should render normally for a fresh client
        resp = client.get(_authorize_url())
        assert resp.status_code == 200
        assert b"Alice Smith" in resp.data

    def test_stale_logged_in_sub_falls_through_to_tiles(self, client, tmp_path):
        _do_login(client, "alice")
        # Rewrite CSV without alice — her session sub no longer maps to a user
        new_csv = tmp_path / "users.csv"
        new_csv.write_text("sub,name,email\nbob,Bob Jones,bob@example.com\n")
        os.environ["USERS_CSV"] = str(new_csv)
        resp = client.get(_authorize_url())
        assert resp.status_code == 200
        assert b"Bob Jones" in resp.data
        with client.session_transaction() as s:
            assert "logged_in_sub" not in s


# ---------------------------------------------------------------------------
# Unknown-URL redirect to home page
# ---------------------------------------------------------------------------

class TestUnknownUrlRedirect:
    def test_unknown_path_redirects_to_home(self, client):
        resp = client.get("/this/path/does/not/exist", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["Location"].startswith("/")
        assert "from_url=" in resp.headers["Location"]

    def test_redirect_follows_to_home_with_notice(self, client):
        resp = client.get("/no-such-endpoint", follow_redirects=True)
        assert resp.status_code == 200
        html = resp.data.decode()
        assert 'data-testid="from-notice"' in html
        assert "no-such-endpoint" in html


# ---------------------------------------------------------------------------
# Signing key persistence
# ---------------------------------------------------------------------------

class TestSigningKeyPersistence:
    def setup_method(self):
        oidc_app._signing_key.cache_clear()

    def teardown_method(self):
        oidc_app._signing_key.cache_clear()

    def test_generates_and_saves_key_file(self, tmp_path, monkeypatch):
        key_file = str(tmp_path / "signing_key.json")
        monkeypatch.setenv("SIGNING_KEY_FILE", key_file)
        key = oidc_app._signing_key()
        assert key is not None
        assert os.path.isfile(key_file)
        with open(key_file) as f:
            data = json.load(f)
        assert data.get("kty") == "RSA"
        assert "d" in data  # private component must be present

    def test_loads_existing_valid_key(self, tmp_path, monkeypatch):
        key_file = str(tmp_path / "signing_key.json")
        monkeypatch.setenv("SIGNING_KEY_FILE", key_file)
        # Generate and save a key
        key1 = oidc_app._signing_key()
        kid1 = key1.kid
        # Clear cache and reload — should return the same key id
        oidc_app._signing_key.cache_clear()
        key2 = oidc_app._signing_key()
        assert key2.kid == kid1

    def test_regenerates_key_when_file_contains_invalid_json(self, tmp_path, monkeypatch):
        key_file = str(tmp_path / "signing_key.json")
        key_file_path = tmp_path / "signing_key.json"
        key_file_path.write_text("not valid json {{{{")
        monkeypatch.setenv("SIGNING_KEY_FILE", key_file)
        key = oidc_app._signing_key()
        assert key is not None
        # The file should be overwritten with a valid key
        with open(key_file) as f:
            data = json.load(f)
        assert data.get("kty") == "RSA"

    def test_regenerates_key_when_file_contains_invalid_key_data(self, tmp_path, monkeypatch):
        key_file = str(tmp_path / "signing_key.json")
        (tmp_path / "signing_key.json").write_text(json.dumps({"kty": "RSA", "n": "bad"}))
        monkeypatch.setenv("SIGNING_KEY_FILE", key_file)
        key = oidc_app._signing_key()
        assert key is not None

    def test_continues_in_memory_when_directory_unwritable(self, monkeypatch):
        monkeypatch.setenv("SIGNING_KEY_FILE", "/nonexistent_dir_xyz/key.json")
        key = oidc_app._signing_key()
        assert key is not None


# ---------------------------------------------------------------------------
# User source wiring (_get_user_source)
# ---------------------------------------------------------------------------

class TestUserSourceWiring:
    def test_uses_csv_only_when_no_api_url_env(self, tmp_path, monkeypatch):
        csv_file = tmp_path / "users.csv"
        csv_file.write_text("sub,name,email\nalice,Alice,alice@example.com\n")
        monkeypatch.setenv("USERS_CSV", str(csv_file))
        monkeypatch.delenv("USERS_API_URL", raising=False)
        source = oidc_app._get_user_source()
        from users.csv_source import CSVUserSource
        assert isinstance(source, CSVUserSource)

    def test_uses_composite_when_api_url_set(self, tmp_path, monkeypatch):
        csv_file = tmp_path / "users.csv"
        csv_file.write_text("sub,name,email\nalice,Alice,alice@example.com\n")
        monkeypatch.setenv("USERS_CSV", str(csv_file))
        monkeypatch.setenv("USERS_API_URL", "http://stub.local/users")
        source = oidc_app._get_user_source()
        from users.composite_source import CompositeUserSource
        from users.csv_source import CSVUserSource
        from users.http_source import HTTPUserSource
        assert isinstance(source, CompositeUserSource)
        assert len(source.sources) == 2
        assert isinstance(source.sources[0], CSVUserSource)
        assert isinstance(source.sources[1], HTTPUserSource)
        assert source.sources[1].url == "http://stub.local/users"


# ---------------------------------------------------------------------------
# Access token audience (Auth0 puts the API audience in `aud`)
# ---------------------------------------------------------------------------

def _access_token_after(client, data):
    resp = client.post("/authorize", data={**_AUTHORIZE_PARAMS, "sub": "alice", **data})
    code = urllib.parse.parse_qs(urllib.parse.urlparse(resp.headers["Location"]).query)["code"][0]
    token = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _AUTHORIZE_PARAMS["redirect_uri"],
            "client_id": _AUTHORIZE_PARAMS["client_id"],
        },
    ).get_json()
    return token


class TestAccessTokenAudience:
    def test_requested_audience_is_the_aud(self, client):
        token = _access_token_after(client, {"audience": "https://api.example/"})
        assert _decode_jwt_payload(token["access_token"])["aud"] == "https://api.example/"

    def test_default_audience_when_none_requested(self, client, monkeypatch):
        monkeypatch.setenv("DEFAULT_AUDIENCE", "https://default.example/")
        token = _access_token_after(client, {})
        assert _decode_jwt_payload(token["access_token"])["aud"] == "https://default.example/"

    def test_no_aud_without_a_request_or_default(self, client, monkeypatch):
        monkeypatch.delenv("DEFAULT_AUDIENCE", raising=False)
        token = _access_token_after(client, {})
        assert "aud" not in _decode_jwt_payload(token["access_token"])

    def test_refresh_keeps_the_audience(self, client):
        token = _access_token_after(
            client, {"audience": "https://api.example/", "scope": "openid offline_access"}
        )
        refreshed = client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": token["refresh_token"]},
        ).get_json()
        assert _decode_jwt_payload(refreshed["access_token"])["aud"] == "https://api.example/"
