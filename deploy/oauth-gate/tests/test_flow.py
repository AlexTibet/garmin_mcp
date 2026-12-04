"""Сквозные сценарии OAuth: регистрация, вход, токены, проверка для Caddy."""

from __future__ import annotations

import base64

from conftest import (
    CLAUDE_CALLBACK,
    GITHUB_CODE,
    ISSUER,
    exchange_code,
    github_state_from,
    login,
    new_pkce,
    obtain_code,
    query_of,
    refresh,
    register,
    start_authorization,
    verify,
)

RESOURCE_METADATA_CHALLENGE = f'Bearer resource_metadata="{ISSUER}/.well-known/oauth-protected-resource"'


def test_discovery_metadata(client):
    resource = client.get("/.well-known/oauth-protected-resource").json()
    assert resource["resource"] == f"{ISSUER}/mcp"
    assert resource["authorization_servers"] == [ISSUER]
    assert client.get("/.well-known/oauth-protected-resource/mcp").json() == resource

    server = client.get("/.well-known/oauth-authorization-server").json()
    assert server["issuer"] == ISSUER
    assert server["authorization_endpoint"] == f"{ISSUER}/authorize"
    assert server["token_endpoint"] == f"{ISSUER}/token"
    assert server["registration_endpoint"] == f"{ISSUER}/register"
    assert server["code_challenge_methods_supported"] == ["S256"]
    assert set(server["token_endpoint_auth_methods_supported"]) == {
        "none",
        "client_secret_post",
        "client_secret_basic",
    }
    assert client.get("/.well-known/openid-configuration").json() == server


def test_happy_path_with_refresh_rotation(client):
    registered = register(client)
    assert registered.client_secret

    tokens = login(client, registered)
    assert tokens["token_type"] == "Bearer"
    assert tokens["expires_in"] == 3600
    assert tokens["scope"] == "claudeai"
    assert verify(client, tokens["access_token"]).status_code == 200

    rotated = refresh(client, registered, tokens["refresh_token"])
    assert rotated.status_code == 200, rotated.text
    assert rotated.headers["cache-control"] == "no-store"
    new_tokens = rotated.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]
    assert verify(client, new_tokens["access_token"]).status_code == 200

    # Новый refresh-токен тоже работает, цепочка продолжается
    assert refresh(client, registered, new_tokens["refresh_token"]).status_code == 200


def test_github_receives_expected_parameters(client, github):
    registered = register(client)
    response = start_authorization(client, registered, new_pkce())
    authorize_query = query_of(response.headers["location"])
    assert authorize_query["client_id"] == "gh-client"
    assert authorize_query["redirect_uri"] == f"{ISSUER}/github/callback"

    client.get("/github/callback", params={"code": GITHUB_CODE, "state": authorize_query["state"]})
    exchange = github.requests[0]
    assert b"client_secret=gh-secret" in exchange.content


def test_public_client_without_secret(client):
    registered = register(client, auth_method="none")
    assert registered.client_secret is None

    tokens = login(client, registered)
    assert verify(client, tokens["access_token"]).status_code == 200


def test_client_secret_basic(client):
    registered = register(client, auth_method="client_secret_basic")
    pkce = new_pkce()
    code = obtain_code(client, registered, pkce)
    credentials = base64.b64encode(f"{registered.client_id}:{registered.client_secret}".encode()).decode()

    response = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": CLAUDE_CALLBACK,
            "code_verifier": pkce.verifier,
        },
        headers={"Authorization": f"Basic {credentials}"},
    )
    assert response.status_code == 200, response.text


def test_wrong_client_secret_rejected(client):
    registered = register(client)
    pkce = new_pkce()
    code = obtain_code(client, registered, pkce)

    response = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": CLAUDE_CALLBACK,
            "code_verifier": pkce.verifier,
            "client_id": registered.client_id,
            "client_secret": "wrong",
        },
    )
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"


def test_wrong_github_user_rejected(client, github):
    github.user_id = 1
    registered = register(client)
    github_state = github_state_from(start_authorization(client, registered, new_pkce()))

    response = client.get("/github/callback", params={"code": GITHUB_CODE, "state": github_state})
    assert response.status_code == 403
    assert "location" not in response.headers

    # state одноразовый: повторить тот же callback нельзя
    retry = client.get("/github/callback", params={"code": GITHUB_CODE, "state": github_state})
    assert retry.status_code == 400


def test_github_id_matched_as_number_not_string(client, github):
    github.user_id = "63358719"
    registered = register(client)
    github_state = github_state_from(start_authorization(client, registered, new_pkce()))

    response = client.get("/github/callback", params={"code": GITHUB_CODE, "state": github_state})
    assert response.status_code == 502


def test_github_exchange_failure_shows_error_page(client):
    registered = register(client)
    github_state = github_state_from(start_authorization(client, registered, new_pkce()))

    response = client.get("/github/callback", params={"code": "forged", "state": github_state})
    assert response.status_code == 502
    assert "location" not in response.headers


def test_user_cancelled_github_login(client):
    registered = register(client)
    github_state = github_state_from(start_authorization(client, registered, new_pkce()))

    response = client.get("/github/callback", params={"error": "access_denied", "state": github_state})
    assert response.status_code == 302
    query = query_of(response.headers["location"])
    assert query["error"] == "access_denied"
    assert query["state"] == "claude-state"
    assert "code" not in query


def test_unknown_github_state_rejected(client):
    response = client.get("/github/callback", params={"code": GITHUB_CODE, "state": "forged"})
    assert response.status_code == 400


def test_pending_authorization_expires(client, clock):
    registered = register(client)
    github_state = github_state_from(start_authorization(client, registered, new_pkce()))
    clock.advance(601)

    response = client.get("/github/callback", params={"code": GITHUB_CODE, "state": github_state})
    assert response.status_code == 400


def test_bad_pkce_verifier_rejected(client):
    registered = register(client)
    code = obtain_code(client, registered, new_pkce())

    response = exchange_code(client, registered, code, new_pkce().verifier)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"
    assert response.headers["cache-control"] == "no-store"


def test_authorize_requires_pkce_s256(client):
    registered = register(client)

    plain = start_authorization(client, registered, new_pkce(), code_challenge_method="plain")
    assert plain.status_code == 302
    assert query_of(plain.headers["location"])["error"] == "invalid_request"

    missing = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": registered.client_id,
            "redirect_uri": CLAUDE_CALLBACK,
            "state": "s",
        },
    )
    query = query_of(missing.headers["location"])
    assert query["error"] == "invalid_request"
    assert query["state"] == "s"


def test_authorize_rejects_unregistered_redirect_without_redirecting(client):
    registered = register(client)

    response = start_authorization(client, registered, new_pkce(), redirect_uri="https://evil.example/cb")
    assert response.status_code == 400
    assert "location" not in response.headers


def test_authorize_rejects_unknown_client(client):
    response = client.get("/authorize", params={"client_id": "nope", "redirect_uri": CLAUDE_CALLBACK})
    assert response.status_code == 400
    assert "location" not in response.headers


def test_authorize_rejects_foreign_resource(client):
    registered = register(client)

    response = start_authorization(client, registered, new_pkce(), resource="https://other.example/mcp")
    assert query_of(response.headers["location"])["error"] == "invalid_target"


def test_authorization_code_reuse_rejected_and_tokens_revoked(client):
    registered = register(client)
    pkce = new_pkce()
    code = obtain_code(client, registered, pkce)
    first = exchange_code(client, registered, code, pkce.verifier)
    assert first.status_code == 200
    access_token = first.json()["access_token"]

    second = exchange_code(client, registered, code, pkce.verifier)
    assert second.status_code == 400
    assert second.json()["error"] == "invalid_grant"
    assert verify(client, access_token).status_code == 401


def test_authorization_code_expires(client, clock):
    registered = register(client)
    pkce = new_pkce()
    code = obtain_code(client, registered, pkce)
    clock.advance(301)

    response = exchange_code(client, registered, code, pkce.verifier)
    assert response.json()["error"] == "invalid_grant"


def test_authorization_code_bound_to_client(client):
    owner = register(client)
    intruder = register(client)
    pkce = new_pkce()
    code = obtain_code(client, owner, pkce)

    response = exchange_code(client, intruder, code, pkce.verifier)
    assert response.json()["error"] == "invalid_grant"


def test_authorization_code_bound_to_redirect_uri(client, settings):
    registered = register(client)
    pkce = new_pkce()
    code = obtain_code(client, registered, pkce)

    response = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://claude.com/api/mcp/auth_callback",
            "code_verifier": pkce.verifier,
            **registered.credentials(),
        },
    )
    assert response.json()["error"] == "invalid_grant"


def test_refresh_token_reuse_revokes_family(client):
    registered = register(client)
    tokens = login(client, registered)
    rotated = refresh(client, registered, tokens["refresh_token"]).json()

    replay = refresh(client, registered, tokens["refresh_token"])
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"

    # Всё семейство отозвано: и свежий access, и свежий refresh
    assert verify(client, rotated["access_token"]).status_code == 401
    assert refresh(client, registered, rotated["refresh_token"]).json()["error"] == "invalid_grant"


def test_refresh_reuse_does_not_touch_other_families(client):
    registered = register(client)
    victim = login(client, registered)
    other = login(client, registered)
    refresh(client, registered, victim["refresh_token"])
    refresh(client, registered, victim["refresh_token"])

    assert verify(client, other["access_token"]).status_code == 200


def test_refresh_token_bound_to_client(client):
    owner = register(client)
    intruder = register(client)
    tokens = login(client, owner)

    response = refresh(client, intruder, tokens["refresh_token"])
    assert response.json()["error"] == "invalid_grant"
    # Чужая попытка не сжигает токен владельца
    assert refresh(client, owner, tokens["refresh_token"]).status_code == 200


def test_refresh_with_wider_scope_keeps_token_usable(client):
    registered = register(client)
    tokens = login(client, registered)

    widened = client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "scope": "claudeai admin",
            **registered.credentials(),
        },
    )
    assert widened.json()["error"] == "invalid_scope"
    assert refresh(client, registered, tokens["refresh_token"]).status_code == 200


def test_refresh_token_expires(client, clock):
    registered = register(client)
    tokens = login(client, registered)
    clock.advance(30 * 24 * 3600 + 1)

    assert refresh(client, registered, tokens["refresh_token"]).json()["error"] == "invalid_grant"


def test_verify_without_token_challenges_with_resource_metadata(client):
    response = verify(client, None)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == RESOURCE_METADATA_CHALLENGE


def test_expired_access_token_rejected(client, clock):
    registered = register(client)
    tokens = login(client, registered)
    clock.advance(3601)

    response = verify(client, tokens["access_token"])
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == RESOURCE_METADATA_CHALLENGE + ', error="invalid_token"'


def test_refresh_token_is_not_an_access_token(client):
    registered = register(client)
    tokens = login(client, registered)

    assert verify(client, tokens["refresh_token"]).status_code == 401


def test_revoke_endpoint_revokes_family(client):
    registered = register(client)
    tokens = login(client, registered)

    response = client.post("/revoke", data={"token": tokens["refresh_token"], **registered.credentials()})
    assert response.status_code == 200
    assert verify(client, tokens["access_token"]).status_code == 401
    assert refresh(client, registered, tokens["refresh_token"]).json()["error"] == "invalid_grant"


def test_unsupported_grant_type(client):
    registered = register(client)

    response = client.post("/token", data={"grant_type": "password", **registered.credentials()})
    assert response.json()["error"] == "unsupported_grant_type"


def test_token_requires_form_encoding(client):
    registered = register(client)

    response = client.post("/token", json={"grant_type": "refresh_token", **registered.credentials()})
    assert response.json()["error"] == "invalid_request"
