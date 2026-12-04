"""Динамическая регистрация клиентов и защита от спама."""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from conftest import CLAUDE_CALLBACK, ISSUER, make_settings, register

from oauth_gate.app import create_app


def test_register_returns_client_metadata(client):
    response = client.post(
        "/register",
        json={"redirect_uris": [CLAUDE_CALLBACK], "client_name": "Claude", "token_endpoint_auth_method": "none"},
    )
    assert response.status_code == 201
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["redirect_uris"] == [CLAUDE_CALLBACK]
    assert body["grant_types"] == ["authorization_code", "refresh_token"]
    assert body["token_endpoint_auth_method"] == "none"
    assert "client_secret" not in body


def test_register_defaults_to_client_secret_basic(client):
    response = client.post("/register", json={"redirect_uris": [CLAUDE_CALLBACK]})
    body = response.json()
    assert body["token_endpoint_auth_method"] == "client_secret_basic"
    assert body["client_secret"]
    assert body["client_secret_expires_at"] == 0


def test_claude_com_callback_allowed_by_default(client):
    response = client.post("/register", json={"redirect_uris": ["https://claude.com/api/mcp/auth_callback"]})
    assert response.status_code == 201


@pytest.mark.parametrize(
    "redirect_uris",
    [
        ["https://evil.example/callback"],
        [CLAUDE_CALLBACK, "https://evil.example/callback"],
        ["https://claude.ai/api/mcp/auth_callback/extra"],
        [],
        "https://claude.ai/api/mcp/auth_callback",
    ],
)
def test_register_rejects_redirect_uri_outside_allowlist(client, redirect_uris):
    response = client.post("/register", json={"redirect_uris": redirect_uris})
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_redirect_uri"


@pytest.mark.parametrize(
    "body",
    [
        {"redirect_uris": [CLAUDE_CALLBACK], "token_endpoint_auth_method": "private_key_jwt"},
        {"redirect_uris": [CLAUDE_CALLBACK], "grant_types": ["client_credentials"]},
        {"redirect_uris": [CLAUDE_CALLBACK], "grant_types": ["refresh_token"]},
        {"redirect_uris": [CLAUDE_CALLBACK], "response_types": ["token"]},
    ],
)
def test_register_rejects_unsupported_metadata(client, body):
    response = client.post("/register", json=body)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client_metadata"


def test_register_rejects_non_json(client):
    response = client.post("/register", content=b"not json", headers={"Content-Type": "application/json"})
    assert response.json()["error"] == "invalid_client_metadata"


def test_custom_redirect_allowlist(store, github):
    settings = make_settings(allowed_redirect_uris=("http://localhost:6274/oauth/callback",))
    with TestClient(create_app(settings, store), base_url=ISSUER) as client:
        assert client.post("/register", json={"redirect_uris": [CLAUDE_CALLBACK]}).status_code == 400
        allowed = client.post("/register", json={"redirect_uris": ["http://localhost:6274/oauth/callback"]})
        assert allowed.status_code == 201


def test_registration_capped(store):
    settings = make_settings(max_registered_clients=2)
    with TestClient(create_app(settings, store), base_url=ISSUER) as client:
        register(client)
        register(client)
        response = client.post("/register", json={"redirect_uris": [CLAUDE_CALLBACK]})
        assert response.status_code == 400
        assert "limit" in response.json()["error_description"]


def test_rate_limit(store):
    settings = make_settings(rate_limit_per_minute=3)
    with TestClient(create_app(settings, store), base_url=ISSUER) as client:
        statuses = [
            client.post("/register", json={"redirect_uris": [CLAUDE_CALLBACK]}).status_code for _ in range(4)
        ]
        assert statuses == [201, 201, 201, 429]
        # Метаданные и /verify ограничение не затрагивает
        assert client.get("/.well-known/oauth-authorization-server").status_code == 200
