"""Общие фикстуры: приложение с поддельным GitHub и управляемыми часами."""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from starlette.testclient import TestClient

from oauth_gate.app import create_app
from oauth_gate.config import Settings
from oauth_gate.store import Store

ISSUER = "https://gate.test"
CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback"
ALLOWED_GITHUB_ID = 63358719
GITHUB_CODE = "github-one-time-code"


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class FakeGitHub:
    """Подменяет github.com и api.github.com через httpx.MockTransport."""

    user_id: Any = ALLOWED_GITHUB_ID
    requests: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url == "https://github.com/login/oauth/access_token":
            form = parse_qs(request.content.decode())
            if form.get("code") != [GITHUB_CODE]:
                return httpx.Response(200, json={"error": "bad_verification_code"})

            return httpx.Response(200, json={"access_token": "gho_fake", "token_type": "bearer"})

        if request.url == "https://api.github.com/user":
            assert request.headers["authorization"] == "Bearer gho_fake"
            return httpx.Response(200, json={"id": self.user_id, "login": "someone"})

        return httpx.Response(404)


def make_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "issuer": ISSUER,
        "github_client_id": "gh-client",
        "github_client_secret": "gh-secret",
        "allowed_github_id": ALLOWED_GITHUB_ID,
        "database_path": ":memory:",
    }
    values.update(overrides)

    return Settings(**values)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def github() -> FakeGitHub:
    return FakeGitHub()


@pytest.fixture
def store(clock: FakeClock, tmp_path) -> Store:
    store = Store(str(tmp_path / "gate.sqlite3"), clock=clock)
    yield store
    store.close()


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
def client(settings: Settings, store: Store, github: FakeGitHub) -> TestClient:
    http_client = httpx.AsyncClient(transport=httpx.MockTransport(github.handler))
    app = create_app(settings, store, http_client=http_client)
    with TestClient(app, base_url=ISSUER, follow_redirects=False) as test_client:
        yield test_client


# --- шаги OAuth-потока ---


@dataclass(frozen=True)
class Pkce:
    verifier: str
    challenge: str


def new_pkce() -> Pkce:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

    return Pkce(verifier, challenge)


@dataclass(frozen=True)
class RegisteredClient:
    client_id: str
    client_secret: str | None

    def credentials(self) -> dict[str, str]:
        form = {"client_id": self.client_id}
        if self.client_secret:
            form["client_secret"] = self.client_secret

        return form


def register(client: TestClient, auth_method: str = "client_secret_post", **extra: Any) -> RegisteredClient:
    body = {
        "client_name": "Claude",
        "redirect_uris": [CLAUDE_CALLBACK],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
        **extra,
    }
    response = client.post("/register", json=body)
    assert response.status_code == 201, response.text
    payload = response.json()

    return RegisteredClient(payload["client_id"], payload.get("client_secret"))


def query_of(location: str) -> dict[str, str]:
    return {key: values[0] for key, values in parse_qs(urlsplit(location).query).items()}


def start_authorization(client: TestClient, registered: RegisteredClient, pkce: Pkce, **overrides: str):
    params = {
        "response_type": "code",
        "client_id": registered.client_id,
        "redirect_uri": CLAUDE_CALLBACK,
        "code_challenge": pkce.challenge,
        "code_challenge_method": "S256",
        "state": "claude-state",
        "scope": "claudeai",
        "resource": f"{ISSUER}/mcp",
        **overrides,
    }

    return client.get("/authorize", params=params)


def github_state_from(response) -> str:
    assert response.status_code == 302, response.text
    location = response.headers["location"]
    assert location.startswith("https://github.com/login/oauth/authorize?")

    return query_of(location)["state"]


def obtain_code(client: TestClient, registered: RegisteredClient, pkce: Pkce) -> str:
    github_state = github_state_from(start_authorization(client, registered, pkce))
    response = client.get("/github/callback", params={"code": GITHUB_CODE, "state": github_state})
    assert response.status_code == 302, response.text
    location = response.headers["location"]
    assert location.startswith(CLAUDE_CALLBACK + "?")
    query = query_of(location)
    assert query["state"] == "claude-state"
    assert query["iss"] == ISSUER

    return query["code"]


def exchange_code(client: TestClient, registered: RegisteredClient, code: str, verifier: str):
    return client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": CLAUDE_CALLBACK,
            "code_verifier": verifier,
            "resource": f"{ISSUER}/mcp",
            **registered.credentials(),
        },
    )


def refresh(client: TestClient, registered: RegisteredClient, refresh_token: str):
    return client.post(
        "/token",
        data={"grant_type": "refresh_token", "refresh_token": refresh_token, **registered.credentials()},
    )


def verify(client: TestClient, access_token: str | None):
    headers = {"Authorization": f"Bearer {access_token}"} if access_token else {}

    return client.get("/verify", headers=headers)


def login(client: TestClient, registered: RegisteredClient) -> dict[str, Any]:
    """Полный вход: authorize → GitHub → token. Возвращает ответ /token."""
    pkce = new_pkce()
    code = obtain_code(client, registered, pkce)
    response = exchange_code(client, registered, code, pkce.verifier)
    assert response.status_code == 200, response.text

    return response.json()
