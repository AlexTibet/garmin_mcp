"""Настройки шлюза, читаются из окружения один раз при старте."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping

DEFAULT_ALLOWED_REDIRECT_URIS = (
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
)
MCP_PATH = "/mcp"
DEFAULT_DATABASE_PATH = "/data/oauth-gate.sqlite3"


class ConfigError(Exception):
    """Обязательная настройка не задана или задана неверно."""


@dataclass(frozen=True)
class Settings:
    issuer: str
    github_client_id: str
    github_client_secret: str
    allowed_github_id: int
    allowed_redirect_uris: tuple[str, ...] = DEFAULT_ALLOWED_REDIRECT_URIS
    database_path: str = DEFAULT_DATABASE_PATH
    access_token_ttl_seconds: int = 3600
    refresh_token_ttl_seconds: int = 30 * 24 * 3600
    authorization_code_ttl_seconds: int = 300
    pending_authorization_ttl_seconds: int = 600
    max_registered_clients: int = 50
    rate_limit_per_minute: int = 30

    @property
    def resource(self) -> str:
        """Защищаемый ресурс — MCP-эндпоинт за Caddy."""
        return self.issuer + MCP_PATH

    @property
    def resource_metadata_url(self) -> str:
        return self.issuer + "/.well-known/oauth-protected-resource"

    @property
    def github_callback_url(self) -> str:
        return self.issuer + "/github/callback"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if env is None else env
        defaults = cls.__dataclass_fields__

        return cls(
            issuer=_issuer_from(env),
            github_client_id=_required(env, "GITHUB_CLIENT_ID"),
            github_client_secret=_required(env, "GITHUB_CLIENT_SECRET"),
            allowed_github_id=_positive_int(env, "ALLOWED_GITHUB_ID", None),
            allowed_redirect_uris=_csv(env, "OAUTH_ALLOWED_REDIRECT_URIS")
            or DEFAULT_ALLOWED_REDIRECT_URIS,
            database_path=database_path_from(env),
            access_token_ttl_seconds=_positive_int(
                env, "ACCESS_TOKEN_TTL_SECONDS", defaults["access_token_ttl_seconds"].default
            ),
            refresh_token_ttl_seconds=_positive_int(
                env, "REFRESH_TOKEN_TTL_SECONDS", defaults["refresh_token_ttl_seconds"].default
            ),
            max_registered_clients=_positive_int(
                env, "MAX_REGISTERED_CLIENTS", defaults["max_registered_clients"].default
            ),
            rate_limit_per_minute=_positive_int(
                env, "RATE_LIMIT_PER_MINUTE", defaults["rate_limit_per_minute"].default
            ),
        )


def database_path_from(env: Mapping[str, str]) -> str:
    return env.get("OAUTH_DB_PATH", "").strip() or DEFAULT_DATABASE_PATH


def _issuer_from(env: Mapping[str, str]) -> str:
    explicit = env.get("OAUTH_ISSUER", "").strip().rstrip("/")
    if explicit:
        return explicit

    domain = _required(env, "DOMAIN")

    return f"https://{domain}"


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ConfigError(f"{name} is not set (see deploy/README.md)")

    return value


def _positive_int(env: Mapping[str, str], name: str, default: int | None) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        if default is None:
            raise ConfigError(f"{name} is not set (see deploy/README.md)")

        return default

    try:
        value = int(raw)
    except ValueError as error:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from error

    if value <= 0:
        raise ConfigError(f"{name} must be positive, got {value}")

    return value


def _csv(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in env.get(name, "").split(",") if item.strip())
