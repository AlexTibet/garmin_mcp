"""Зависимости, общие для всех обработчиков."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from starlette.requests import Request

from .config import Settings
from .github import GitHubOAuth
from .ratelimit import SlidingWindowRateLimiter
from .store import Store

logger = logging.getLogger("oauth_gate")


@dataclass(frozen=True)
class GateContext:
    settings: Settings
    store: Store
    github: GitHubOAuth
    rate_limiter: SlidingWindowRateLimiter

    def resolve_resource(self, requested: str | None) -> str | None:
        """Приводит параметр resource (RFC 8707) к каноническому адресу /mcp.

        Пустое значение означает «единственный ресурс». Чужой ресурс — None.
        """
        canonical = self.settings.resource
        if not requested:
            return canonical

        accepted = {canonical, canonical + "/", self.settings.issuer, self.settings.issuer + "/"}

        return canonical if requested in accepted else None

    def is_rate_limited(self, request: Request) -> bool:
        return not self.rate_limiter.allow(client_ip(request))


def client_ip(request: Request) -> str:
    # uvicorn доверяет X-Forwarded-For от Caddy, поэтому здесь реальный адрес клиента
    return request.client.host if request.client else "unknown"
