"""Сборка Starlette-приложения из обработчиков."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from .authorization import AuthorizationEndpoints
from .config import Settings
from .context import GateContext
from .github import GitHubOAuth
from .metadata import MetadataEndpoints
from .ratelimit import SlidingWindowRateLimiter
from .registration import RegistrationEndpoint
from .responses import OAuthError, oauth_error_handler
from .store import Store
from .tokens import TokenEndpoints


def create_app(settings: Settings, store: Store, http_client: httpx.AsyncClient | None = None) -> Starlette:
    """Собирает приложение. ``http_client`` подменяется в тестах, чтобы не ходить в GitHub."""
    owns_http_client = http_client is None
    github_http = http_client or httpx.AsyncClient()
    context = GateContext(
        settings=settings,
        store=store,
        github=GitHubOAuth(
            client_id=settings.github_client_id,
            client_secret=settings.github_client_secret,
            callback_url=settings.github_callback_url,
            http_client=github_http,
        ),
        rate_limiter=SlidingWindowRateLimiter(settings.rate_limit_per_minute),
    )

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        store.prune_expired()
        yield
        if owns_http_client:
            await github_http.aclose()

    return Starlette(
        routes=_routes(context),
        exception_handlers={OAuthError: oauth_error_handler},
        lifespan=lifespan,
    )


def _routes(context: GateContext) -> list[Route]:
    metadata = MetadataEndpoints(context)
    registration = RegistrationEndpoint(context)
    authorization = AuthorizationEndpoints(context)
    tokens = TokenEndpoints(context)

    return [
        # RFC 9728: и корневой адрес, и вариант с путём ресурса /mcp
        Route("/.well-known/oauth-protected-resource", metadata.protected_resource),
        Route("/.well-known/oauth-protected-resource/mcp", metadata.protected_resource),
        # RFC 8414 и OIDC Discovery; часть клиентов ищет их и с суффиксом /mcp
        Route("/.well-known/oauth-authorization-server", metadata.authorization_server),
        Route("/.well-known/oauth-authorization-server/mcp", metadata.authorization_server),
        Route("/.well-known/openid-configuration", metadata.authorization_server),
        Route("/.well-known/openid-configuration/mcp", metadata.authorization_server),
        Route("/register", registration.register, methods=["POST"]),
        Route("/authorize", authorization.authorize, methods=["GET"]),
        Route("/github/callback", authorization.github_callback, methods=["GET"]),
        Route("/token", tokens.token, methods=["POST"]),
        Route("/revoke", tokens.revoke, methods=["POST"]),
        # Внутренние адреса: Caddy наружу их не пропускает
        # forward_auth всегда спрашивает методом GET
        Route("/verify", tokens.verify, methods=["GET"]),
        Route("/healthz", _healthz, methods=["GET"]),
    ]


async def _healthz(_request: Request) -> PlainTextResponse:
    return PlainTextResponse("ok")
