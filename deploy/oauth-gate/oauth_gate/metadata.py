"""Метаданные для обнаружения: RFC 9728 (ресурс) и RFC 8414 (сервер авторизации)."""

from __future__ import annotations

from starlette.requests import Request
from starlette.responses import JSONResponse

from .client_auth import SUPPORTED_AUTH_METHODS
from .context import GateContext

METADATA_CACHE_HEADERS = {"Cache-Control": "public, max-age=3600"}


class MetadataEndpoints:
    def __init__(self, context: GateContext):
        self._settings = context.settings

    async def protected_resource(self, _request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "resource": self._settings.resource,
                "authorization_servers": [self._settings.issuer],
                "bearer_methods_supported": ["header"],
                "resource_name": "Garmin MCP",
            },
            headers=METADATA_CACHE_HEADERS,
        )

    async def authorization_server(self, _request: Request) -> JSONResponse:
        issuer = self._settings.issuer

        return JSONResponse(
            {
                "issuer": issuer,
                "authorization_endpoint": f"{issuer}/authorize",
                "token_endpoint": f"{issuer}/token",
                "registration_endpoint": f"{issuer}/register",
                "revocation_endpoint": f"{issuer}/revoke",
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": list(SUPPORTED_AUTH_METHODS),
                "revocation_endpoint_auth_methods_supported": list(SUPPORTED_AUTH_METHODS),
                "authorization_response_iss_parameter_supported": True,
            },
            headers=METADATA_CACHE_HEADERS,
        )
