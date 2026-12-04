"""Динамическая регистрация клиентов (RFC 7591)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse

from .client_auth import AUTH_METHOD_SECRET_BASIC, SECRET_AUTH_METHODS, SUPPORTED_AUTH_METHODS
from .context import GateContext, logger
from .responses import OAuthError, json_no_store
from .security import hash_secret, new_token
from .store import Client

GRANT_AUTHORIZATION_CODE = "authorization_code"
GRANT_REFRESH_TOKEN = "refresh_token"
SUPPORTED_GRANT_TYPES = (GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN)
MAX_REQUEST_BYTES = 16 * 1024
MAX_CLIENT_NAME_LENGTH = 100
MAX_REDIRECT_URIS = 10


@dataclass(frozen=True)
class ClientMetadata:
    redirect_uris: tuple[str, ...]
    auth_method: str
    grant_types: tuple[str, ...]
    client_name: str | None


class RegistrationEndpoint:
    def __init__(self, context: GateContext):
        self._context = context

    async def register(self, request: Request) -> JSONResponse:
        if self._context.is_rate_limited(request):
            raise OAuthError("temporarily_unavailable", "too many requests", 429)

        metadata = self._parse_metadata(await _read_json_object(request))
        client_secret = new_token() if metadata.auth_method in SECRET_AUTH_METHODS else None
        client = Client(
            client_id=new_token(),
            secret_hash=hash_secret(client_secret) if client_secret else None,
            auth_method=metadata.auth_method,
            redirect_uris=metadata.redirect_uris,
            grant_types=metadata.grant_types,
            client_name=metadata.client_name,
            created_at=self._context.store.now(),
        )

        max_clients = self._context.settings.max_registered_clients
        if not self._context.store.create_client_if_capacity(client, max_clients):
            logger.warning("registration refused: limit of %d clients reached", max_clients)
            raise OAuthError(
                "invalid_client_metadata",
                "client registration limit reached; remove old clients with delete-client",
            )

        logger.info("registered client %r (%s)", client.client_name, client.auth_method)

        return json_no_store(_registration_response(client, client_secret), status_code=201)

    def _parse_metadata(self, body: dict[str, Any]) -> ClientMetadata:
        response_types = body.get("response_types")
        if response_types is not None and response_types != ["code"]:
            raise OAuthError("invalid_client_metadata", "only response_types [\"code\"] is supported")

        return ClientMetadata(
            redirect_uris=self._parse_redirect_uris(body.get("redirect_uris")),
            auth_method=_parse_auth_method(body.get("token_endpoint_auth_method")),
            grant_types=_parse_grant_types(body.get("grant_types")),
            client_name=_parse_client_name(body.get("client_name")),
        )

    def _parse_redirect_uris(self, value: Any) -> tuple[str, ...]:
        if not isinstance(value, list) or not value or len(value) > MAX_REDIRECT_URIS:
            raise OAuthError("invalid_redirect_uri", "redirect_uris must be a non-empty list")

        allowed = self._context.settings.allowed_redirect_uris
        for uri in value:
            if not isinstance(uri, str) or uri not in allowed:
                raise OAuthError("invalid_redirect_uri", "redirect_uri is not in the allowlist")

        return tuple(dict.fromkeys(value))


async def _read_json_object(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > MAX_REQUEST_BYTES:
        raise OAuthError("invalid_client_metadata", "request body too large")

    try:
        body = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise OAuthError("invalid_client_metadata", "body must be JSON") from error

    if not isinstance(body, dict):
        raise OAuthError("invalid_client_metadata", "body must be a JSON object")

    return body


def _parse_auth_method(value: Any) -> str:
    # RFC 7591, раздел 2: по умолчанию client_secret_basic
    if value is None:
        return AUTH_METHOD_SECRET_BASIC

    if value not in SUPPORTED_AUTH_METHODS:
        raise OAuthError("invalid_client_metadata", "unsupported token_endpoint_auth_method")

    return value


def _parse_grant_types(value: Any) -> tuple[str, ...]:
    # По RFC 7591 по умолчанию только authorization_code, но без refresh_token
    # Claude пришлось бы заново входить через GitHub каждый час
    if value is None:
        return SUPPORTED_GRANT_TYPES

    if not isinstance(value, list) or any(grant not in SUPPORTED_GRANT_TYPES for grant in value):
        raise OAuthError("invalid_client_metadata", "unsupported grant_types")

    if GRANT_AUTHORIZATION_CODE not in value:
        raise OAuthError("invalid_client_metadata", "grant_types must include authorization_code")

    return tuple(dict.fromkeys(value))


def _parse_client_name(value: Any) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise OAuthError("invalid_client_metadata", "client_name must be a string")

    return value.strip()[:MAX_CLIENT_NAME_LENGTH] or None


def _registration_response(client: Client, client_secret: str | None) -> dict[str, Any]:
    response: dict[str, Any] = {
        "client_id": client.client_id,
        "client_id_issued_at": client.created_at,
        "redirect_uris": list(client.redirect_uris),
        "token_endpoint_auth_method": client.auth_method,
        "grant_types": list(client.grant_types),
        "response_types": ["code"],
    }
    if client.client_name:
        response["client_name"] = client.client_name

    if client_secret:
        response["client_secret"] = client_secret
        response["client_secret_expires_at"] = 0

    return response
