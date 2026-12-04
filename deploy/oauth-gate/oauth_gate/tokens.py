"""Выдача, отзыв и проверка токенов: /token, /revoke и внутренний /verify."""

from __future__ import annotations

from typing import Any, Mapping
from urllib.parse import parse_qsl

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .client_auth import authenticate_client
from .context import GateContext, logger
from .registration import GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN
from .responses import NO_STORE_HEADERS, OAuthError, json_no_store
from .security import hash_secret, new_token, pkce_s256_matches
from .store import (
    Client,
    CodeRedemption,
    RefreshRotation,
    TokenKind,
    TokenRecord,
)

FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"
MAX_FORM_BYTES = 16 * 1024

Form = Mapping[str, str]


class TokenEndpoints:
    def __init__(self, context: GateContext):
        self._context = context

    async def token(self, request: Request) -> JSONResponse:
        if self._context.is_rate_limited(request):
            raise OAuthError("temporarily_unavailable", "too many requests", 429)

        form = await _read_form(request)
        client = authenticate_client(request.headers, form, self._context.store)
        grant_type = _form_text(form, "grant_type")

        if grant_type == GRANT_AUTHORIZATION_CODE:
            return self._exchange_authorization_code(client, form)

        if grant_type == GRANT_REFRESH_TOKEN:
            return self._refresh(client, form)

        raise OAuthError("unsupported_grant_type", "grant_type must be authorization_code or refresh_token")

    async def revoke(self, request: Request) -> Response:
        if self._context.is_rate_limited(request):
            raise OAuthError("temporarily_unavailable", "too many requests", 429)

        form = await _read_form(request)
        client = authenticate_client(request.headers, form, self._context.store)
        token = _form_text(form, "token")
        if not token:
            raise OAuthError("invalid_request", "token is required")

        if self._context.store.revoke_token_family(hash_secret(token), client.client_id):
            logger.info("token family revoked by client")

        # RFC 7009, раздел 2.2: на неизвестный токен тоже отвечаем 200
        return Response(status_code=200, headers=NO_STORE_HEADERS)

    async def verify(self, request: Request) -> Response:
        """Проверка для forward_auth в Caddy: 200 пропускает запрос к MCP, 401 запускает OAuth."""
        token = _bearer_token(request)
        if token is None:
            return self._unauthorized(error=None)

        record = self._context.store.find_active_token(hash_secret(token), TokenKind.ACCESS)
        if record is None or record.resource != self._context.settings.resource:
            return self._unauthorized(error="invalid_token")

        return Response(status_code=200, headers={"Cache-Control": "no-store"})

    def _unauthorized(self, error: str | None) -> Response:
        challenge = f'Bearer resource_metadata="{self._context.settings.resource_metadata_url}"'
        # RFC 6750, раздел 3.1: без предъявленного токена код ошибки не указывается
        if error is not None:
            challenge += f', error="{error}"'

        return JSONResponse(
            {"error": error or "unauthorized"},
            status_code=401,
            headers={"WWW-Authenticate": challenge, "Cache-Control": "no-store"},
        )

    def _exchange_authorization_code(self, client: Client, form: Form) -> JSONResponse:
        code = _form_text(form, "code")
        redirect_uri = _form_text(form, "redirect_uri")
        code_verifier = _form_text(form, "code_verifier")
        if not code or not redirect_uri or not code_verifier:
            raise OAuthError("invalid_request", "code, redirect_uri and code_verifier are required")

        outcome, authorization = self._context.store.redeem_authorization_code(hash_secret(code))
        if outcome is CodeRedemption.REUSED:
            logger.warning("authorization code reuse detected; issued tokens revoked")

        if authorization is None:
            raise OAuthError("invalid_grant", "authorization code is invalid, expired or already used")

        if authorization.client_id != client.client_id or authorization.redirect_uri != redirect_uri:
            raise OAuthError("invalid_grant", "authorization code was issued to another client or redirect_uri")

        if not pkce_s256_matches(code_verifier, authorization.code_challenge):
            raise OAuthError("invalid_grant", "PKCE verification failed")

        self._require_same_resource(form, authorization.resource)

        return self._issue_tokens(
            client,
            family_id=authorization.family_id,
            scope=authorization.scope,
            resource=authorization.resource,
            subject=authorization.subject,
        )

    def _refresh(self, client: Client, form: Form) -> JSONResponse:
        if GRANT_REFRESH_TOKEN not in client.grant_types:
            raise OAuthError("unauthorized_client", "client is not registered for refresh_token")

        refresh_token = _form_text(form, "refresh_token")
        if not refresh_token:
            raise OAuthError("invalid_request", "refresh_token is required")

        token_hash = hash_secret(refresh_token)
        # Проверяем параметры до ротации, чтобы ошибка в запросе не сожгла рабочий токен
        current = self._context.store.find_active_token(token_hash, TokenKind.REFRESH)
        if current is not None and current.client_id == client.client_id:
            _require_scope_subset(_form_text(form, "scope"), current.scope)
            self._require_same_resource(form, current.resource)

        outcome, previous = self._context.store.rotate_refresh_token(token_hash, client.client_id)
        if outcome is RefreshRotation.REUSED:
            logger.warning("refresh token reuse detected; token family revoked")

        if previous is None:
            raise OAuthError("invalid_grant", "refresh token is invalid, expired or revoked")

        return self._issue_tokens(
            client,
            family_id=previous.family_id,
            scope=previous.scope,
            resource=previous.resource,
            subject=previous.subject,
        )

    def _require_same_resource(self, form: Form, bound_resource: str) -> None:
        requested = _form_text(form, "resource")
        if requested and self._context.resolve_resource(requested) != bound_resource:
            raise OAuthError("invalid_target", "resource does not match the authorization")

    def _issue_tokens(
        self, client: Client, *, family_id: str, scope: str | None, resource: str, subject: str
    ) -> JSONResponse:
        settings = self._context.settings
        now = self._context.store.now()
        access_token = new_token()
        refresh_token = new_token() if GRANT_REFRESH_TOKEN in client.grant_types else None

        def record(kind: TokenKind, ttl_seconds: int) -> TokenRecord:
            return TokenRecord(
                kind=kind,
                family_id=family_id,
                client_id=client.client_id,
                scope=scope,
                resource=resource,
                subject=subject,
                created_at=now,
                expires_at=now + ttl_seconds,
            )

        tokens = [(hash_secret(access_token), record(TokenKind.ACCESS, settings.access_token_ttl_seconds))]
        if refresh_token is not None:
            tokens.append((hash_secret(refresh_token), record(TokenKind.REFRESH, settings.refresh_token_ttl_seconds)))
        self._context.store.save_tokens(tokens)

        body: dict[str, Any] = {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": settings.access_token_ttl_seconds,
        }
        if refresh_token is not None:
            body["refresh_token"] = refresh_token

        if scope:
            body["scope"] = scope

        return json_no_store(body)


async def _read_form(request: Request) -> Form:
    """Разбирает application/x-www-form-urlencoded без python-multipart.

    RFC 6749, раздел 3.2: параметры не должны повторяться.
    """
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type != FORM_CONTENT_TYPE:
        raise OAuthError("invalid_request", f"Content-Type must be {FORM_CONTENT_TYPE}")

    raw = await request.body()
    if len(raw) > MAX_FORM_BYTES:
        raise OAuthError("invalid_request", "request body too large")

    try:
        pairs = parse_qsl(raw.decode("utf-8"), keep_blank_values=True, strict_parsing=False)
    except UnicodeDecodeError as error:
        raise OAuthError("invalid_request", "request body must be UTF-8") from error

    form: dict[str, str] = {}
    for name, value in pairs:
        if name in form:
            raise OAuthError("invalid_request", f"parameter {name} is repeated")
        form[name] = value

    return form


def _form_text(form: Form, name: str) -> str:
    return form.get(name, "")


def _bearer_token(request: Request) -> str | None:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    token = token.strip()

    return token if scheme.lower() == "bearer" and token else None


def _require_scope_subset(requested: str, granted: str | None) -> None:
    if requested and not set(requested.split()) <= set((granted or "").split()):
        raise OAuthError("invalid_scope", "requested scope exceeds the original grant")
