"""Авторизация: /authorize отправляет на GitHub, /github/callback выдаёт код клиенту."""

from __future__ import annotations

from urllib.parse import urlencode

import httpx
from starlette.datastructures import QueryParams
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from .context import GateContext, logger
from .github import GitHubLoginError
from .registration import GRANT_AUTHORIZATION_CODE
from .responses import NO_STORE_HEADERS, html_page
from .security import hash_secret, is_valid_s256_challenge, new_token
from .store import AuthorizationCode, PendingAuthorization

MAX_STATE_LENGTH = 512
MAX_SCOPE_LENGTH = 256


class AuthorizationEndpoints:
    def __init__(self, context: GateContext):
        self._context = context

    async def authorize(self, request: Request) -> Response:
        if self._context.is_rate_limited(request):
            return html_page("Слишком много запросов", "Подождите минуту и попробуйте снова.", 429)

        params = request.query_params
        client = self._context.store.get_client(params.get("client_id", ""))
        redirect_uri = params.get("redirect_uri", "")
        # Пока клиент и redirect_uri не подтверждены, перенаправлять нельзя (RFC 6749, 4.1.2.1)
        if client is None:
            return html_page("Неизвестный клиент", "Подключите коннектор в Claude заново.", 400)

        if (
            redirect_uri not in client.redirect_uris
            or redirect_uri not in self._context.settings.allowed_redirect_uris
        ):
            return html_page("Неверный адрес возврата", "redirect_uri не зарегистрирован.", 400)

        client_state = params.get("state")
        resource = self._context.resolve_resource(params.get("resource"))
        error = self._validate_request(params, client.grant_types, resource)
        if error is not None or resource is None:
            code, description = error or ("invalid_target", "unknown resource")

            return self._redirect_to_client(
                redirect_uri, {"error": code, "error_description": description}, client_state
            )

        github_state = new_token()
        pending = PendingAuthorization(
            client_id=client.client_id,
            redirect_uri=redirect_uri,
            code_challenge=params["code_challenge"],
            client_state=client_state,
            scope=params.get("scope") or None,
            resource=resource,
            expires_at=self._context.store.now() + self._context.settings.pending_authorization_ttl_seconds,
        )
        self._context.store.save_pending_authorization(hash_secret(github_state), pending)

        return RedirectResponse(
            self._context.github.authorize_url(github_state), status_code=302, headers=NO_STORE_HEADERS
        )

    @staticmethod
    def _validate_request(
        params: QueryParams, grant_types: tuple[str, ...], resource: str | None
    ) -> tuple[str, str] | None:
        """Возвращает (error, description) для ответа клиенту или None, если запрос корректен."""
        if params.get("response_type") != "code":
            return "unsupported_response_type", "only response_type=code is supported"

        if GRANT_AUTHORIZATION_CODE not in grant_types:
            return "unauthorized_client", "client is not registered for authorization_code"

        if params.get("code_challenge_method") != "S256":
            return "invalid_request", "PKCE with code_challenge_method=S256 is required"

        if not is_valid_s256_challenge(params.get("code_challenge", "")):
            return "invalid_request", "malformed code_challenge"

        if len(params.get("state", "")) > MAX_STATE_LENGTH or len(params.get("scope", "")) > MAX_SCOPE_LENGTH:
            return "invalid_request", "state or scope is too long"

        if resource is None:
            return "invalid_target", "unknown resource"

        return None

    async def github_callback(self, request: Request) -> Response:
        params = request.query_params
        pending = self._context.store.take_pending_authorization(hash_secret(params.get("state", "")))
        if pending is None:
            return html_page("Ссылка устарела", "Начните подключение в Claude заново.", 400)

        if params.get("error"):
            # Пользователь отказался на странице GitHub
            return self._redirect_to_client(
                pending.redirect_uri,
                {"error": "access_denied", "error_description": "GitHub login was cancelled"},
                pending.client_state,
            )

        github_code = params.get("code")
        if not github_code:
            return html_page("Ошибка входа", "GitHub не вернул код авторизации.", 400)

        try:
            github_user_id = await self._context.github.fetch_user_id(github_code)
        except (GitHubLoginError, httpx.HTTPError, ValueError) as error:
            logger.warning("GitHub login failed: %s", _describe(error))
            return html_page("Ошибка входа", "Не удалось проверить вход через GitHub. Попробуйте ещё раз.", 502)

        if github_user_id != self._context.settings.allowed_github_id:
            logger.warning("access denied for GitHub user id %d", github_user_id)
            return html_page("Доступ запрещён", "Этот аккаунт GitHub не может подключаться к серверу.", 403)

        authorization_code = self._issue_authorization_code(pending, github_user_id)
        logger.info("issued authorization code for GitHub user id %d", github_user_id)

        return self._redirect_to_client(pending.redirect_uri, {"code": authorization_code}, pending.client_state)

    def _issue_authorization_code(self, pending: PendingAuthorization, github_user_id: int) -> str:
        store = self._context.store
        store.prune_expired()

        code = new_token()
        store.save_authorization_code(
            hash_secret(code),
            AuthorizationCode(
                client_id=pending.client_id,
                redirect_uri=pending.redirect_uri,
                code_challenge=pending.code_challenge,
                scope=pending.scope,
                resource=pending.resource,
                subject=f"github:{github_user_id}",
                family_id=new_token(),
                expires_at=store.now() + self._context.settings.authorization_code_ttl_seconds,
            ),
        )

        return code

    def _redirect_to_client(self, redirect_uri: str, params: dict[str, str], state: str | None) -> RedirectResponse:
        query = dict(params)
        if state is not None:
            query["state"] = state
        # RFC 9207: клиент сверяет издателя, это защищает от mix-up атак
        query["iss"] = self._context.settings.issuer
        separator = "&" if "?" in redirect_uri else "?"

        return RedirectResponse(f"{redirect_uri}{separator}{urlencode(query)}", status_code=302, headers=NO_STORE_HEADERS)


def _describe(error: Exception) -> str:
    # Текст httpx-ошибок может содержать URL с параметрами, поэтому пишем только тип
    if isinstance(error, GitHubLoginError):
        return str(error)

    return type(error).__name__

