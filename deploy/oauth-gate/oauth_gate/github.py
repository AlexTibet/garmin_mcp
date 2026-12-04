"""Вход через GitHub OAuth: нужен только числовой id пользователя."""

from __future__ import annotations

from urllib.parse import urlencode

import httpx

AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
ACCESS_TOKEN_URL = "https://github.com/login/oauth/access_token"
USER_URL = "https://api.github.com/user"
REQUEST_TIMEOUT_SECONDS = 10.0


class GitHubLoginError(Exception):
    """GitHub не подтвердил вход. Текст безопасен для логов: без токенов и кодов."""


class GitHubOAuth:
    def __init__(
        self,
        client_id: str,
        client_secret: str,
        callback_url: str,
        http_client: httpx.AsyncClient,
    ):
        self._client_id = client_id
        self._client_secret = client_secret
        self._callback_url = callback_url
        self._http = http_client

    def authorize_url(self, state: str) -> str:
        # Пустой scope: публичного профиля с id достаточно, доступ к репозиториям не нужен
        query = urlencode(
            {
                "client_id": self._client_id,
                "redirect_uri": self._callback_url,
                "state": state,
                "scope": "",
                "allow_signup": "false",
            }
        )

        return f"{AUTHORIZE_URL}?{query}"

    async def fetch_user_id(self, code: str) -> int:
        """Меняет код GitHub на токен, читает id пользователя и забывает токен."""
        github_token = await self._exchange_code(code)

        response = await self._http.get(
            USER_URL,
            headers={
                "Authorization": f"Bearer {github_token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        if response.status_code != 200:
            raise GitHubLoginError(f"GitHub /user returned HTTP {response.status_code}")

        user_id = response.json().get("id")
        # bool — подкласс int, его отсекаем явно
        if not isinstance(user_id, int) or isinstance(user_id, bool):
            raise GitHubLoginError("GitHub /user response has no numeric id")

        return user_id

    async def _exchange_code(self, code: str) -> str:
        response = await self._http.post(
            ACCESS_TOKEN_URL,
            data={
                "client_id": self._client_id,
                "client_secret": self._client_secret,
                "code": code,
                "redirect_uri": self._callback_url,
            },
            headers={"Accept": "application/json"},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        if response.status_code != 200:
            raise GitHubLoginError(f"GitHub token exchange returned HTTP {response.status_code}")

        payload = response.json()
        token = payload.get("access_token")
        if not isinstance(token, str) or not token:
            # GitHub отвечает 200 с полем error, например bad_verification_code
            raise GitHubLoginError(f"GitHub token exchange failed: {payload.get('error', 'no token')}")

        return token
