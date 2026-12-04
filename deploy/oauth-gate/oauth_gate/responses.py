"""Общие ответы: ошибки OAuth в JSON и простые HTML-страницы для браузера."""

from __future__ import annotations

from html import escape
from typing import Any, Mapping

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

# RFC 6749, раздел 5.1: ответы с токенами и ошибками не кешируются
NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}


class OAuthError(Exception):
    """Ошибка протокола, которую клиент получает как JSON (RFC 6749, раздел 5.2)."""

    def __init__(
        self,
        error: str,
        description: str,
        status_code: int = 400,
        headers: Mapping[str, str] | None = None,
    ):
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        self.status_code = status_code
        self.headers = dict(headers or {})


def json_no_store(content: Mapping[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(dict(content), status_code=status_code, headers=NO_STORE_HEADERS)


async def oauth_error_handler(_request: Request, error: Exception) -> JSONResponse:
    assert isinstance(error, OAuthError)
    response = json_no_store(
        {"error": error.error, "error_description": error.description},
        status_code=error.status_code,
    )
    response.headers.update(error.headers)

    return response


def html_page(title: str, message: str, status_code: int) -> HTMLResponse:
    body = (
        "<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{escape(title)}</title></head>"
        "<body style=\"font-family: system-ui, sans-serif; max-width: 32rem; margin: 4rem auto; padding: 0 1rem\">"
        f"<h1>{escape(title)}</h1><p>{escape(message)}</p></body></html>"
    )

    return HTMLResponse(body, status_code=status_code, headers=NO_STORE_HEADERS)
