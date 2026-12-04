"""Аутентификация клиента на /token и /revoke (RFC 6749, раздел 2.3)."""

from __future__ import annotations

import base64
import binascii
from typing import Mapping
from urllib.parse import unquote

from starlette.datastructures import Headers

from .responses import OAuthError
from .security import secret_matches
from .store import Client, Store

AUTH_METHOD_NONE = "none"
AUTH_METHOD_SECRET_POST = "client_secret_post"
AUTH_METHOD_SECRET_BASIC = "client_secret_basic"
SUPPORTED_AUTH_METHODS = (AUTH_METHOD_NONE, AUTH_METHOD_SECRET_POST, AUTH_METHOD_SECRET_BASIC)
SECRET_AUTH_METHODS = frozenset({AUTH_METHOD_SECRET_POST, AUTH_METHOD_SECRET_BASIC})


def authenticate_client(headers: Headers, form: Mapping[str, str], store: Store) -> Client:
    """Возвращает клиента или бросает invalid_client.

    Способы client_secret_post и client_secret_basic взаимозаменяемы:
    секрет один и тот же, важно лишь, чтобы он был предъявлен ровно один раз.
    """
    basic = _parse_basic_credentials(headers)
    form_client_id = _form_value(form, "client_id")
    form_secret = _form_value(form, "client_secret")

    if basic is not None and form_secret:
        raise OAuthError("invalid_request", "client credentials sent in more than one way")

    if basic is not None:
        client_id, presented_secret = basic
        if form_client_id and form_client_id != client_id:
            raise OAuthError("invalid_request", "client_id does not match Authorization header")
    else:
        client_id, presented_secret = form_client_id, form_secret

    challenge = {"WWW-Authenticate": 'Basic realm="oauth-gate"'} if basic is not None else {}
    if not client_id:
        raise OAuthError("invalid_client", "client authentication required", 401, challenge)

    client = store.get_client(client_id)
    if client is None or not _secret_is_acceptable(client, presented_secret):
        raise OAuthError("invalid_client", "client authentication failed", 401, challenge)

    return client


def _secret_is_acceptable(client: Client, presented_secret: str) -> bool:
    if client.auth_method not in SECRET_AUTH_METHODS:
        # Публичный клиент: секрета у него нет, предъявлять нечего
        return not presented_secret

    if client.secret_hash is None or not presented_secret:
        return False

    return secret_matches(presented_secret, client.secret_hash)


def _parse_basic_credentials(headers: Headers) -> tuple[str, str] | None:
    authorization = headers.get("authorization", "")
    scheme, _, encoded = authorization.partition(" ")
    if scheme.lower() != "basic":
        return None

    try:
        decoded = base64.b64decode(encoded.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as error:
        raise OAuthError("invalid_client", "malformed Basic credentials", 401) from error

    client_id, separator, secret = decoded.partition(":")
    if not separator:
        raise OAuthError("invalid_client", "malformed Basic credentials", 401)

    # RFC 6749, раздел 2.3.1: id и секрет перед base64 кодируются как form-urlencoded
    return unquote(client_id.replace("+", " ")), unquote(secret.replace("+", " "))


def _form_value(form: Mapping[str, str], name: str) -> str:
    return form.get(name, "")
