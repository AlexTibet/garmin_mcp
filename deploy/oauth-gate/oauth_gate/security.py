"""Криптографические примитивы: случайные токены, хеши, PKCE."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

TOKEN_BYTES = 32

# RFC 7636, раздел 4.1: verifier — 43..128 символов из unreserved-набора
_CODE_VERIFIER_PATTERN = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
# S256-challenge — base64url без паддинга от SHA-256, ровно 43 символа
_S256_CHALLENGE_PATTERN = re.compile(r"^[A-Za-z0-9\-_]{43}$")


def new_token() -> str:
    """Непрозрачный случайный токен (256 бит)."""
    return secrets.token_urlsafe(TOKEN_BYTES)


def hash_secret(value: str) -> str:
    """SHA-256 от секрета; в базе хранятся только такие хеши.

    Токены высокоэнтропийные, поэтому соль и медленный KDF не нужны.
    """
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def secret_matches(candidate: str, expected_hash: str) -> bool:
    """Сравнение секрета с сохранённым хешем за постоянное время."""
    return hmac.compare_digest(hash_secret(candidate), expected_hash)


def is_valid_s256_challenge(challenge: str) -> bool:
    return bool(_S256_CHALLENGE_PATTERN.fullmatch(challenge))


def pkce_s256_matches(code_verifier: str, code_challenge: str) -> bool:
    if not _CODE_VERIFIER_PATTERN.fullmatch(code_verifier):
        return False

    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    return hmac.compare_digest(computed, code_challenge)
