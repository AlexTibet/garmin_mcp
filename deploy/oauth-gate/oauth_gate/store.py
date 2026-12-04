"""Хранилище шлюза в SQLite.

Все секреты (client_secret, коды, токены, state для GitHub) хранятся только
в виде SHA-256-хешей: утечка файла базы не даёт рабочих учётных данных.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    client_id      TEXT PRIMARY KEY,
    secret_hash    TEXT,
    auth_method    TEXT NOT NULL,
    redirect_uris  TEXT NOT NULL,
    grant_types    TEXT NOT NULL,
    client_name    TEXT,
    created_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_authorizations (
    state_hash      TEXT PRIMARY KEY,
    client_id       TEXT NOT NULL,
    redirect_uri    TEXT NOT NULL,
    code_challenge  TEXT NOT NULL,
    client_state    TEXT,
    scope           TEXT,
    resource        TEXT NOT NULL,
    expires_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS authorization_codes (
    code_hash       TEXT PRIMARY KEY,
    client_id       TEXT NOT NULL,
    redirect_uri    TEXT NOT NULL,
    code_challenge  TEXT NOT NULL,
    scope           TEXT,
    resource        TEXT NOT NULL,
    subject         TEXT NOT NULL,
    family_id       TEXT NOT NULL,
    expires_at      INTEGER NOT NULL,
    used_at         INTEGER
);

CREATE TABLE IF NOT EXISTS tokens (
    token_hash  TEXT PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
    family_id   TEXT NOT NULL,
    client_id   TEXT NOT NULL,
    scope       TEXT,
    resource    TEXT NOT NULL,
    subject     TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    rotated_at  INTEGER,
    revoked_at  INTEGER
);

CREATE INDEX IF NOT EXISTS tokens_family_idx ON tokens (family_id);
"""

# Использованные коды держим дольше срока жизни, чтобы распознать повтор
USED_CODE_RETENTION_SECONDS = 24 * 3600


class TokenKind(str, Enum):
    ACCESS = "access"
    REFRESH = "refresh"


@dataclass(frozen=True)
class Client:
    client_id: str
    secret_hash: str | None
    auth_method: str
    redirect_uris: tuple[str, ...]
    grant_types: tuple[str, ...]
    client_name: str | None
    created_at: int


@dataclass(frozen=True)
class PendingAuthorization:
    client_id: str
    redirect_uri: str
    code_challenge: str
    client_state: str | None
    scope: str | None
    resource: str
    expires_at: int


@dataclass(frozen=True)
class AuthorizationCode:
    client_id: str
    redirect_uri: str
    code_challenge: str
    scope: str | None
    resource: str
    subject: str
    family_id: str
    expires_at: int


@dataclass(frozen=True)
class TokenRecord:
    kind: TokenKind
    family_id: str
    client_id: str
    scope: str | None
    resource: str
    subject: str
    created_at: int
    expires_at: int


class CodeRedemption(Enum):
    REDEEMED = "redeemed"
    UNKNOWN = "unknown"
    EXPIRED = "expired"
    REUSED = "reused"


class RefreshRotation(Enum):
    ROTATED = "rotated"
    INVALID = "invalid"
    REUSED = "reused"


class Store:
    def __init__(self, path: str, clock: Callable[[], float] = time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA busy_timeout = 5000")
        if path != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.executescript(SCHEMA)

    def now(self) -> int:
        return int(self._clock())

    def close(self) -> None:
        self._connection.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                yield self._connection
            except BaseException:
                self._connection.execute("ROLLBACK")
                raise
            self._connection.execute("COMMIT")

    # --- клиенты (RFC 7591) ---

    def create_client_if_capacity(self, client: Client, max_clients: int) -> bool:
        """Сохраняет клиента, если лимит не исчерпан. Проверка и вставка атомарны."""
        with self._transaction() as db:
            (count,) = db.execute("SELECT COUNT(*) FROM clients").fetchone()
            if count >= max_clients:
                return False

            db.execute(
                "INSERT INTO clients VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    client.client_id,
                    client.secret_hash,
                    client.auth_method,
                    json.dumps(list(client.redirect_uris)),
                    json.dumps(list(client.grant_types)),
                    client.client_name,
                    client.created_at,
                ),
            )

            return True

    def get_client(self, client_id: str) -> Client | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()

        return _client_from_row(row) if row else None

    def list_clients(self) -> list[Client]:
        with self._lock:
            rows = self._connection.execute("SELECT * FROM clients ORDER BY created_at").fetchall()

        return [_client_from_row(row) for row in rows]

    def delete_client(self, client_id: str) -> bool:
        with self._transaction() as db:
            db.execute("UPDATE tokens SET revoked_at = ? WHERE client_id = ?", (self.now(), client_id))
            db.execute("DELETE FROM pending_authorizations WHERE client_id = ?", (client_id,))
            db.execute("DELETE FROM authorization_codes WHERE client_id = ?", (client_id,))
            deleted = db.execute("DELETE FROM clients WHERE client_id = ?", (client_id,)).rowcount

        return deleted > 0

    # --- ожидающие входа через GitHub запросы ---

    def save_pending_authorization(self, state_hash: str, pending: PendingAuthorization) -> None:
        with self._transaction() as db:
            db.execute(
                "INSERT INTO pending_authorizations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    state_hash,
                    pending.client_id,
                    pending.redirect_uri,
                    pending.code_challenge,
                    pending.client_state,
                    pending.scope,
                    pending.resource,
                    pending.expires_at,
                ),
            )

    def take_pending_authorization(self, state_hash: str) -> PendingAuthorization | None:
        """Извлекает и удаляет запрос: state одноразовый. Просроченный не возвращается."""
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM pending_authorizations WHERE state_hash = ?", (state_hash,)
            ).fetchone()
            if row is None:
                return None

            db.execute("DELETE FROM pending_authorizations WHERE state_hash = ?", (state_hash,))

        if row["expires_at"] <= self.now():
            return None

        return PendingAuthorization(
            client_id=row["client_id"],
            redirect_uri=row["redirect_uri"],
            code_challenge=row["code_challenge"],
            client_state=row["client_state"],
            scope=row["scope"],
            resource=row["resource"],
            expires_at=row["expires_at"],
        )

    # --- коды авторизации ---

    def save_authorization_code(self, code_hash: str, code: AuthorizationCode) -> None:
        with self._transaction() as db:
            db.execute(
                "INSERT INTO authorization_codes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                (
                    code_hash,
                    code.client_id,
                    code.redirect_uri,
                    code.code_challenge,
                    code.scope,
                    code.resource,
                    code.subject,
                    code.family_id,
                    code.expires_at,
                ),
            )

    def redeem_authorization_code(
        self, code_hash: str
    ) -> tuple[CodeRedemption, AuthorizationCode | None]:
        """Помечает код использованным.

        Повторное предъявление кода отзывает всё, что по нему выдано
        (RFC 9700, раздел 4.2.4).
        """
        now = self.now()
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM authorization_codes WHERE code_hash = ?", (code_hash,)
            ).fetchone()
            if row is None:
                return CodeRedemption.UNKNOWN, None

            if row["used_at"] is not None:
                _revoke_family(db, row["family_id"], now)

                return CodeRedemption.REUSED, None

            if row["expires_at"] <= now:
                return CodeRedemption.EXPIRED, None

            db.execute(
                "UPDATE authorization_codes SET used_at = ? WHERE code_hash = ?", (now, code_hash)
            )

        return CodeRedemption.REDEEMED, AuthorizationCode(
            client_id=row["client_id"],
            redirect_uri=row["redirect_uri"],
            code_challenge=row["code_challenge"],
            scope=row["scope"],
            resource=row["resource"],
            subject=row["subject"],
            family_id=row["family_id"],
            expires_at=row["expires_at"],
        )

    # --- токены ---

    def save_tokens(self, tokens: list[tuple[str, TokenRecord]]) -> None:
        with self._transaction() as db:
            db.executemany(
                "INSERT INTO tokens VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
                [
                    (
                        token_hash,
                        record.kind.value,
                        record.family_id,
                        record.client_id,
                        record.scope,
                        record.resource,
                        record.subject,
                        record.created_at,
                        record.expires_at,
                    )
                    for token_hash, record in tokens
                ],
            )

    def find_active_token(self, token_hash: str, kind: TokenKind) -> TokenRecord | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM tokens WHERE token_hash = ? AND kind = ?"
                " AND revoked_at IS NULL AND rotated_at IS NULL AND expires_at > ?",
                (token_hash, kind.value, self.now()),
            ).fetchone()

        return _token_from_row(row) if row else None

    def rotate_refresh_token(
        self, token_hash: str, client_id: str
    ) -> tuple[RefreshRotation, TokenRecord | None]:
        """Гасит refresh-токен перед выдачей нового.

        Повторное использование уже заменённого токена означает, что его
        украли (или клиент сломан), поэтому отзывается всё семейство.
        """
        now = self.now()
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM tokens WHERE token_hash = ? AND kind = 'refresh'", (token_hash,)
            ).fetchone()
            if row is None or row["client_id"] != client_id or row["revoked_at"] is not None:
                return RefreshRotation.INVALID, None

            if row["rotated_at"] is not None:
                _revoke_family(db, row["family_id"], now)

                return RefreshRotation.REUSED, None

            if row["expires_at"] <= now:
                return RefreshRotation.INVALID, None

            db.execute("UPDATE tokens SET rotated_at = ? WHERE token_hash = ?", (now, token_hash))

        return RefreshRotation.ROTATED, _token_from_row(row)

    def revoke_token_family(self, token_hash: str, client_id: str) -> bool:
        """Отзывает семейство, к которому относится токен (RFC 7009)."""
        with self._transaction() as db:
            row = db.execute(
                "SELECT family_id, client_id FROM tokens WHERE token_hash = ?", (token_hash,)
            ).fetchone()
            if row is None or row["client_id"] != client_id:
                return False

            _revoke_family(db, row["family_id"], self.now())

            return True

    def revoke_all_tokens(self) -> int:
        with self._transaction() as db:
            db.execute("DELETE FROM pending_authorizations")
            db.execute("UPDATE authorization_codes SET used_at = COALESCE(used_at, ?)", (self.now(),))

            return db.execute(
                "UPDATE tokens SET revoked_at = ? WHERE revoked_at IS NULL AND expires_at > ?",
                (self.now(), self.now()),
            ).rowcount

    def prune_expired(self) -> None:
        now = self.now()
        with self._transaction() as db:
            db.execute("DELETE FROM pending_authorizations WHERE expires_at <= ?", (now,))
            db.execute(
                "DELETE FROM authorization_codes WHERE expires_at <= ?",
                (now - USED_CODE_RETENTION_SECONDS,),
            )
            # Семейство удаляем целиком, только когда истёк последний его токен:
            # иначе пропадёт след заменённого refresh-токена и повтор не распознать
            db.execute(
                "DELETE FROM tokens WHERE family_id IN ("
                " SELECT family_id FROM tokens GROUP BY family_id HAVING MAX(expires_at) <= ?)",
                (now,),
            )


def _revoke_family(db: sqlite3.Connection, family_id: str, now: int) -> None:
    db.execute(
        "UPDATE tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL",
        (now, family_id),
    )


def _client_from_row(row: sqlite3.Row) -> Client:
    return Client(
        client_id=row["client_id"],
        secret_hash=row["secret_hash"],
        auth_method=row["auth_method"],
        redirect_uris=tuple(json.loads(row["redirect_uris"])),
        grant_types=tuple(json.loads(row["grant_types"])),
        client_name=row["client_name"],
        created_at=row["created_at"],
    )


def _token_from_row(row: sqlite3.Row) -> TokenRecord:
    return TokenRecord(
        kind=TokenKind(row["kind"]),
        family_id=row["family_id"],
        client_id=row["client_id"],
        scope=row["scope"],
        resource=row["resource"],
        subject=row["subject"],
        created_at=row["created_at"],
        expires_at=row["expires_at"],
    )
