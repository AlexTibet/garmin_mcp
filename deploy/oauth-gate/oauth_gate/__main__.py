"""Командная строка шлюза.

    python -m oauth_gate serve                 # запуск сервера (по умолчанию в контейнере)
    python -m oauth_gate list-clients          # зарегистрированные клиенты
    python -m oauth_gate delete-client <id>    # удалить клиента и отозвать его токены
    python -m oauth_gate revoke-all            # отозвать все токены (Claude попросит войти заново)
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import datetime, timezone

from .config import ConfigError, Settings, database_path_from
from .store import Store

DEFAULT_PORT = 9000


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="oauth_gate", description="OAuth 2.1 gate for Garmin MCP")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="run the HTTP server")
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=int(os.getenv("OAUTH_GATE_PORT", DEFAULT_PORT)))
    commands.add_parser("list-clients", help="show registered OAuth clients")
    delete = commands.add_parser("delete-client", help="delete a client and revoke its tokens")
    delete.add_argument("client_id")
    commands.add_parser("revoke-all", help="revoke every issued token")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.command == "serve":
        return _serve(args.host, args.port)

    # Админ-командам нужна только база, GitHub-настройки не требуются
    store = Store(database_path_from(os.environ))
    try:
        if args.command == "list-clients":
            return _list_clients(store)

        if args.command == "delete-client":
            return _delete_client(store, args.client_id)

        return _revoke_all(store)
    finally:
        store.close()


def _serve(host: str, port: int) -> int:
    import uvicorn

    from .app import create_app

    try:
        settings = Settings.from_env()
    except ConfigError as error:
        print(f"oauth-gate: {error}", file=sys.stderr)
        return 2

    app = create_app(settings, Store(settings.database_path))
    # Gate доступен только из docker-сети через Caddy, поэтому X-Forwarded-For
    # можно доверять. Access-лог выключен: в query-строках коды и state.
    uvicorn.run(app, host=host, port=port, proxy_headers=True, forwarded_allow_ips="*", access_log=False)

    return 0


def _list_clients(store: Store) -> int:
    clients = store.list_clients()
    if not clients:
        print("No registered clients.")
        return 0

    for client in clients:
        created = datetime.fromtimestamp(client.created_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        print(f"{client.client_id}  {created}  {client.auth_method:<20} {client.client_name or '-'}")
        print(f"    redirect_uris: {', '.join(client.redirect_uris)}")

    return 0


def _delete_client(store: Store, client_id: str) -> int:
    if not store.delete_client(client_id):
        print(f"Client {client_id} not found.", file=sys.stderr)
        return 1

    print(f"Client {client_id} deleted, its tokens revoked.")

    return 0


def _revoke_all(store: Store) -> int:
    revoked = store.revoke_all_tokens()
    print(f"Revoked {revoked} active token(s). Claude will ask to log in again.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
