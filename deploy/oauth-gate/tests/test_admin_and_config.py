"""Админ-команды и чтение настроек из окружения."""

from __future__ import annotations

import pytest

from conftest import login, register, verify

from oauth_gate.__main__ import main
from oauth_gate.config import DEFAULT_ALLOWED_REDIRECT_URIS, ConfigError, Settings

BASE_ENV = {
    "DOMAIN": "1-2-3-4.sslip.io",
    "GITHUB_CLIENT_ID": "id",
    "GITHUB_CLIENT_SECRET": "secret",
    "ALLOWED_GITHUB_ID": "63358719",
}


def test_revoke_all_cli(client, store, tmp_path, monkeypatch, capsys):
    registered = register(client)
    tokens = login(client, registered)
    monkeypatch.setenv("OAUTH_DB_PATH", str(tmp_path / "gate.sqlite3"))

    assert main(["revoke-all"]) == 0
    assert "Revoked 2 active token(s)" in capsys.readouterr().out
    assert verify(client, tokens["access_token"]).status_code == 401


def test_list_and_delete_client_cli(client, tmp_path, monkeypatch, capsys):
    registered = register(client)
    tokens = login(client, registered)
    monkeypatch.setenv("OAUTH_DB_PATH", str(tmp_path / "gate.sqlite3"))

    assert main(["list-clients"]) == 0
    output = capsys.readouterr().out
    assert registered.client_id in output
    assert "Claude" in output
    assert registered.client_secret not in output

    assert main(["delete-client", registered.client_id]) == 0
    assert verify(client, tokens["access_token"]).status_code == 401
    assert main(["delete-client", registered.client_id]) == 1


def test_settings_from_env():
    settings = Settings.from_env(BASE_ENV)
    assert settings.issuer == "https://1-2-3-4.sslip.io"
    assert settings.resource == "https://1-2-3-4.sslip.io/mcp"
    assert settings.github_callback_url == "https://1-2-3-4.sslip.io/github/callback"
    assert settings.allowed_github_id == 63358719
    assert settings.allowed_redirect_uris == DEFAULT_ALLOWED_REDIRECT_URIS


def test_settings_custom_redirects_and_ttls():
    settings = Settings.from_env(
        {
            **BASE_ENV,
            "OAUTH_ALLOWED_REDIRECT_URIS": " https://a.example/cb , https://b.example/cb ",
            "ACCESS_TOKEN_TTL_SECONDS": "600",
            "REFRESH_TOKEN_TTL_SECONDS": "86400",
        }
    )
    assert settings.allowed_redirect_uris == ("https://a.example/cb", "https://b.example/cb")
    assert settings.access_token_ttl_seconds == 600
    assert settings.refresh_token_ttl_seconds == 86400


@pytest.mark.parametrize(
    "overrides",
    [
        {"GITHUB_CLIENT_ID": ""},
        {"GITHUB_CLIENT_SECRET": " "},
        {"ALLOWED_GITHUB_ID": ""},
        {"ALLOWED_GITHUB_ID": "AlexTibet"},
        {"DOMAIN": ""},
        {"ACCESS_TOKEN_TTL_SECONDS": "-1"},
    ],
)
def test_settings_reject_missing_or_invalid_values(overrides):
    with pytest.raises(ConfigError):
        Settings.from_env({**BASE_ENV, **overrides})
