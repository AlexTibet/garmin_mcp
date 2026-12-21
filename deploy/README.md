# Свой Garmin MCP на сервере DigitalOcean

Схема: Claude → `https://<IP>.sslip.io/mcp` → Caddy (HTTPS) → oauth-gate (проверяет OAuth-токен) → garmin-mcp → Garmin Connect.

Вход в коннектор — через OAuth 2.1 с логином GitHub. Пускают только один аккаунт GitHub (проверяется числовой id из `ALLOWED_GITHUB_ID`, по умолчанию `63358719` — AlexTibet). Claude регистрируется сам (Dynamic Client Registration), поэтому client id и secret в Claude вводить не нужно.

Удаление и правка данных в Garmin отключены. Чтение и отправка тренировок на часы работают.

Все наши файлы лежат в папке `deploy/` ветки `deploy`. Файлы оригинального проекта не тронуты, поэтому обновления из основного репозитория вливаются без конфликтов.

## 1. На сервере

```bash
git clone -b deploy https://github.com/AlexTibet/garmin_mcp.git
cd garmin_mcp/deploy
./setup.sh     # создаст .env (он в .gitignore) и покажет адрес коннектора и callback для GitHub
```

Откройте порты 80 и 443, если включён файрвол:

```bash
ufw allow 80,443/tcp
```

В DigitalOcean проверьте ещё раздел Networking → Firewalls, если пользуетесь им.

## 2. GitHub OAuth App

1. Откройте https://github.com/settings/applications/new.
2. Заполните:
   - Application name: `Garmin MCP`
   - Homepage URL: `https://<DOMAIN>` (DOMAIN — из `.env`, например `https://167-172-169-184.sslip.io`)
   - Authorization callback URL: `https://<DOMAIN>/github/callback`
   - Enable Device Flow — не отмечайте.
3. Нажмите **Register application**, затем **Generate a new client secret**.
4. Впишите оба значения в `deploy/.env`:

```
GITHUB_CLIENT_ID=Ov23li...
GITHUB_CLIENT_SECRET=...
ALLOWED_GITHUB_ID=63358719
```

Свой id GitHub можно узнать так: `curl -s https://api.github.com/users/<логин> | grep '"id"'`.

## 3. Один раз войти в Garmin

```bash
docker compose build
docker compose run --rm --entrypoint garmin-mcp-auth garmin-mcp
```

Введите email, пароль и код MFA, если он включён. Токены сохранятся в Docker-томе, пароль на сервере не хранится.
Токены живут около 6 месяцев. Когда истекут, повторите эту команду с `--force-reauth` в конце.

## 4. Запуск

```bash
docker compose up -d
docker compose logs -f caddy      # ждём "certificate obtained successfully"
```

Проверка: `curl -i https://<DOMAIN>/mcp` должен вернуть `401` с заголовком `www-authenticate: Bearer resource_metadata=…`.

## 5. Подключение к Claude

claude.ai → Настройки → Коннекторы → «Добавить свой коннектор» (Add custom connector):

- Название: `Garmin`
- URL: `https://<DOMAIN>/mcp` (его показывает `./setup.sh`)
- Advanced settings (OAuth Client ID и Secret) оставьте пустыми.

Нажмите **Connect**: откроется GitHub, войдите своим аккаунтом и разрешите доступ. После этого коннектор работает и в мобильном приложении. Claude сам продлевает доступ, повторный вход нужен примерно раз в 30 дней простоя.

## Переход со старой схемы (секретный адрес)

```bash
cd garmin_mcp
git pull --no-rebase --no-edit origin deploy
cd deploy
./setup.sh     # удалит SECRET_PATH и добавит поля GitHub в .env
```

Затем шаги 2 и 4 (`docker compose up -d --build --force-recreate`), удалите в Claude старый коннектор и добавьте новый по шагу 5.

## Обновление

1. На GitHub в форке переключитесь на ветку `main` и нажмите **Sync fork**.
2. На сервере выполните:

```bash
cd garmin_mcp
git pull --no-rebase --no-edit origin main
cd deploy && docker compose up -d --build
```

## Дополнительный сайт: Home Assistant

В `Caddyfile` есть второй сайт `ha.167-172-169-184.sslip.io`: это Home Assistant домашнего хаба. Он доступен через обратный SSH-туннель на `167.172.169.184:8123` (служба `ha-tunnel` на хабе, пользователь `hatunnel` на сервере).

Доступ только через Outline: Caddy пропускает лишь запросы с `remote_ip` самого сервера, остальным отвечает 403. Нужно правило файрвола: `ufw allow from 172.20.0.0/16 to 167.172.169.184 port 8123 proto tcp`.

## Обслуживание

- Отозвать все выданные токены (Claude попросит войти заново): `docker compose exec oauth-gate python -m oauth_gate revoke-all`
- Список зарегистрированных клиентов: `docker compose exec oauth-gate python -m oauth_gate list-clients`
- Удалить лишнего клиента: `docker compose exec oauth-gate python -m oauth_gate delete-client <client_id>`
- Сменить внутренний токен между Caddy и garmin-mcp: `./setup.sh --rotate-mcp-token`, затем `docker compose up -d --force-recreate garmin-mcp caddy`
- Если утёк GitHub client secret: сгенерируйте новый на странице OAuth App, обновите `.env` и выполните `docker compose up -d oauth-gate`.
- Проверить вход в Garmin: `docker compose exec garmin-mcp python -c "import urllib.request;print(urllib.request.urlopen('http://localhost:8000/readyz').read())"`

## Если что-то не так

- Сертификат не выдаётся: закрыт порт 80 или 443, либо его занимает другой сервис (`ss -tlnp | grep -E ':80|:443'`).
- GitHub пишет «redirect_uri is not associated with this application»: callback URL в OAuth App не совпадает с `https://<DOMAIN>/github/callback`.
- После входа в GitHub страница «Доступ запрещён»: вошли не тем аккаунтом GitHub или неверный `ALLOWED_GITHUB_ID`.
- oauth-gate перезапускается: `docker compose logs oauth-gate` — обычно не заполнены `GITHUB_CLIENT_ID` или `GITHUB_CLIENT_SECRET`.
- Claude пишет об ошибке подключения: проверьте `docker compose logs caddy`, `docker compose logs oauth-gate` и `docker compose logs garmin-mcp`.
- Garmin отвечает 401 или 403: повторите шаг 3 с `--force-reauth`.
