# goauth

Библиотека аутентификации для Go + пример приложения (cmd/server):
пароли argon2id, cookie-сессии, TOTP-2FA, refresh-токены с ротацией и
отзывом семей, OAuth2/OIDC-провайдер (OP) поверх zitadel/oidc, федеративный
вход, HTTP-слой login/register/reset/profile с rate limiting и security
headers. PostgreSQL — единственное внешнее хранилище.

Документация на русском; код и идентификаторы — английские.

- Модель угроз и политика раскрытия: `docs/SECURITY.md`
- Архитектура: `docs/ARCHITECTURE.md`
- Схема и правила БД: `docs/database.md`
- Гейты и тесты: `docs/TESTING.md`

## Что это

Go-модуль `github.com/mastererik/goauth` с публичными пакетами:

| Пакет | Назначение |
|---|---|
| `broker` | Бизнес-логика: регистрация, логин, пароли, TOTP, refresh-ротация, OAuth-линковка |
| `oidc` | OIDC-провайдер (OP) поверх zitadel/oidc v3 + login-seam для web-страниц |
| `web` | HTTP-слой: страницы, cookie-сессии (`__Host-`), security headers, rate limiting, монтаж OP |
| `store` | Driver-free интерфейсы и модели хранилища |
| `store/postgres` | Реализация всех интерфейсов на PostgreSQL (pgxpool + juice) |

Внутренние (без semver, не публичные): `internal/crypto` (argon2id,
AES-GCM конверты, HKDF-субключи), `internal/totp`, `internal/ratelimit`.

`cmd/server` — рабочий пример сборки всего вместе (не библиотека):
env-конфигурация fail-fast, wiring, graceful shutdown.

## Быстрый старт (cmd/server)

```bash
# Схема БД (PostgreSQL 14+). db/schema.sql генерируется из db/schema.hcl
# (`make db-schema-sql`) — руками файл не править; для консистентных ревизий
# Atlas предпочтителен `make db-apply`
psql "$DATABASE_URL" -f db/schema.sql

# Переменные окружения
export DATABASE_URL='postgres://user:pass@localhost:5432/goauth'
export ISSUER='https://auth.example.com'
export BASE_URL='https://auth.example.com'
export APP_MASTER_KEY=$(openssl rand -hex 32)   # 32+ байта, hex или base64
# опционально: APP_MASTER_KEY_ID, APP_MASTER_KEY_PREVIOUS, MAILER=smtp, TRUSTED_PROXIES, TTL-и, argon-параметры

CGO_ENABLED=0 go build -ldflags='-s -w' -o goauth-server ./cmd/server
./goauth-server   # слушает :8080
```

Первый старт сам создаёт активный ключ подписи RS256 (advisory-lock
в БД — безопасно при нескольких инстансах) и при последующих стартах
проверяет расшифровку активного ключа текущим keyring (`EnsureSigningKey`
fail-fast). По умолчанию `MAILER=log`: письма регистрации/сброса
фиксируются в лог без токенов и ссылок; для отправки писем в продакшене
включите `MAILER=smtp` (`SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM`,
`SMTP_USER`, `SMTP_PASS`, `SMTP_TLS_MODE`) либо подключите свой
`broker.Mailer` при программном wiring.

Программный wiring (внешний потребитель реализует потребительские интерфейсы
`broker.EnvelopeKeyring` и `oidc.EnvelopeKeyring`; `broker.Config.Hasher`
опционален — при `nil` создаётся дефолтный argon2id-хешер; готовые адаптеры
поверх `internal/crypto` см. в `cmd/server/main.go`):

```go
db, _ := postgres.Open(ctx, dsn, postgres.PoolConfig{})
svc, _ := broker.NewAuthService(broker.Config{
	BaseURL: baseURL, Mailer: myMailer, Keyring: myBrokerKeyring,
	Users: db, Sessions: db, Refresh: db, EmailTokens: db, Totp: db, BackupCodes: db, Federated: db,
})
provider, storage, _ := oidc.NewProvider(ctx, oidc.Config{
	Issuer: issuer, Broker: svc, Keyring: myOIDCKeyring,
	Users: db, Clients: db, Keys: db, Ephemeral: db, Sessions: db, Refresh: db, Runtime: db,
})
server, _ := web.New(web.Config{ Broker: svc, Provider: provider, Storage: storage, /* ... */ })
mux := http.NewServeMux(); server.Mount(mux)
```

## Компиляция

Требования: Go 1.27+ (директива `go 1.27.0`, toolchain зафиксирован на
go1.27.5; проверено на go1.27.5 windows/amd64), для миграций ниже —
Atlas CLI и PostgreSQL 14+ (проверено на 18). Зависимости подняты до
последних версий (juice v1.27.2, zitadel/oidc v3.55.1, x/time v0.16.0,
pgx v5.13.0); перед bump любой зависимости проверять `go`-директиву в её
`.mod` и синхронно обновлять `go.mod`.

```bash
# Библиотека целиком: все пакеты, vet, тесты
go build ./...
go vet ./...
go test ./...
make check    # единый гейт: fmt-check + vet + build + test + db-validate + db-schema-drift
              # (на Windows без make — команды выше по отдельности)

# Исполняемый сервер (cmd/server): статический обрезанный бинарь, ~18,1 МБ
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o goauth-server ./cmd/server
./goauth-server   # нужны обязательные env из таблицы ниже + применённая схема БД

# Гоночный режим тестов (ключевые пакеты):
go test -race ./web/... ./oidc/... ./broker/... ./internal/...
```

## Миграции (Atlas, PostgreSQL): runbook

Источник истины по схеме — декларативный `db/schema.hcl`;
`db/schema.sql` — сгенерированный артефакт (`make db-schema-sql`),
вручную не редактируется. Миграции в
`db/migrations/` генерируются Atlas'ом, вручную не пишутся и после
применения не редактируются (правка только новой миграцией через diff).
Atlas ведёт журнал ревизий в **отдельной** схеме `atlas_schema_revisions`
(таблица `atlas_schema_revisions.atlas_schema_revisions`) — она не часть
схемы `auth`. Поэтому rollback «дропом одной схемы auth» не работает:
после него `db-apply` считает миграции уже применёнными и не создаёт
схему заново (проверено: после `DROP SCHEMA auth` — «No migration files
to execute»). Полная очистка обязана дропать обе схемы — так делают
`make db-clean-schema` / `make db-reset` (с защитой от случайного
запуска на рабочей базе: разрешены только базы `*_test`/`*_atlas_dev`,
иначе — `GOAUTH_ALLOW_DESTRUCTIVE=yes`).

### (a) Один раз: создать три базы и записать .env

```bash
createdb goauth             # DATABASE_URL            — рабочая БД приложения
createdb goauth_atlas_dev   # ATLAS_DEV_URL           — пустая песочница Atlas для diff
createdb goauth_test        # GOAUTH_TEST_DATABASE_URL — одноразовая БД интеграционных тестов

# .env в корне (в .gitignore). Шаблон: .env.example
DATABASE_URL=postgres://postgres:***@localhost:5432/goauth?sslmode=disable
ATLAS_DEV_URL=postgres://postgres:***@localhost:5432/goauth_atlas_dev?sslmode=disable
GOAUTH_TEST_DATABASE_URL=postgres://postgres:***@localhost:5432/goauth_test?sslmode=disable

# Atlas CLI: официальный бинарь в PATH или go install ariga.io/atlas/cmd/atlas@latest;
# если бинарь не в PATH — make ATLAS=/path/to/atlas db-apply
set -a; source .env; set +a
```

Сервер и make сам `.env` не читают — перед любой командой ниже переменные
нужно загрузить в окружение (`set -a; source .env; set +a`).

### (b) Первый запуск и проверка

```bash
make db-apply         # применяет миграции на DATABASE_URL
make db-status        # ожидаемо: Current Version = 20261217073118, Pending Files: 0
make db-inspect       # дамп живой схемы (atlas schema inspect) — что реально в БД
make db-schema-diff   # живая БД против db/schema.hcl: ожидаемо "Schemas are synced"
make db-verify        # агрегат: db-inspect + db-schema-diff + db-status
```

`make db-init` = `db-apply` + `db-verify` одним вызовом (сами базы
он не создаёт — это работа оператора, см. шаг (a)).

### (c) Изменение схемы

```bash
# правите db/schema.hcl, затем:
make db-schema-sql    # перегенерировать db/schema.sql из HCL (не редактировать вручную)
make db-diff MIGRATION_NAME=<имя>   # на ATLAS_DEV_URL -> db/migrations/<timestamp>_*.sql + atlas.sum
                      # СГЕНЕРИРОВАННЫЙ SQL ПРОСМОТРЕТЬ перед коммитом
make db-apply         # применяет новую миграцию
make db-schema-diff   # ожидаемо пустой вывод ("Schemas are synced")
make db-status        # Pending Files: 0
```

Коммит: `db/schema.hcl` + перегенерированный `db/schema.sql` +
новая миграция + `atlas.sum` одним коммитом.

### (d) Rollback: полная очистка/сброс

ВНИМАНИЕ — уничтожает все данные в целевой базе:

```bash
make db-clean-schema  # DROP SCHEMA auth + atlas_schema_revisions (только *_test/*_atlas_dev)
make db-reset         # то же + повторное применение миграций с нуля
# намеренный сброс рабочей базы: GOAUTH_ALLOW_DESTRUCTIVE=yes make db-reset
```

Быстрый первый запуск без Atlas (локально): `psql "$DATABASE_URL" -f
db/schema.sql` создаёт схему `auth` со всеми таблицами сразу
(`db/schema.sql` сгенерирован из `db/schema.hcl`, править нельзя —
менять HCL и перегенерировать `make db-schema-sql`). Учтите:
Atlas применённые так миграции не знает, для консистентности предпочитайте
`make db-apply`.

Типичные проблемы:

- `checksum mismatch` после checkout на Windows: файлы миграций обязаны
  быть LF (`.gitattributes`: `*.sql` и `db/migrations/atlas.sum` уже с
  `eol=lf`). Если содержимое не менялось, а только EOL — `atlas migrate
  hash --env goauth --config file://db/atlas.hcl` и закоммитить новый
  `atlas.sum`; если содержимое реально правили — не rehash'ить, нужна
  новая forward-миграция.
- После дропа только `auth` и `db-apply` выводит «No migration files
  to execute», а таблиц нет: журнал ревизий остался в
  `atlas_schema_revisions`. Лечится `make db-clean-schema` + `make db-apply`.
- `db-diff`/`db-schema-diff` жалуются на dev-базу: `ATLAS_DEV_URL` должен
  указывать на отдельную пустую одноразовую БД, не на рабочую.
- `db-schema-diff` требует ПУСТУЮ dev-базу: если она жалуется
  «connected database is not clean: found schema
  atlas_schema_revisions» — в `ATLAS_DEV_URL` остались ревизии Atlas
  (например, после `db-diff`/apply). Очистите dev-базу (drop схем `auth`
  и `atlas_schema_revisions`) и повторите. Рабочая БД при этом может
  содержать журнал ревизий — он исключается (`--exclude
  "atlas_schema_revisions.*"` уже в таргете).
- `db-schema-diff` не пуст после `db-apply`: причину искать в `schema.hcl`
  (типы, дефолты, partial-индексы, UNLOGGED) и перегенерировать миграцию
  до коммита; на ещё не боевой чистой базе допустимо `make db-reset`.
- `db-diff` пуст, но схема «не та» (например, после ручного ALTER TABLE):
  `atlas migrate diff` не смотрит в живую БД — начинать с `make db-inspect`
  (что реально в БД), затем `make db-schema-diff` (БД против desired).
  Компенсация — новой forward-миграцией, `atlas schema apply` не используется.
- На этом хосте MSYS make не наследует экспортированные переменные:
  передавать явно — `make db-verify DATABASE_URL=... ATLAS_DEV_URL=...`
  (или `env VAR=... make ...`).
- Интеграционные тесты миграциями не являются: отдельный
  `GOAUTH_TEST_DATABASE_URL`, одноразовая БД (пересоздаёт схему `auth`),
  запускать с `-p 1` (см. `docs/TESTING.md`).

## Переменные окружения cmd/server

| Переменная | Обязательна | Дефолт | Смысл |
|---|---|---|---|
| `DATABASE_URL` | да | — | DSN PostgreSQL |
| `ISSUER` | да | — | issuer OIDC (`http(s)`); схема, host и эффективный порт обязаны совпадать с `BASE_URL` |
| `BASE_URL` | да | — | абсолютный `http(s)` URL приложения (ссылки писем); схема, host и порт обязаны совпадать с `ISSUER` |
| `APP_MASTER_KEY` | да | — | мастер-ключ конвертов (hex/base64, ≥32 байт) |
| `APP_MASTER_KEY_ID` | нет | `master` | id активного ключа keyring |
| `APP_MASTER_KEY_PREVIOUS` | нет | пусто | предыдущие мастер-ключи `key_id1:key1,key_id2:key2` (≥32 байт каждый, без коллизии с `APP_MASTER_KEY_ID`) для ротации ключей конвертов |
| `ACCESS_TTL` | нет | `15m` | TTL access-токена (окно отзыва) |
| `REFRESH_TTL` | нет | `720h` | TTL refresh (30 дней) |
| `REFRESH_GRACE` | нет | `10s` | grace повторного использования refresh |
| `SESSION_ABSOLUTE_TTL` | нет | `24h` | абсолютный TTL сессии |
| `SESSION_IDLE_TTL` | нет | `12h` | idle-таймаут сессии |
| `TRUSTED_PROXIES` | нет | пусто | IP/CIDR через запятую для X-Forwarded-For; парсинг принимает любой валидный IP или CIDR, иначе fail-fast при старте (агрегация клиентских IPv6 в `internal/ratelimit` — по /64) |
| `TELEGRAM_BOT_TOKEN` | нет | пусто | резервируется для legacy widget API в `broker`; браузерный Telegram OIDC настраивается через `OAUTH_TELEGRAM_*` (`KIND=telegram`) |
| `TOTP_ISSUER` | нет | `goauth` | issuer в otpauth-URI |
| `MAILER` | нет | `log` | отправка писем: `log` (dev, без токенов в логах) или `smtp` |
| `SMTP_HOST` | при `MAILER=smtp` | пусто | hostname или IP SMTP-сервера (без порта) |
| `SMTP_PORT` | нет | `587` | порт SMTP (`1..65535`) |
| `SMTP_FROM` | при `MAILER=smtp` | пусто | адрес отправителя (валидный RFC 5322 email, без CR/LF) |
| `SMTP_USER` / `SMTP_PASS` | нет | пусто | логин и пароль SMTP AUTH (задаются либо оба, либо оба пусты) |
| `SMTP_TLS_MODE` | нет | `starttls` | режим TLS: `starttls` или `smtps` (implicit TLS, минимум TLS 1.2) |
| `ARGON_MEMORY_KIB` / `ARGON_ITERATIONS` / `ARGON_PARALLELISM` | нет | 19456/2/1 | параметры argon2id |
| `PASSWORD_SEMAPHORE_CAP` | нет | `2` | предел параллельных хэширований |
| `OAUTH_PROVIDER_IDS` | нет | пусто | список id внешних провайдеров через запятую (порядок сохраняется); префиксы id (`OAUTH_<PREFIX>_`) обязаны быть уникальными (`Google,google` — ошибка при старте) |
| `PASSWORD_AUTH_DISABLED` | нет | `false` | `true` закрывает регистрацию, подтверждение email, сброс и смену пароля (404) и парольный вход для всех, кроме `PASSWORD_LOGIN_EMAILS`; внешние провайдеры и TOTP после них работают |
| `PASSWORD_LOGIN_EMAILS` | нет | пусто | email через запятую, у которых при `PASSWORD_AUTH_DISABLED=true` остаётся парольный вход (админ на время миграции сайтов); пусто — форма пароля скрыта полностью |
| `OAUTH_TRUST_EMAIL_PROVIDER_IDS` | нет | пусто | список id из `OAUTH_PROVIDER_IDS` через запятую, которым разрешена линковка по подтверждённому email (fail-fast на неизвестный id или `telegram`; для `facebook` игнорируется) |
| `OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS` | нет | пусто | список id из `OAUTH_PROVIDER_IDS` через запятую, для новых аккаунтов которых `sub` = upstream `subject` (fail-fast на неизвестный id) |
| `OAUTH_SIGNUP_PROVIDER_IDS` | нет | пусто | список id из `OAUTH_PROVIDER_IDS` через запятую, которым разрешено создавать новый аккаунт; провайдеры вне списка только входят в существующий аккаунт (попытка signup → `signup_denied`); пусто — signup разрешён всем; пример: `google` — регистрация только через Google |
| `OAUTH_<ID>_*` | `CLIENT_ID` — да; `AUTH_URL`/`TOKEN_URL` — для non-OIDC | см. `docs/INTEGRATION.md` | переменные провайдера `<ID>`: `KIND` (`google`/`github`/`telegram`/`oidc`/`oauth2`), `ISSUER`, `AUTH_URL`, `TOKEN_URL`, `JWKS_URL`, `USERINFO_URL`, `EMAILS_URL`, `SCOPES`, `OIDC`; для OIDC с `ISSUER` пустые `AUTH_URL`/`TOKEN_URL`/`JWKS_URL` дотягиваются через discovery; callback всегда `BASE_URL/oauth/<id>/callback` |
| `UPSTREAM_TIMEOUT` | нет | `10s` | лимит одного upstream-вызова внешнего провайдера (token exchange, userinfo, emails, JWKS, стартовый OIDC discovery); пусто/`0` — дефолт, отрицательное — fail-fast |
| `HTTP_READ_HEADER_TIMEOUT` / `HTTP_READ_TIMEOUT` / `HTTP_WRITE_TIMEOUT` / `HTTP_IDLE_TIMEOUT` / `HTTP_SHUTDOWN_TIMEOUT` | нет | 10s/30s/60s/2m/10s | таймауты http.Server и drain |

Секреты передаются только через env; локальный `.env` в корне проекта
в .gitignore и в репозиторий не попадает (сервер сам `.env` не читает —
значения нужно загрузить в окружение, см. «Миграции»).

## Ограничения (текущие)

- Только публичные (public) OIDC-клиенты; confidential-клиенты — этап 7.
- Rate limits в памяти процесса: один инстанс. Горизонтальное
  масштабирование требует внешнего limiter'а или sticky-балансировки.
- QR-код на странице TOTP не генерируется (критерии выбора библиотеки
  не выполнены — см. `docs/SECURITY.md` §6): секрет и otpauth-URI
  показываются текстом.
- Токены `typ=JWT` вместо RFC 9068 `at+jwt` — ограничение zitadel/oidc
  (детали и guidance для resource-серверов: `docs/SECURITY.md` §4).
- Деятельность OP и линковка персистентны в PostgreSQL (переживают
  рестарт); pending-TOTP логины для прямого `/login` живут в памяти
  процесса (TTL 5 минут — рестарт = повторный вход), а 2FA-шаг внутри
  OIDC-флоу (`request_id`) персистит `password_user_sub` в
  `auth.oidc_runtime_states` и переживает рестарт.

## Разработка

```bash
make check            # gofmt + vet + build + test
go test -race ./...
GOAUTH_TEST_DATABASE_URL=... go test -tags integration ./store/... ./oidc/...
```

56 модулей в графе зависимостей (`go list -m all`, включая корневой модуль). Go 1.27+ (директива
`go 1.27.0`, toolchain зафиксирован на go1.27.5).
