# AGENTS.md — goAuth Project Code Requirements

Библиотека авторизации и OIDC-провайдера на Go: локальный вход, брокер
внешних OAuth2-провайдеров, OIDC поверх zitadel, встроенный Web UI.
Для поиска по коду и понимания структуры сначала вызывай codegraph_*.
grep только если CodeGraph вернул пусто.

## Документация (on-demand, не в постоянный context)

| Файл | Содержание |
|---|---|
| `docs/ARCHITECTURE.md` | Фактическая структура, поток авторизации, токены/сессии, restart-семантика oidc |
| `docs/SECURITY.md` | Модель угроз, инварианты безопасности, известные отклонения (typ=JWT, QR-fallback), политика раскрытия уязвимостей |
| `docs/database.md` | Правила БД: `id BIGINT` у всех таблиц, именование, ограничения, индексы |
| `docs/TESTING.md` | Гейты, интеграционные тесты (DSN из env, `-p 1`), результаты Conformance Suite v5.3.5 |
| `README.md` | Что это, quickstart wiring, таблица env-конфига, ограничения |
| `db/schema.hcl` / `db/atlas.hcl` | Desired schema (единственный источник истины; `db/schema.sql` — сгенерированный артефакт) / Atlas-конфиг; миграции генерируются `atlas migrate diff`, вручную не пишутся |
| `Makefile` | `check` (единственный гейт этапов), `db-diff`, `db-apply`, `build` |

## Размещение md-файлов (конвенция)

- **Проектные доки** (ARCHITECTURE, SECURITY, TESTING, database) — в `docs/`, коммитятся; `README.md` — в корне.
- **Личные/рабочие md** (планы фаз, отчёты, заметки, fix-plan) — в `.hermes/plans/` (не коммитятся).
- **Секреты и runtime-материалы** (`.env`, ключи, дампы базы, реальные токены) — НЕ коммитятся и НЕ кладутся в `docs/`; секреты только из окружения.

## Ключевые пакеты

```
broker/            # публичный: AuthService (Register/Login/Refresh/Reset/Change),
                   # строгий linking, OAuth2+PKCE, Mailer-интерфейс, Telegram verify
oidc/              # публичный: zitadel/oidc/v3 OP + наш op.Storage-адаптер,
                   # ключи RS256 из БД, login-seam поверх broker (VerifyPassword/VerifyTOTP/FinalizeLogin)
web/               # публичный: ServeMux, handlers login/2FA/register/reset/profile,
                   # middleware (CSP без inline, no-store, rate limit, MaxBytes), сессии
store/             # публичный, driver-free: модели + интерфейсы (User/Client/Session/
                   # Ephemeral/Key/EmailToken/Refresh/Totp/OIDCRuntime/FederatedIdentity)
store/postgres/    # реализация store: juice XML-мапперы (//go:embed), pgxpool
internal/crypto/   # НЕ публичный: argon2id PHC + канальный семафор, AES-256-GCM конверт + HKDF
internal/totp/     # НЕ публичный: обёртка над pquerna/otp, backup-коды, lockout/anti-replay
internal/ratelimit/# НЕ публичный: Registry поверх x/time/rate без тикера
cmd/server/        # пример бинаря: env fail-fast конфиг, wiring всего, graceful shutdown
db/                # schema.sql + atlas.hcl (без docker-compose: локальная PostgreSQL)
```

- Публичная поверхность минимальна: крипто/TOTP/ratelimit-примитивы живут в `internal/` без semver-обязательств; публично только сценарии (`broker`, `oidc`, `web`, `store`).
- Зависимости только вниз: `web` → `broker`/`oidc` → интерфейсы `store`; `store/postgres` реализует интерфейсы `store` и подключается (wiring) в `cmd/server`; `internal/*` не импортируется наружу; без циклических импортов.
- Один пакет — одна ответственность. Интерфейсы объявляются у потребителя или в driver-free `store/`; pgx/juice импорты в `store/` запрещены.
- Правило `internal/*`: за пределы модуля `internal` не утекает — это
  гарантирует сам Go (импорт `internal/` из другого модуля невозможен).
  Внутри модуля `broker`/`oidc`/`web` используют `internal/*` как детали
  реализации (или через потребительские интерфейсы `EnvelopeKeyring` /
  `PasswordHasher`). Критерий D1b выполнен: в экспортируемых сигнатурах
  (`broker`/`oidc`/`web`/`store`) нет типов `internal/*` — внешние
  потребители подключаются без доступа к `internal/*`. Новые
  `internal/*`-типы в публичных сигнатурах запрещены.

## Язык и стиль

- Документация — на русском; код, имена переменных, функций, типов — на английском.

## Go-требования

- `go.mod`: директива `go 1.27.0` + `toolchain go1.27.5` — минимум поднят по требованию владельца (ниже 1.25 нельзя, выше можно), фиксированный toolchain даёт воспроизводимые сборки. Локально проверено на `go1.27.5`.
- Зависимости держатся на последних версиях (juice v1.27.2, zitadel/oidc v3.55.1, x/time v0.16.0, pgx v5.13.0, go-jose v4.1.9). Перед bump проверять `go`-директиву в `.mod` новой версии и сразу править код при breaking-изменениях API (пример: juice v1.27 требует явный `manager` в `ExecContext/QueryContext` и `Configuration.Statement` вместо `GetStatement`). Транзитивные модули, которые ничем не импортируются (MVS-ограниченные `x/net`, `x/tools` и т.п.), насильно не поднимать — go.mod от этого только раздувается.
- EOL: LF во всём репозитории. `.gitattributes` содержит `* text=auto eol=lf` (плюс явные строки для `*.go`/`*.xml`/`*.sql`/`atlas.sum`); `text=auto` определяет содержимое автоматически, поэтому бинарные файлы (они отсечены `.gitignore`) не нормализуются. Новые текстовые файлы коммитить только с LF; при переносе файлов с CRLF — `git add --renormalize .`. Локальный `core.autocrlf` на это не влияет: правило из `.gitattributes` приоритетнее.
- `gofmt` пуст перед коммитом (без правила LF `gofmt -l` шумит на CRLF); `go vet ./...` — ноль предупреждений; `go mod tidy` перед коммитом.

## Concurrency, память и фоновые горутины

- Бюджет проекта: 10–15 МБ RAM в простое (цель дизайна; idle RSS запущенного сервиса отдельно не измерялся — не выдавать за измеренное).
- Собственных тикеров и воркеров НЕТ: `NewTicker`/`time.Tick` в своём коде запрещены, очистка истёкшего — ленивая внутри методов store, истечение проверяется при валидации.
- Известные служебные горутины зависимостей — норма и учитываются в RSS: health-check pgxpool (`HealthCheckPeriod` выставлен 5 мин) и `database/sql` (`connectionOpener`). `ConnMaxIdleTime` в `database/sql` не задаём (idle закрывает pgxpool).
- Пул БД: `MaxConns: 3`, `MinConns: 0`, `MaxConnIdleTime: 1m`.
- Каждая долгоживущая горутина принимает `context.Context` и соблюдает `ctx.Done()` (пример: ожидание семафора argon2 — `select` с отменой).
- Graceful shutdown (`cmd/server`): SIGINT/SIGTERM → drain HTTP → close DB. Каналы: отправитель закрывает, буферизация обоснована, только `select`.

## Обработка ошибок

- Никаких `panic()` в production-коде (исключение — фатальная инициализация в `main`, где процесс завершается сам).
- Каждая ошибка: `fmt.Errorf("context: %w", err)`; доменные ошибки — sentinel'ы через `errors.Is/As`, не строковые сравнения.
- Сетевые вызовы и запросы к БД: `context.WithTimeout`; наружу — generic-тексты без внутренних деталей, секретов и токенов в логах нет (даже в log-mailer из `cmd/server`).
- Логирование: `log/slog` (structured); `_ = err` — только с комментарием.

## Безопасность (ОБЯЗАТЕЛЬНО; полное описание — docs/SECURITY.md)

- Пароли: argon2id, PHC-строка с параметрами внутри (`$argon2id$v=19$m=…,t=…,p=…$…`), rehash при логине; длина входа ограничена (256 байт) ДО хеширования; параллельные вычисления ограничены канальным семафором (дефолт cap=2); несуществующий пользователь — dummy-verify теми же параметрами; наружу один generic-error.
- Конверт шифрования: AES-256-GCM `version|key_id|nonce|ct`, AAD = таблица|колонка|id строки (для однофайловых секретов — purpose), субключи на назначения через HKDF из мастер-ключа; ротация мастер-ключа — новый `key_id`.
- Account linking строгий: существующий аккаунт линкуется только при доверенном провайдере с `email_verified=true`; если локальный email не подтверждён — пароль сбрасывается, сессии и refresh отзываются (`linkLocalAccount`); email от Facebook для линковки не доверяется никогда (только новый аккаунт) — защита от pre-hijacking.
- Upstream OAuth2: `state`/PKCE verifier/`nonce` — в зашифрованной `__Host-`-cookie (Secure, HttpOnly, SameSite=Lax, Path=/), не в БД; state сверяется constant-time ДО обмена кода; проверяются `nonce`, `iss`, `aud`, `exp`, подпись RS256/JWKS.
- OIDC: issuer только из конфига, никогда из `Host`; `redirect_uri`/`post_logout_redirect_uri` — точные строки из зарегистрированных; auth code — только hash, TTL ≤ 60 с, одноразовое атомарное погашение, повторное предъявление отзывает выданную refresh-семью; PKCE S256 обязателен.
- Токены: access JWT TTL 15 мин, `aud`/`iss` из конфига, `sub` — непрозрачный случайный (НЕ `id BIGINT`); denylist нет — отзыв действует по истечении ≤15 мин (зафиксировано в SECURITY.md). Известное отклонение: zitadel хардкодит `typ=JWT` вместо RFC 9068 `at+jwt` — не «чинить» ожиданием `at+jwt`, см. SECURITY.md.
- Refresh: только hash, `family_id`, grace-окно 10 с, reuse после grace отзывает всю семью; отозванные не удалять до `expires_at` (иначе теряется детект повторного использования).
- Сессии: cookie `__Host-`, в БД только hash id, ротация при логине и после 2FA, absolute 24 ч / idle 12 ч. Soft-delete (`deleted_at`) одной транзакцией отзывает сессии и refresh-семьи; уникальность активного email — partial unique `WHERE deleted_at IS NULL`.
- 2FA (TOTP): секрет конвертом, `totp_enabled` только после подтверждающего кода; anti-replay по последнему time-step; счётчик неудач + блокировка на пользователя (дефолт 5 / 15 мин); backup-коды — только hash, погашение атомарное.
- Rate limiting: `/login`, `/login/2fa`, `/register`, `/password-reset` — по IP И аккаунту/email; `/token` — по `client_id`, не по IP; IPv6 по /64; реальный IP только от доверенных прокси из конфига; без тикера, вытеснение только полностью восстановленных лимитеров.
- HTTP: таймауты `http.Server` из конфига, `MaxBytesReader` на всех телах (oversized → 413 на своих страницах и `/oauth/token`), CSRF-origin проверка POST, CSP без inline-скриптов (`frame-ancestors 'none'`, `Referrer-Policy: no-referrer`), `Cache-Control: no-store` на `/token`, `/profile` и страницах с `otpauth://`.
- Секреты (`APP_MASTER_KEY`, `DATABASE_URL`, `TELEGRAM_BOT_TOKEN`) — только из env/secret store; в репозиторий и логи не попадают. Каждая новая поверхность — запись в `docs/SECURITY.md` до мержа.

## База данных

- Локальная PostgreSQL; все объекты — только в схеме `auth` (`CREATE SCHEMA "auth";`); docker-compose не используется.
- У всех таблиц `id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY` (внутренний PK только для join'ов; наружу — `sub`/`client_id`/`kid`).
- Источник истины по схеме — `db/schema.hcl`; `db/schema.sql` — сгенерированный артефакт (`make db-schema-sql`), вручную не редактируется (существует для интеграционных тестов и `psql -f` на одноразовой базе). Миграции генерируются `atlas migrate diff` против отдельной пустой dev-БД (`--dev-url`), к живой БД — `migrate apply`, применённые не редактируются; `updated_at` выставляется в SQL мапперов, триггеров нет.
- Диагностика схемы — через `atlas schema inspect` (`make db-inspect`): `atlas migrate diff` не видит ручных изменений в живой БД. Перед коммитом — гейт `make db-verify` (db-inspect + db-schema-diff + db-status). `atlas schema apply` не используется (единственный деструктивный путь).
- SQL только в `store/postgres` (juice XML-мапперы), квалификация `auth.…` везде; сырой текст ошибок драйвера наружу не течёт.
- OIDС runtime-состояние (pending auth-requests, refresh/access meta, tombstones кодов) хранится в `auth.oidc_runtime_states` — после рестарта refresh-flow и reuse-детект продолжают работать; семантика восстановления кода из `oauth_codes` описана в ARCHITECTURE.md/SECURITY.md.

## Тестирование

- Гейт каждого этапа — один `make check` (на Windows без make: эквиваленты `gofmt -l` пуст, `go vet ./...`, `go build ./...`, `go test ./...`); `make check` включает `db-validate` (валидация журнала миграций Atlas без БД). Этап не принят при красном гейте.
- Unit-тесты: table-driven для чистых функций, ручные fake-хранилища у интерфейсов; интеграционные — `//go:build integration`, DSN только из `GOAUTH_TEST_DATABASE_URL` (отдельные/fallback env: `GOAUTH_TEST_BROKER_DATABASE_URL` для `broker`, `GOAUTH_E2E_DATABASE_URL` для `e2e`), без него при теге — `t.Fatal` (не skip). Интеграцию гонять с `-p 1`: пакеты store и oidc пересоздают схему `auth` в одной БД.
- Для тестов использовать отдельную одноразовую БД (например `goauth_test`) и удалять её после; пароль пользователя не писать в код, тесты и отчёты.
- `-race` по ключевым пакетам (`web`, `oidc`, `broker`, `internal/...`) должен быть чист.
- E2E (`go test -tags e2e ./...`) запускает только главный планировщик один раз за фазу.
- OpenID Conformance Suite v5.3.5 прогнан локально (WSL2 Docker): Config OP и PKCE-модули пройдены; non-PKCE модули OIDC Basic отклоняются на `/authorize` (`PKCE S256 is required`), `client_secret` не поддерживается — полную сертификацию OIDC Basic не заявлять (детали в `docs/TESTING.md`).

## Известные ограничения (не обещать обратное)

- QR-код для TOTP не вендорится: ни одна библиотека не прошла критерии MIT + ≤~25 КБ + без CDN; UI показывает секрет и `otpauth://` URI текстом (fallback). Свой QR-encoder не писать.
- Клиенты только публичные (`AuthMethodNone`); `client_secret`-аутентификации, implicit/hybrid, device, token-exchange нет; discovery zitadel при этом рекламирует implicit response types — клиентские настройки ограничивают только `code`.
- Модуль называется `github.com/mastererik/goauth` (нижний регистр обязателен; репозиторий — `MasterErik/goauth`); импорты внутри проекта идут полным путём модуля, относительных импортов в Go нет.
- Контакт в политике раскрытия `docs/SECURITY.md` — адрес владельца развёртывания (личные данные в репозиторий не писать); PGP-ключ остаётся TODO/опциональным до публикации.

## Зависимости и Git

- Точные версии в `go.mod`; `go mod tidy` перед коммитом; новые зависимости проверять по `go`-директиве их `.mod` (см. выше про juice/zitadel).
- main — стабильная ветка; Conventional commits. Секреты не коммитятся (`.gitignore`: `.env*`, бинари, локальные планы).
- Pre-commit: `make check` (или эквиваленты выше).

