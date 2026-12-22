# Тестирование goauth

Статус: пост-аудит (D1b завершён). Гейты, интеграционный запуск и честные оговорки.

## Гейты (pre-commit / CI)

```bash
gofmt -l .                    # пусто
go vet ./...                  # 0 предупреждений
go build ./...
go test -count=1 ./...        # все unit-пакеты
```

`make check` = fmt-check + vet + build + test + db-validate + db-schema-drift;
на Windows без make — команды выше напрямую (плюс `atlas migrate validate
--env goauth --config file://db/atlas.hcl`).

### Гейт дрейфа db/schema.sql (`db-schema-drift`)

- `db/schema.hcl` — источник истины; `db/schema.sql` — сгенерированный
  артефакт (`make db-schema-sql`), руками не редактируется.
- Цель `make db-schema-drift` регенерирует схему во временный файл и
  сравнивает её с коммитнутым `db/schema.sql`; непустой diff = ошибка
  (лечится `make db-schema-sql`).
- Для работы цели нужна отдельная пустая dev-БД: env `ATLAS_DEV_URL`.
  Без него цель печатает предупреждение в stderr и пропускает проверку —
  `check` остаётся runnable без dev-БД.
- Merge-гейт оркестратора/CI обязан выставлять `ATLAS_DEV_URL`, чтобы
  drift-проверка выполнялась, а не пропускалась.

`go test -race -count=1 ./...` проходит на всех пакетах на текущем хосте.

## Unit-тесты

- Каждый пакет — table-driven где уместно; фейк-хранилища
  (`oidc`/`web` тесты) реализуют те же инварианты, что и postgres
  (family+grace, атомарное погашение кодов), без БД.
- `web`: полный цикл register→confirm(письмо-перехват)→login→profile→
  logout, 2FA-прерывание, сброс/смена пароля, headers/CSP/no-store,
  rate-limit ключи (IP и client_id), idle+touch сессии, MaxBytesReader:
  413 на oversized POST своих страниц и `/oauth/token` (middleware-
  парсинг формы); прочие OP-endpoints zitadel на непарсящуюся форму
  отдают свои 400.
- `cmd/server`: unit-тесты loadConfig (обязательные переменные,
  дефолты, hex/base64 master-key, невалидные значения, fail-fast).
- `store/postgres`: `TestMappersCompile` проверяет компиляцию всех
  XML-мапперов и резолв 54 statement ID (включая
  `federatedIdentitiesByUser`); `TestMapErr` /
  `TestInstanceConfigUniqueDriver` покрывают маппинг ошибок PostgreSQL.
- Пост-аудит unit-покрытие: `oidc/cleanup_test.go` (троттлинг ленивой
  очистки `maybeCleanupRuntime`), `oidc/oidc_test.go` (`TestAuthCodeGraceWindowAndConcurrentSubmit`,
  `TestRevokeTokenRawRefreshClientCheck`, валидация `EnvelopeKeyring`),
  `broker/oauth2_test.go` (JWKS RSA >= 2048 бит, `azp` при multi-`aud`,
  `iss` при `OIDC=true`, `HTTPClient`).
- Наборы тестов `f03c2b0` и последующего раунда фиксов:
  - `web/web_test.go`: CSRF на `http.CrossOriginProtection` (в т.ч.
    Chromium POST с `Referrer-Policy: no-referrer`), разделение rate
    limits (`perFormIP`/`perLoginIP`/`perTOTPIP`) и срабатывание TOTP
    lockout в БД до IP-429, SSO session reuse с сохранением исходных
    `auth_time`/`expires_at` и соблюдением `max_age`, условная очистка
    cookie на `/end_session`, очистка устаревшей `goauth-totp-challenge`
    при парольном OIDC 2FA, allowlist `idp_hint`, self-service привязка
    `/profile/oauth/{provider}/link`, провайдер-специфичный flash при
    `ErrOAuthEmailRequired`.
  - `oidc/sso_session_test.go`, `oidc/keys_rotation_test.go`,
    `oidc/oidc_test.go`: SSO reuse (`CompleteSessionLogin`) с сохранением
    `auth_time`/`expires_at`, рестарт-устойчивый OIDC 2FA
    (`password_user_sub` в `auth.oidc_runtime_states`),
    `APP_MASTER_KEY_PREVIOUS` и fail-fast `EnsureSigningKey` при старте,
    `application_type` нативных клиентов (custom URI schemes и RFC 8252
    loopback), фильтрация `email` в `id_token` и дедупликация claim
    `"scope"` в access JWT.
  - `broker/oauth2_test.go`, `broker/broker_test.go`: пресеты
    Google/GitHub/Telegram OIDC (смешанный JWKS с отбором RSA-ключей),
    self-service привязка и защита от смешивания login/link state-cookie,
    строгая привязка `requestID` в `CompleteTOTPLoginForRequest`.
  - `cmd/server/config_test.go`, `cmd/server/mailer_smtp_test.go`:
    пресеты Google/GitHub/Telegram OIDC и OIDC Discovery,
    `APP_MASTER_KEY_PREVIOUS`, `MAILER=smtp` (STARTTLS/SMTPS, защита от
    CR/LF header injection, заголовки RFC 5322 `Date` и `Message-ID`,
    fail-fast при заданных `SMTP_*` с `MAILER=log`/пустым `MAILER`).
- Исторический базовый замер coverage этапа D1b
  (`go test -cover -count=1 ./...`, без тегов; снят до наборов `f03c2b0`
  и последующих фиксов — актуальный процент после них не пересчитывался):
  `internal/crypto` 96.3%, `internal/totp` 95.8%, `internal/ratelimit`
  94.3%, `broker` 81.9%, `oidc` 79.4%, `web` 88.8%, `cmd/server` 62.9%;
  `store` — 0.0% (только интерфейсы/модели), `store/postgres` — 6.5%
  (реализация почти целиком под тегом `integration`). Все пакеты
  `internal/` на базовом замере превышали 94%.

## Интеграционные тесты (тег `integration`)

Поднимают реальный PostgreSQL по DSN из окружения (секрет только в env,
в файлах его нет). DSN-переменные:

- `GOAUTH_TEST_DATABASE_URL` — `store/postgres` и `oidc` (пересоздают
  схему `auth`, поэтому строго `-p 1`);
- `GOAUTH_TEST_BROKER_DATABASE_URL` — интеграционные тесты `broker`
  (`broker/integration_test.go`);

- `GOAUTH_E2E_DATABASE_URL` — e2e (`cmd/server/e2e_test.go`, см. ниже).

```bash
GOAUTH_TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/goauth_test?sslmode=disable' \
  go test -tags integration -count=1 -p 1 ./store/... ./oidc/...
GOAUTH_TEST_BROKER_DATABASE_URL='postgres://user@127.0.0.1:5432/goauth_test?sslmode=disable' \
  go test -tags integration -count=1 ./broker/...
```

- `-p 1` обязателен при нескольких пакетах: оба пересоздают схему `auth`
  в одной тестовой БД (DROP SCHEMA ... CASCADE), параллельный запуск
  ломает друг друга.
- Схема накатывается из `db/schema.sql` при старте каждого пакета.
- Включают рестарт-тесты OIDC (персистентность runtime-состояния:
  pending auth-request, refresh-мета, tombstone кода), а также тесты
  `store/postgres/integration_test.go` (`TestTxRollbackResetPasswordAndBackupCodes`,
  `TestEnsureActiveSigningKeyRetiresExpired`, `TestCleanupExpiredEmailTokens`,
  `TestMapErrConstraints`) и `broker/integration_test.go`.
- Throwaway-стенд: `initdb` scratch-кластера (trust, случайный порт),
  БД `goauth_test`, после прогона кластер останавливается и удаляется;
  пароли/DSN в файлы не пишутся.

## E2E (тег `e2e`)

`cmd/server/e2e_test.go` и `cmd/server/e2e_fidelity_test.go` (`//go:build e2e`)
поднимают полный стек: реальный PostgreSQL + broker + zitadel OP + web на
эфемерном https-листенере — и проверяют end-to-end: login → token →
refresh → logout, `typ=JWT` access-токена, `no-store` на `/oauth/token`,
`iss`/`aud` из конфига, непрозрачный `sub`, не совпадающий с числовым
`users.id`, а также upstream UserInfo/plain OAuth2, ротацию JWKS,
`access_denied` и рестарт OP при pending TOTP. Нужен DSN:

```bash
GOAUTH_E2E_DATABASE_URL='postgres://user@127.0.0.1:5432/goauth_test?sslmode=disable' \
  go test -tags e2e ./cmd/server/...
```

Запускает только главный планировщик один раз за фазу. Исполнители/
суб-агенты E2E не запускают.

## Conformance Suite

OpenID Conformance Suite v5.3.5 прогнан локально в WSL2 Docker против
реального стека goauth + PostgreSQL 17 за HTTPS-прокси:

1. `oidcc-config-certification-test-plan` (профиль Config OP):
   - `oidcc-discovery-endpoint-verification`: PASSED (35 SUCCESS, 0 FAILURE, 0 WARNING).
2. `oidcc-test-plan` (`client_registration=static_client`, `client_auth_type=none`, `response_type=code`, `response_mode=default`; 36 модулей):
   - PASSED (3 модуля; 0 FAILURE, 0 WARNING): `oidcc-discovery-endpoint-verification` (35 SUCCESS), `oidcc-ensure-request-with-valid-pkce-succeeds` (45 SUCCESS — полный флоу `/authorize` с PKCE S256 → `/login` → `/oauth/token` → RS256 `id_token`/JWKS + `/userinfo`), `oidcc-response-type-missing` (30 SUCCESS).
   - REVIEW (3 модуля с ожидаемой проверкой страницы ошибки `redirect_uri`; 0 FAILURE, 0 WARNING): `oidcc-ensure-registered-redirect-uri` (22 SUCCESS), `oidcc-ensure-request-object-with-redirect-uri` (24 SUCCESS), `oidcc-redirect-uri-query-added` (21 SUCCESS).
   - SKIPPED (4 модуля; 0 FAILURE, 0 WARNING): `oidcc-scope-address`, `oidcc-scope-all`, `oidcc-scope-phone` (неподдерживаемые scopes не рекламируются в `scopes_supported`), `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` (параметр `request` не поддерживается и корректно отклоняется).
   - Ожидаемый отказ политикой безопасности goauth (25 модулей): все 25 модулей без `code_challenge` (в т.ч. `oidcc-server`, `oidcc-refresh-token`, `oidcc-prompt-*`, `oidcc-userinfo-*`, `oidcc-codereuse*`) отклонены на `/authorize` с `invalid_request` (`PKCE S256 is required`), так как PKCE S256 обязателен для всех публичных клиентов.
   - Инфраструктурно-зависимый fail (1 модуль): `oidcc-server-rotate-keys` (`VerifyNewJwksHasNewSigningKey`, ожидает ручную ротацию ключа в рантайме посреди теста; overlap-ротация покрыта тестами `oidc` и `e2e`).

Честная оговорка: non-PKCE флоу в стандартных профилях OIDC Basic/Core
остаются неприменимыми из-за обязательного PKCE S256 и `AuthMethodNone`
(`client_secret`-флоу не реализованы); полная сертификация OIDC Basic
не заявляется.

## Известные не-запуски

- `go test -race -count=1 ./...` проходит на всех пакетах на текущем хосте.
- `make` в окружении воркера отсутствовал — команды go запускались
  напрямую, эквивалентно целям Makefile.
