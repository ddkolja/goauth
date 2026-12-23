# Архитектура goauth

Статус: пост-аудит (D1b завершён). Единый источник правды по потоку авторизации, провайдерам,
токенам/сессиям и остановке процесса. Правила БД — `docs/database.md`,
модель угроз — `docs/SECURITY.md`.

## Карта пакетов (фактическая)

```
cmd/server/          # пример-приложение: env fail-fast, wiring, MAILER=smtp (mailer_smtp.go), graceful shutdown
internal/crypto/     # argon2id (PHC), keyring AES-GCM-конвертов, HKDF-субключи
internal/totp/       # TOTP: policy, match ±1 шаг, anti-replay, backup-коды
internal/ratelimit/  # реестр лимитеров (x/time/rate), ClientIP с доверенными прокси
store/               # driver-free интерфейсы + модели (UserStore, ClientStore, SessionStore,
                     #   RefreshStore, EphemeralStore, KeyStore, EmailTokenStore,
                     #   TotpStore, OIDCRuntimeStore, FederatedIdentityStore,
                     #   FederatedIdentityLister)
store/postgres/      # реализация всех интерфейсов: pgxpool + database/sql + juice
broker/              # AuthService: регистрация, логин, TOTP, refresh, OAuth-линковка и self-service link
oidc/                # OP на zitadel/oidc v3: storage-адаптер поверх store/*,
                     #   login-seam (PasswordLogin/TOTPLogin/FinalizeLogin/CompleteSessionLogin)
web/                 # HTTP: страницы, cookie-сессии, headers, split rate limits, Mount OP, /favicon.ico
db/schema.hcl        # схема auth (декларативная, источник истины;
                     #   db/schema.sql — сгенерированный артефакт)
```

Зависимости — только вниз: `cmd/server → web/broker/oidc → store` →
`internal/*`. Циклических импортов нет. Публичная поверхность:
`broker`, `oidc`, `web`, `store`, `store/postgres`; `internal/*` —
детали реализации (типы `internal/*` не утекают в экспортируемые
сигнатуры публичных пакетов — критерий D1b выполнен).

## Поток локальной авторизации (password)

```
POST /login ─ web.loginSubmit
  ├─ request_id пуст: broker.Login (argon2id verify, dummy-verify, pending-TOTP)
  │    ├─ LoginTOTPRequired → challenge в cookie (5 мин, in-memory) → POST /login/2fa
  │    │     └─ broker.CompleteTOTPLogin (anti-replay по last_timestep, lockout)
  │    └─ LoginSuccess → сессия: случайный токен 32Б → __Host-cookie;
  │         в БД sha256(token); каждая регистрация/логин = НОВАЯ строка (ротация)
  └─ request_id есть (OIDC-флоу): при валидной __Host-goauth-session и
       отсутствии prompt=login/истёкшего max_age — бесшовный SSO reuse
       (oidc.Storage.CompleteSessionLogin + ротация токена сессии с
       сохранением исходных auth_time и expires_at); иначе форма или
       idp_hint → oidc.Storage.PasswordLogin (при TOTPRequired
       password_user_sub персистится в auth.oidc_runtime_states, а любая
       устаревшая cookie goauth-totp-challenge очищается) → TOTPLogin →
       FinalizeLogin → redirect в /authorize/callback zitadel
```

Refresh-токены: семантика family+grace (ротация; повторное использование
после grace — отзыв семьи; в-grace — выдача преемника). Подробности и
restart-семантика — `docs/SECURITY.md` §5.

## Матрица ошибок завершения логина

Единая матрица HTTP-кодов для веток завершения логина в `web/handlers.go`
(хелперы `completeResultError` / `totpStepError`; применяется во всех ветках
`login2FA` и в `CompleteLoginWithResult`-пути `oauthCallback`):

| Ошибка | Код | Ответ |
|---|---|---|
| `oidc.ErrRequestDone` | 409 | message «Вход уже выполнен…» |
| `oidc.ErrRequestMismatch` | 409 | message «Вход уже выполнен…» (generic, без деталей) |
| `oidc.ErrRequestNotFound` | 410 | message «Вход истёк…» |
| `oidc.ErrPasswordStepRequired` | 410 | message «начните заново» |
| `oidc.ErrInvalidLoginResult` | 500 | message generic; `slog.Warn` без деталей |
| неверный код (`broker.ErrTOTPInvalid` и эквиваленты веток) | 401 | challenge-страница, retry (challenge жив) |
| нет challenge-cookie (прямой путь) | 400 | login-страница «Сессия входа истекла» |
| прочее | 500 | message generic |

Ошибки broker в `oauthCallback` (`HandleOAuthCallback`) — 403 generic
(поведение сохранено). Логирование — `slog.Warn` без внутренних деталей.

## Провайдеры идентичности

- Локальный (пароль + TOTP) — `broker`.
- Федеративный OAuth2/OIDC (Google / GitHub / generic OIDC / OAuth2):
  `broker.BeginOAuthFlow` (state+verifier+nonce шифруются в
  `__Host-goauth-oauth-state` cookie, не в БД) → upstream →
  `HandleOAuthCallback` → линковка при подтверждённом провайдером
  email и доверии провайдеру (неподтверждённый локальный аккаунт: сброс
  пароля и отзыв сессий, см. `linkLocalAccount`).
- Telegram OIDC (`KIND=telegram`, `https://oauth.telegram.org`, `PKCE S256`,
  `RS256` из смешанного JWKS с выбором RSA-ключей, `scopes=openid,profile`):
  email не отдаёт: при первом входе создаётся аккаунт без email
  (`email_normalized` NULL; `OAuthProvider.AllowSignupWithoutEmail`, включено для
  `KIND=telegram`), ключ — `(provider, subject)`; повторный вход возвращает тот
  же активный аккаунт (`AND u.deleted_at IS NULL` в `runtime_mapper.xml`). Отдельно в `broker/telegram.go` сохраняется
  HMAC-верификация Telegram Login Widget (HTTP-endpoint не смонтирован).
- Self-service привязка в `/profile`: `POST /profile/oauth/{provider}/link`
  (через опциональный потребительский интерфейс `web.OAuthLinker`) →
  `BeginOAuthLinkFlow` (проверяет активного пользователя и `email_verified=true`)
  → `__Host-goauth-oauth-state` (`LinkSub`) + маршрутный marker-cookie
  `goauth-oauth-link` (`Path=/oauth`) → `HandleOAuthLinkCallback`. Список
  привязанных способов читается через `store.FederatedIdentityLister`
  (`FederatedIdentitiesByUser`).
- Прямой проброс `idp_hint` и SSO reuse: обёртка `authorizeEndpoint`
  пробрасывает активный `sub` в контекст (`oidc.WithSessionSubject`),
  проверяет `?idp_hint=` по allowlist `OAuthProviders`, удаляет его перед
  OP-декодером и добавляет в redirect `/login?request_id=...`. В `loginPage`
  сначала выполняется `tryReuseSessionForRequest` (`CompleteSessionLogin`),
  которая ротирует токен сессии (отзывая прежний хэш и ставя новую
  `__Host-goauth-session`), но **сохраняет исходные `auth_time` и
  `expires_at`** в новой строке `auth.sessions` и в `auth_time` OIDC-запроса
  — поэтому `max_age`, `id_token` `auth_time` и 24-часовой абсолютный TTL
  сессии продолжают действовать без сброса. Если SSO reuse не сработал и
  нет `prompt=none`, валидный `idp_hint` сразу перенаправляет на
  `/oauth/<provider>/begin?request_id=...`.
- Федеративный callback внутри OIDC-флоу: после `HandleOAuthCallback`
  брокер возвращает `LoginResult.OIDCRequestID` (сквозная связка через
  state-cookie); web завершает pending-запрос через
  `CompleteLoginWithResult` и возвращает браузер в OP-callback
  (`authCallbackRedirect`), а не на `/profile`. Ветка федеративного
  TOTP: challenge хранится в cookie `goauth-totp-challenge` (`Path=/login`,
  `HttpOnly`, `Secure`, `SameSite=Lax` — без префикса `__Host-`, так как
  `Path` ограничен `/login`), `request_id` передаётся в форме — завершение
  идёт через `CompleteTOTPLoginForRequest` (со строгой проверкой точного
  совпадения `requestID`) тем же механизмом. При парольном OIDC-входе с
  2FA (`PasswordLogin` → `TOTPRequired`) любая устаревшая cookie
  `goauth-totp-challenge` очищается, чтобы не перехватывать ветку
  `Storage.TOTPLogin`. Env-конфиг провайдеров, bootstrap-политика и
  сидирование — `docs/INTEGRATION.md`.

## OIDC OP (zitadel/oidc v3)

`oidc.NewProvider` строит op.Provider; `web.Mount` регистрирует
endpoints (`/authorize`, `/oauth/token`, discovery, JWKS, userinfo,
introspection, revoke, end-session), а также `GET /favicon.ico`
(`204 No Content`). Публичная страница `GET /data-deletion` —
инструкция по удалению данных пользователя (требование Facebook Login):
контактный адрес выводится из домена `BASE_URL` (`privacy@<host>`). При старте `EnsureSigningKey` сразу расшифровывает
и парсит активный ключ подписи (`parseSigningKey`), а `cmd/server` может
подключать предыдущие мастер-ключи (`APP_MASTER_KEY_PREVIOUS`) в
мультиключевой `crypto.Keyring`. Клиенты в `auth.clients` несут
`application_type` (`'web'` | `'native'`), который маппится в
`opClient.ApplicationType()` (`op.ApplicationTypeNative` открывает
custom schemes и RFC 8252 loopback). `IDTokenUserinfoClaimsAssertion()`
возвращает `true` (`id_token` включает `email` и `email_verified` при
`scope=email`), а `GetPrivateClaimsFromRequest` добавляет claim `"scope"`
(RFC 9068 §2.2, из `request.GetScopes()`) в access JWT.

Обёртка `endSessionEndpoint` поверх `/end_session` отзывает сессию в БД
и очищает `__Host-goauth-session`, только если OP вернул `2xx/3xx` и
запрос содержит непустой `id_token_hint` или является `same-origin` POST.
Runtime-состояние OP (pending auth-requests, refresh/access-мета,
tombstones кодов) — таблица `auth.oidc_runtime_states` (переживает
рестарт). При рестарте до обмена кода на `/oauth/token` auth-request
восстанавливается из `auth.oauth_codes`, но `amr` фиксируется в `["pwd"]`
(двухфакторность уже выпущенного кода не восстанавливается, см.
`docs/SECURITY.md` §5). При рестарте между `PasswordLogin` (`TOTPRequired`)
и `TOTPLogin` `password_user_sub` сохраняется в `auth.oidc_runtime_states`,
поэтому OIDC 2FA шаг переживает рестарт. Повторное предъявление кода в
пределах `AuthCodeGrace` (по умолчанию 10 с) отклоняется без отзыва
refresh-семьи (защита от double-submit), после `AuthCodeGrace` — отзывает
всю семью. Журнал ревизий Atlas живёт в отдельной схеме
`atlas_schema_revisions` (не часть `auth`, не public — учёт в rollback,
см. `docs/database.md`). Ключи подписи RS256 — `auth.signing_keys`,
приватный ключ в AES-GCM конверте; JWKS отдаёт только публичные компоненты.
Отклонение `typ=JWT` vs RFC 9068 — `docs/SECURITY.md` §4.

## HTTP-лимитеры и сессии

В `web.Server` лимитеры разделены по поверхностям: `perFormIP` для GET
форм (`30/мин`, burst `20`), `perLoginIP` для `POST /login` (`5/мин`,
burst `5`), `perTOTPIP` для `POST /login/2fa` (`10/мин`, burst `10` —
чтобы серверный TOTP lockout БД `5/15м` срабатывал раньше IP-429),
`perIdentity` (`5/мин`), `perProfileIP`/`perOAuthIP`/`perConfirmIP`/`perIP`
и `perClientToken` (`600/мин`, burst `100` на `/oauth/token`).

Stateful cookie `__Host-goauth-session`; в БД `auth.sessions` хранится
sha256(token), auth_time, last_seen_at, expires_at. Idle 12ч
(last_seen + touch), absolute 24ч. Idle-истёкшая сессия гасится
по одиночной записи (TouchSessionLastSeen/RevokeSessionByTokenHash —
потребительский интерфейс web, реализация postgres).

## Остановка

SIGINT/SIGTERM → `signal.NotifyContext` → `http.Server.Shutdown`
(drain активных запросов, таймаут из конфига) → закрытие pgxpool.
Собственных фоновых горутин и тикеров нет: очистка истёкших записей
(`email_tokens`, `oauth_codes`, `oauth_ephemeral_states`,
`oidc_runtime_states`, `refresh_tokens`) выполняется лениво
(`oidc.Storage.maybeCleanupRuntime` с троттлингом не чаще раза в 10 мин
и вызовами `CleanupExpired*`), лимитеры — без тикеров; health-check
pgxpool — библиотечный.

## Конфигурация

Все секреты и параметры — env (`cmd/server/config.go`, таблица в
README). Валидация fail-fast до открытия соединений; ошибки
агрегируются. Несекретный `config.yaml` не используется (env-only).
