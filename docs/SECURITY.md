# goauth — модель угроз и политика безопасности

Статус: пост-аудит (D1b завершён). Документ отражает фактическое состояние кода; при
добавлении новой поверхности (endpoint, провайдер, способ входа) раздел
обновляется до мержа.

## 1. Активы и границы доверия

| Актив | Где живёт | Угроза |
|---|---|---|
| Пароли (PHC argon2id) | `auth.users.password_hash` | утечка БД → офлайн-перебор |
| TOTP-секреты | `auth.users.totp_secret_enc` (AES-GCM конверт) | утечка БД + master-key |
| Refresh-токены | `auth.refresh_tokens`, только sha256-хэш | утечка БД бесполезна |
| Cookie-сессии | `auth.sessions`, только sha256-хэш id | то же |
| Ключи подписи RS256 | `auth.signing_keys`, приватный ключ в конверте | утечка БД + master-key |
| Master-key (`APP_MASTER_KEY`, `APP_MASTER_KEY_PREVIOUS`) | env процесса | компромисс хоста = всё; ротация через `APP_MASTER_KEY_PREVIOUS` (`key_id:key,...`) |
| Браузерная сессия | `__Host-goauth-session` cookie | XSS/CSRF — mitigations ниже |
| Доставка писем (`MAILER=smtp`) | TLS ≥ 1.2 + CR/LF-фильтр | header injection / MITM / утечка токена в логи |

Границы: браузер ↔ web (TLS) ↔ процесс goauth ↔ PostgreSQL. Redis и
другие стороны отсутствуют.

## 2. Модель угроз (ключевые векторы)

### Отключение парольной модели (`PASSWORD_AUTH_DISABLED`)
При `PASSWORD_AUTH_DISABLED=true` `/register`, `/confirm-email`, `/password-reset*`
и `/profile/change-password` отвечают 404; `POST /login` принимает только email
из `PASSWORD_LOGIN_EMAILS` (остальным — тот же ответ, что при неверном пароле, без
раскрытия allowlist). Rate limit по IP и аккаунту сохраняется. Внешний вход и
TOTP-шаг после него не затрагиваются.

### Pre-hijacking / линковка федеративных аккаунтов
Атака: противник заранее регистрирует локальный аккаунт на email жертвы
(или наоборот), рассчитывая на автолинку. Защита: линковка федеративной
идентичности разрешена только при `email_verified = true` у ПРОВАЙДЕРА и
если провайдер входит в доверенный список (`TrustEmailForLinking`). Если
локальный email не подтверждён (аккаунт мог завести противник), перед
привязкой пароль заменяется неизвестным случайным, а сессии и refresh-семьи
отзываются, затем локальный email помечается подтверждённым — доступ остаётся
только у владельца ящика (`broker.linkLocalAccount`). Причина: парольная
регистрация упраздняется, подтвердить email письмом существующим аккаунтам
больше нельзя, строгое требование локального `email_verified` закрывало вход;
провайдеры без верифицированного email
(Facebook-класс) не используются для линковки вообще. Существование
аккаунта наружу не раскрывается (generic-ответы регистрации/сброса).

### Login CSRF / session fixation
Защита от межсайтовых POST-запросов построена на стандартном
`http.CrossOriginProtection` (Go 1.27): разрешены `Sec-Fetch-Site:
same-origin | none`, любые иные значения и дублирующиеся заголовки
`Sec-Fetch-Site` на небезопасных методах отклоняются с `403`. При
отсутствии `Sec-Fetch-Site` выполняется строгий fallback-чек `Origin`
против `BaseURL`/`Host` (`sameOrigin`). При этом заголовок
`Referrer-Policy: no-referrer` сохраняется полностью — POST-формы в
Chromium с `Origin: null` и `Sec-Fetch-Site: same-origin` не получают
ложных `403`.

Session cookie ставится только сервером (`__Host-goauth-session`:
Secure, HttpOnly, SameSite=Lax, Path=/, без Domain); id сессии ротируется
при каждом логине, смене пароля и SSO session reuse (новая строка БД,
старая гасится). При SSO session reuse ротация заменяет токен сессии,
но **сохраняет исходные `auth_time` и `expires_at`** в новой строке
`auth.sessions` и в OIDC-запросе — это исключает обход `max_age` и не
продлевает 24-часовой абсолютный TTL сессии. Аутентификацию чужой
сессией навязать нельзя — cookie не принимается из параметров запроса.

Для шага 2FA cookie `goauth-totp-challenge` (`Path=/login`, `HttpOnly`,
`Secure`, `SameSite=Lax`, без префикса `__Host-`) изолирована от
парольного OIDC 2FA: при переходе на шаг TOTP в парольном OIDC-флоу
любая устаревшая `goauth-totp-challenge` очищается, а
`broker.CompleteTOTPLoginForRequest` проверяет **точное совпадение**
`requestID` (challenge прямого входа с пустым `requestID` не может
завершить OIDC-запрос, и наоборот).

На `/end_session` (`endSessionEndpoint` в `web/web.go`) браузерная
сессия в БД и `__Host-goauth-session` очищаются ТОЛЬКО при одновременном
выполнении условий: OP завершился `2xx/3xx` И запрос подтверждён
непустым `id_token_hint` (валидируется OP) либо является `same-origin`
`POST` (`isSameOriginPOST`). Анонимный cross-site `GET` без валидного
`id_token_hint` сессию не сбрасывает (защита от logout CSRF DoS).

### Code reuse / refresh reuse
Auth-коды: hash в `auth.oauth_codes`, TTL ≤ 60с, одноразовое погашение
атомарным `DELETE ... RETURNING`. Для защиты от случайного double-submit
клиента предусмотрено короткое grace-окно (`oidc.Config.AuthCodeGrace`,
по умолчанию 10с): повторное предъявление уже погашенного кода в пределах
`AuthCodeGrace` отклоняется без отзыва выданной refresh-семьи; повторное
использование кода после истечения `AuthCodeGrace` трактуется как reuse
и отзывает всю refresh-семью. Refresh: в БД только hash; ротация с grace
10с; повторное использование после grace = отзыв всей семьи. Подмена/перебор
невозможны офлайн (256-бит энтропия).

### Credential stuffing / перебор
Rate limiting (см. ниже), dummy-verify при отсутствии пользователя
(одинаковое время ответа), generic-сообщения об ошибке, argon2id с
семафором (защита от CPU-исчерпания). Lockout TOTP по счётчику неудач
на пользователя.

### Прочее
- Идентификационные данные наружу: только `sub` (непрозрачный),
  `client_id`, `kid`; числовые id не покидают БД.
- В логах нет паролей, токенов, TOTP-секретов, `SMTP_PASS` и ссылок
  писем (`actionURL` содержит токен — ни `logMailer`, ни `smtpMailer`, ни
  ошибки конфигурации их не логируют). Если `MAILER=log` (или `MAILER`
  не задан), но выставлена любая переменная `SMTP_*` (`SMTP_HOST`,
  `SMTP_PORT`, `SMTP_FROM`, `SMTP_USER`, `SMTP_PASS`, `SMTP_TLS_MODE`),
  конфигурация завершается fail-fast при старте (без утечки значений
  учётных данных в ошибку). `MAILER=smtp` использует TLS ≥ 1.2 с
  проверкой `ServerName` (`starttls` или `smtps`), контекстные таймауты,
  формирует корректные RFC 5322 заголовки `Date` и `Message-ID` и
  отклоняет `CR`/`LF`/`NUL` (`hasHeaderControl`) в хосте, адресах,
  заголовках и `actionURL` (защита от SMTP header injection).
- `EnsureSigningKey` при старте (`NewProvider`) сразу расшифровывает и
  парсит активный ключ подписи (`parseSigningKey`): несоответствие
  мастер-ключа даёт fail-fast отказ старта, а не `/healthz 200` +
  `/oauth/token 500`. `APP_MASTER_KEY_PREVIOUS` добавляет старые
  мастер-ключи (≥ 32 байт, уникальные `key_id` без коллизии с
  `APP_MASTER_KEY_ID`) в мультиключевой `crypto.Keyring` для расшифровки
  ранее зашифрованных конвертов при ротации.
- Клиенты в `auth.clients` несут `application_type` (`'web'` | `'native'`,
  CHECK `ck_clients_application_type`): custom URI scheme и динамические
  loopback-порты по RFC 8252 разрешены только для `'native'`-клиентов.
- MaxBytesReader 16 КиБ на POST своих страниц и `/oauth/token`
  (oversized → 413); вход валидируется на границе (длины, типы,
  допустимые значения) до бизнес-логики.
- CSP `default-src 'none'` без inline-скриптов, `frame-ancestors 'none'`,
  `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
  `Cache-Control: no-store` на ответах `/oauth/token`, странице
  `/profile` и страницах токенов/секретов TOTP.
- Секреты — только из env (`DATABASE_URL`, `APP_MASTER_KEY` и т.д.);
  в репозитории лишь `.env.example` без значений.

### Поверхности SSO-брокера (внешние провайдеры)

- `request_id` pending OIDC-запроса и `LinkSub` (self-service привязки)
  передаются внутри зашифрованной аутентифицированной state-cookie
  (`__Host-goauth-oauth-state`), не в query-параметрах — защита
  login-CSRF сохраняется (state сверяется constant-time до обмена кода).
  В `oauthCallback` и `oauthBegin` cookie `__Host-goauth-oauth-state`
  (`Path=/`) и маршрутный hint `goauth-oauth-link` (`Path=/oauth`)
  очищаются безусловно до возврата ошибки или результата; в лог пишется
  только безопасная категория `oauthErrorReason` без токенов/кодов/state.
- `idp_hint` на `/authorize` (`authorizeEndpoint`): строго проверяется
  по allowlist `OAuthProviders` (`allowedOAuthProvider`, неизвестные
  значения игнорируются), вырезается из query до декодера OP и
  пробрасывается только в `/login?request_id=...` (при отсутствии
  `prompt=none` и неуспехе бесшовного SSO reuse). Редирект на upstream
  использует только URL провайдера из конфига (open redirect исключён).
- Self-service привязка `/profile/oauth/{provider}/link`: доступна только
  через `POST` под `http.CrossOriginProtection`, `requireSession` и
  `profileLimiter`. `BeginOAuthLinkFlow` и `HandleOAuthLinkCallback`
  (`broker/oauth2.go`) требуют `FederatedIdentityStore`, активного
  пользователя (`DeletedAt == nil`) и **`EmailVerified == true`**
  (`ErrOAuthLinkingDenied` иначе). На callback `LinkSub` из AES-GCM
  state-cookie сравнивается constant-time с `currentUserSub` активной
  сессии; смешивание login- и link-cookie отклоняется до обмена кода
  (`HandleOAuthCallback` отклоняет `LinkSub != ""` с `ErrOAuthFailed`,
  `HandleOAuthLinkCallback` отклоняет пустой `LinkSub` с
  `ErrOAuthStateInvalid`). Cookie `goauth-oauth-link` (`Path=/oauth`,
  `HttpOnly`, `Secure`, `SameSite=Lax`) — только routing-hint, а не
  граница доверия. Конфликт привязки к другому пользователю возвращает
  `store.ErrConflict` (`409 Conflict`).
- В `runtime_mapper.xml` (`federatedUser`, `federatedIdentitiesByUser`)
  действует `AND u.deleted_at IS NULL` — soft-deleted пользователь не
  может войти по старой федеративной привязке.
- `OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS` (`SubjectAsLocalSub`) делает `sub`
  предсказуемым для перечисленных провайдеров: subject известен
  upstream-провайдеру. Это осознанный компромисс интеграции
  (соответствие `account_identity('sso', sub)` на стороне RP);
  локальные аккаунты и провайдеры вне списка сохраняют случайный `sub`.
- `OAUTH_TRUST_EMAIL_PROVIDER_IDS`: список доверенных для линковки
  провайдеров централизован на уровне goauth и fail-fast валидируется
  при старте против `OAUTH_PROVIDER_IDS` (опечатка, несуществующий
  id или `telegram` — по id либо `KIND=telegram` — блокирует запуск).
  Безусловная защита `facebook` в `broker` сохраняется: даже при
  указании `facebook` (в любом регистре/с пробелами) в
  `OAUTH_TRUST_EMAIL_PROVIDER_IDS` `trustedForLinking` всегда возвращает
  `false` — email от Facebook для линковки не доверяется никогда.
- `EmailsURL` (`OAUTH_<ID>_EMAILS_URL`, например GitHub `/user/emails`):
  вызывается в `broker`, только если после `id_token`/`userinfo` email
  пуст или не подтверждён; запрос ограничен `UpstreamTimeout` (дефолт
  10с), тело ответа `200 OK` ограничено `io.LimitReader(..., 64<<10)`
  (64 КиБ; ошибки дренируются до 4 КиБ). Выбираются исключительно
  записи с `verified: true` (предпочтительно `primary && verified`,
  иначе первый `verified: true`); неподтверждённые адреса игнорируются.
  Fallback-поле `default_email` в userinfo-ответе всегда маркируется
  `EmailVerified=false` — без явного подтверждения авто-линковка
  исключена.
- OIDC Discovery (`resolveOIDCDiscovery` в `cmd/server/main.go`):
  выполняется при старте для OIDC-провайдеров с пустым `AUTH_URL`,
  `TOKEN_URL` или `JWKS_URL`. Запрос к `<ISSUER>/.well-known/openid-configuration`
  ограничен `UPSTREAM_TIMEOUT` (дефолт 10с), тело ответа `200 OK`
  ограничено `io.LimitReader(..., 256<<10)` (256 КиБ; ошибки дренируются
  до 4 КиБ). Обязательны точное совпадение `doc.Issuer == p.Issuer`
  (защита от подмены метаданных) и валидация абсолютного `http(s)` URL
  для `authorization_endpoint`, `token_endpoint`, а также заполняемых
  из discovery `jwks_uri` и `userinfo_endpoint`.
- Создание аккаунта без email запрещено по умолчанию
  (`ErrOAuthEmailRequired`) и разрешено только провайдеру с
  `AllowSignupWithoutEmail` (для `KIND=telegram` включено автоматически).
  Такой аккаунт имеет `email_normalized = NULL`, случайный пароль-заглушка и
  единственный ключ входа `(provider, subject)`; по email он не линкуется,
  угнать его pre-hijacking нельзя. Существующие привязки продолжают работать;
  привязка к email-аккаунту — по-прежнему через operator seed или self-service
  `/profile/oauth/{provider}/link` при `email_verified = true`. Побочный
  эффект: человек, входивший и через Telegram, и через Google, получит два
  отдельных аккаунта, пока не привяжет Telegram в профиле email-аккаунта.
- Скрипт сидирования `scripts/seed-sso.sql` не пишет password-хэшей
  (`password_hash NULL`) — парольного входа у сидированных
  идентичностей нет.
- Orphan-состояние: если pending-запрос истекает между финализацией
  в broker и проверкой в web — сессия/refresh-семья остаются без
  выданного кода и истекают по своему TTL (сессия ≤24 ч); код при
  этом не выдаётся. Считается приемлемым.

## 3. Rate limiting

- Лимитеры IP (IPv6 агрегируется в /64) разделены по поверхностям:
  `GET /login`, `GET /register`, `GET /password-reset` — `perFormIP`
  (30/мин, burst 20, не расходует квоту сабмитов); `POST /login` —
  `perLoginIP` (5/мин, burst 5); `POST /login/2fa` — `perTOTPIP`
  (10/мин, burst 10 — чтобы серверный TOTP lockout в БД `5 / 15 мин`
  срабатывал раньше IP-429); `POST /register`, `/password-reset*`,
  `/confirm-email`, `/oauth/*`, `/profile/*` — 5/мин по IP;
  дополнительно 5/мин по аккаунт/email (`perIdentity`, нормализация
  регистра/пробелов). Политика `X-Forwarded-For` (edge-overwrite /
  rightmost untrusted hop): заголовок учитывается только если `RemoteAddr`
  принадлежит доверенным прокси из конфига (`TRUSTED_PROXIES`); цепочка
  просматривается справа налево и берётся крайний правый валидный IP, не
  входящий в `TRUSTED_PROXIES` (защита от спуфинга левого края
  заголовка; если все хопы доверенные — крайний левый валидный IP).
- `/oauth/token` — высокая квота по client_id (600/мин, burst 100), не
  по IP: клиенты — машины. Чужой токен чужому client_id не выдаётся
  (`introspection` и `RevokeToken` сверяют владельца `client_id` как для
  `refresh:<hex>`, так и для сырого refresh-токена; при несовпадении
  возвращается `invalid_client`). При отзыве refresh-токена отзывается
  его семья и очищается мета (память + БД); для access JWT (stateless)
  удаляется только мета `jti` (сам JWT истекает по `ACCESS_TTL` ≤15 мин);
  неизвестный токен по RFC 7009 даёт успех.
- Лимитеры in-memory, однопроцессные: масштабирование горизонтальное
  требует внешнего хранилища лимитов (известное ограничение, см. README).

## 4. Access-токен: TTL и тип (отклонение от RFC 9068)

- TTL access-токена — 15 минут (ACCESS_TTL). Это окно отзыва: отзыв
  сессий/семейств refresh не отзывает уже выданные access JWT — resource
  server обязан кэшировать/принимать токен не дольше 15 минут, а для
  чувствительных операций проверять свежесть через introspection
  endpoint.
- `typ` заголовка access-токена — `JWT`, а не `at+jwt` RFC 9068.
  Причина: zitadel/oidc v3.55.1 жёстко ставит `WithType("JWT")` в
  `pkg/op/signer.go` и не предоставляет хука/опции для подмены
  подписывателя (проверено по исходникам библиотеки; требуется форк).
  Руководство resource-серверам: не полагаться на `typ` при
  дифференциации access/id токенов — различать по `aud`/`client_id` и
  introspection; при строгом требовании `at+jwt` — фильтр на шлюзе или
  форк zitadel/oidc.
- Claims токенов: access JWT включает claim `"scope"` (RFC 9068 §2.2) из
  `request.GetScopes()` с дедупликацией и сохранением порядка
  (`GetPrivateClaimsFromRequest`, вызывается только в `CreateJWT`, не для
  `id_token`). `id_token` включает `email` и `email_verified` только при
  выданном `scope=email` (`IDTokenUserinfoClaimsAssertion() == true`;
  `fillUserInfo` фильтрует клеймы строго по granted scopes).

## 5. Рестарт процесса (семантика OIDC-состояния)

Runtime-состояние OP персистентно в `auth.oidc_runtime_states`
(pending auth-requests, мета refresh/access, tombstones кодов), поэтому
рестарт процесса:

- pending-логины (окно ≤10 минут) сохраняются — страница логина
  продолжает работать;
- незавершённый 2FA-шаг внутри OIDC-флоу (`PasswordLogin` с
  `TOTPRequired=true`) сохраняет только `password_user_sub` в
  `authRequestPersist` (без секретов/токенов) и сбрасывает его при
  завершении (`markDoneAndPersist`); после рестарта `TOTPLogin`
  перепроверяет `u.DeletedAt == nil && u.TotpEnabled` через
  `Users.UserBySub`.
- выдача refresh-кода восстанавливается из `auth.oauth_codes`: при
  погашении кода после рестарта OP выпускает НОВУЮ refresh-семью и
  отзывает старую (revoke-by-family), поэтому обмен «до рестарта → после
  рестарта» не даёт двух живых семей; в id/amr-мете этот путь
  восстанавливается с `amr=pwd` (двухфакторность теряется для уже
  выпущенного кода — консервативнее с точки зрения доступа, хуже по
  AAL-гарантиям; для AAL2-решений RP должен перепроверить логин);
- повторное использование уже обменянного кода после рестарта
  блокируется tombstone и отзывает восстановленную семью.

## 6. TOTP: QR-fallback

На странице активации TOTP QR-код НЕ генерируется. Критерии выбора
библиотеки: лицензия MIT, объём ≤ ~25 КиБ кода в бинаре, без CDN и
inline-скриптов. Проверенные кандидаты: skip2/go-qrcode (MIT, ~200 КиБ),
rsc.io/qr (BSD-Go, не MIT, ~52 КиБ), tuotoo/qrcode (~3 МиБ) — ни один
не удовлетворяет критериям; собственный энкодер QR не пишется (риск
ошибок в security-критичной генерации). Fallback: страница показывает
секрет (base32) и `otpauth://` URI текстом — все аутентификаторы
поддерживают ручной ввод. Пересмотр решения — при появлении подходящей
библиотеки или выделенном бюджете на аудит собственного энкодера.

## 7. Федеративный вход: траст userinfo, AMR, JWKS-кэш, таймауты

### Userinfo-траст и границы доверия email

- Plain-OAuth2 (без OIDC): идентичность берётся ИСКЛЮЧИТЕЛЬНО из userinfo
  (`fetchUserInfo`: subject, email, email_verified) — id_token нет, проверять
  нечего (`broker/oauth2.go`, ветка `else` в `upstreamIdentity`).
- OIDC: email берётся из id_token; если в id_token email ПУСТОЙ —
  выполняется fallback в userinfo (subject сверяется, email и его
  `email_verified` дозаполняются из userinfo). Fallback только при пустом
  email в id_token — непустой email из id_token userinfo-значением не
  перезаписывается.
- Граница траста: `email_verified` от провайдера само по себе НЕ даёт
  линковку. Линковка существующего локального аккаунта разрешена при
  `providerVerified && trustedForLinking(providerID, p)`; если
  `!local.EmailVerified`, пароль сбрасывается, сессии/refresh отзываются
  (`linkLocalAccount`);
  `trustedForLinking` = провайдер разрешён конфигом
  (`OAUTH_TRUST_EMAIL_PROVIDER_IDS`) И это не facebook (последний
  исключается всегда, нормализация регистра/пробелов — «Facebook» не
  обходится). Несоответствие — `ErrOAuthLinkingDenied` (pre-hijacking).

### pendingTOTP — memory-only для прямого входа (решение D2=i)

Для прямого (non-OIDC) входа `/login` без `request_id` незавершённый
TOTP-логин (шаг «пароль принят, ждём второй фактор») живёт ТОЛЬКО в
памяти процесса (`AuthService.pending` / тип `pendingTOTP` в
`broker/broker.go`): challenge TTL 5 минут, истёкшие вычищаются лениво при
Begin/Complete (без тикеров). Внутри OIDC-флоу (`request_id`) 2FA-шаг
переживает рестарт за счёт `password_user_sub` в
`auth.oidc_runtime_states` (§5). При входе на шаг парольного OIDC 2FA
web очищает любую устаревшую cookie `goauth-totp-challenge` (`Path=/login`,
`HttpOnly`, `Secure`, `SameSite=Lax`), чтобы она не перехватывала ветку
`Storage.TOTPLogin`, а `broker.CompleteTOTPLoginForRequest` принудительно
требует точного совпадения `requestID` (challenge прямого входа с пустым
`requestID` не может завершить OIDC-запрос).

### Повторное использование SSO-сессии (SSO session reuse)

При наличии валидной `__Host-goauth-session` на `/login?request_id=...`
`loginPage` (`tryReuseSessionForRequest`) уважает `prompt=login`,
`prompt=none` (ошибка OIDC `login_required`), `max_age` и `id_token_hint`
(`Subject`), загружает только не удалённого пользователя
(`CompleteSessionLogin`) и ротирует `__Host-goauth-session` (отзывая
предыдущую строку в БД), **сохраняя исходные `auth_time` и `expires_at`**
в новой строке `auth.sessions` и в `auth_time` OIDC-запроса (`id_token`).
Таким образом, тихий SSO reuse не позволяет обойти `max_age` на
последующих запросах и не продлевает 24-часовой абсолютный TTL сессии.

### AMR-семантика (id_token)

- Пароль → `amr=["pwd"]`; пароль + TOTP → `["pwd","otp"]`.
- Федеративный вход без 2FA → claim `amr` опускается.
- Федеративный вход с подтверждённым TOTP → `["otp"]`.
Реализация — единый finish-путь (`oidc/login.go`: `amrPassword`/`amrOTP`,
`CompleteLoginWithAMR`/`CompleteLoginWithResult`). Восстановление кода после
рестарта OP фиксирует `amr=["pwd"]` (см. §5) — двухфакторность уже выпущенного
кода не восстанавливается.

### JWKS-кэш upstream-провайдеров

Ключи upstream OIDC-провайдеров кэшируются per-provider (по JWKS-URL) с TTL
`JWKSCacheTTL` (по умолчанию 15 минут, `broker.Config`). При промахе по `kid`
выполняется refetch, но не чаще одного раза в 2 секунды (anti-herd,
`jwksRefetchMinInterval`); неудачный refetch существующий кэш не инвалидирует.
Следствие: выведенный из ротации ключ остаётся валидным до TTL (≤15 минут по
умолчанию). Свежесть проверяется при доступе — тикеров нет.

### Upstream-таймауты

Каждый upstream-сетевой вызов (token exchange, userinfo, emails, JWKS и
стартовый OIDC Discovery) ограничен `broker.Config.UpstreamTimeout`, по
умолчанию 10 секунд; в cmd/server — env `UPSTREAM_TIMEOUT` (см. таблицу
в README). Отсутствие таймаута в конфиге невозможно: значение 0
подменяется дефолтом, отрицательное — ошибка конфигурации.

## 8. Инварианты: реализация и подтверждение тестами

| Инвариант | Реализация (path:line) | Тест (name) |
|---|---|---|
| PHC argon2id + канальный семафор параллельных хэширований | `internal/crypto/password.go:128` (acquire), `:161` (Hash) | `internal/crypto/password_test.go`: TestPasswordSemaphoreLimit, TestPasswordSemaphoreContextCancel; PHC — TestPasswordRoundtrip, TestParsePasswordHashInvalid |
| Конверт AES-256-GCM + HKDF-субключи по назначению | `internal/crypto/envelope.go:121` (DeriveKey), `:54` (NewRowAAD), `:63` (NewPurposeAAD) | `internal/crypto/password_test.go`: TestHKDFPurposeSeparation, TestEnvelopeAADSubstitutionFails, TestEnvelopeRoundtripAndKeyIDRotation |
| Строгая линковка без Facebook | `broker/oauth2.go:866` (`trustedForLinking`) — нормализация `strings.ToLower(strings.TrimSpace(providerID))` исключает обход через регистр/пробелы | `broker/oauth2_test.go`: TestTrustedForLinkingFacebookNormalization, TestOAuthFacebookNotTrustedForLinking, TestOAuthPreHijackUnverifiedLocalDenied |
| Upstream state-cookie (`__Host-goauth-oauth-state`, constant-time до обмена кода) и очистка cookie | `broker/oauth2.go:33` (`OAuthStateCookieName`), `:366` (`constantTimeStringEqual`), `:405` (до `cfg.Exchange` `:415`); `web/handlers.go:761` | `broker/oauth2_test.go`: TestOAuthStateCookieCSRFAndTamper; `web/web_test.go`: TestOAuthBeginRedirectsAndSetsStateCookie, TestOAuthCallbackClearsStateCookieAndLogsSafeReason |
| `http.CrossOriginProtection` (Go 1.27) при `Referrer-Policy: no-referrer` | `web/middleware.go:49` (`crossOriginProtection`), `web/web.go:196` | `web/web_test.go`: TestCrossOriginProtection, TestChromePostFormsWithReferrerPolicyNoReferrer |
| Разделение rate limit (`perFormIP`/`perLoginIP`/`perTOTPIP`) и безопасная TOTP-cookie | `web/web.go:168-170`, `:198-200`, `:267-269`; `web/handlers.go:372` (`setTOTPChallengeCookie`) | `web/web_test.go`: TestRateLimitBucketsSplit, TestTOTPDBLockoutBeforeIPRateLimit, TestTOTPChallengeCookieSecure |
| Прямой `idp_hint` allowlist на `/authorize` | `web/web.go:365` (`authorizeEndpoint`), `web/handlers.go:82` | `web/web_test.go`: TestAuthorizeIDPHintDispatch |
| Условный сброс сессии на `/end_session` (защита от logout CSRF DoS) | `web/web.go:404` (`endSessionEndpoint`), `:444` (`isSameOriginPOST`) | `web/web_test.go`: TestEndSessionClearsSessionCookie |
| Self-service `/profile/oauth/{provider}/link`, запрет для soft-deleted и `telegram` | `web/handlers.go:710`, `:813`; `broker/oauth2.go:215`, `:455`; `store/postgres/mappers/runtime_mapper.xml:66-82` (`u.deleted_at IS NULL`) | `broker/oauth2_test.go`: TestOAuthSelfServiceLinkFlow, TestOAuthTelegramOIDCMixedJWKS; `web/web_test.go`: TestProfileOAuthSelfServiceLink; `store/postgres/integration_test.go`: TestFederatedLinkAndLookup |
| Ротация `APP_MASTER_KEY_PREVIOUS` и fail-fast `EnsureSigningKey` при старте | `oidc/keys.go:65`; `cmd/server/config.go:166`, `:574`; `cmd/server/main.go:266` (`buildKeyring`) | `oidc/keys_rotation_test.go`: TestEnsureSigningKeyFailFastOnUndecryptableActiveKey, TestEnsureSigningKeySucceedsWithPreviousMasterKey; `cmd/server/config_test.go`: TestLoadConfigMasterKeyPreviousValidAndBuildKeyring, TestLoadConfigMasterKeyPreviousInvalid |
| `MAILER=smtp`: TLS ≥ 1.2 и запрет CR/LF header injection | `cmd/server/mailer_smtp.go:81` (`hasHeaderControl`), `:101` (`tlsConfigForHost`) | `cmd/server/mailer_smtp_test.go`: TestSMTPMailerSTARTTLSAndSMTPS, TestSMTPMailerHeaderInjectionRejected, TestSMTPMailerContextTimeoutAndErrors |
| Auth-коды / refresh-семьи (hash, TTL, grace, double-submit, reuse-отзыв) | `store/postgres` (интеграционные) + `oidc/storage.go:824` (`AuthRequestByCode`, `authCodeGrace`), `oidc/oidc.go:86` (`defaultAuthCodeGrace`) | `store/postgres/integration_test.go`: TestAuthCodeConsumeAtomic, TestAuthCodeExpiredConsume, TestRefreshRotationGraceAndReuse, TestRefreshReuseOfRevokedRevokesSiblings, TestRuntimeStateLazyExpiryAndCleanup, TestCleanupAndLazyExpiryBoundaries; `oidc/oidc_test.go`: TestAuthCodeGraceWindowAndConcurrentSubmit; `oidc/integration_test.go`: TestPGRestartPendingAuthRequest |
| `typ=JWT` вместо RFC 9068 `at+jwt` — известное отклонение zitadel, не «чинится»; claims `scope` и `email` | `oidc/client.go:81` (`AccessTokenType`), `:97` (`IDTokenUserinfoClaimsAssertion`), `oidc/storage.go:1284` (`GetPrivateClaimsFromRequest`) | `oidc/oidc_test.go`: TestAuthorizeTokenFlow, TestIDTokenEmailScopeFilteringAndAccessTokenScope, TestClientApplicationTypeAndNativeRedirects |
| `Cache-Control: no-store` на `/oauth/token`, `/profile`, TOTP-setup | `web/middleware.go:114` (`opEndpoints`), `:163` (`noStore`) | `web/web_test.go`: TestTokenEndpointNoStore, TestProfileNoStore, TestTOTPSetupNoStore, TestTokenEndpointOversizedBody413; e2e TestE2EFullFlow |
| Rate limit `/oauth/token` по client_id (600/мин); пустой/невалидный client_id не обходит лимитер — fallback-бакет `client:unknown\|<IP>` | `web/web.go:51`, `web/middleware.go:141-150` | `web/web_ratelimit_token_test.go`: TestTokenRateLimitMissingClientID, TestTokenRateLimitIndependentBuckets, TestTokenRateLimitDistinctClients |

## 9. Политика раскрытия уязвимостей

- Контакт: адрес электронной почты владельца развёртывания (в
  примерах — `security@example.com`). PGP-ключ/fingerprint: опционально
  (TODO до публичного релиза).
- Подтверждение получения: в течение 3 рабочих дней.
- Модель: скоординированное раскрытие (coordinated disclosure) —
  публичное раскрытие после выпуска фикса и согласования даты с
  репортёром; для критичных уязвимостей — expedited-релиз.
- Safe harbor: добросовестные исследования (без доступа к чужим данным,
  без DoS, без автоматизированного массового сканирования) не
  преследуются; при обнаружении чужих данных — остановиться и сообщить.
- Не раскрывать публично до фикса; детали эксплойта не публикуются
  раньше патча.
