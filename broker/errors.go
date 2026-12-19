package broker

import "errors"

// Доменные sentinel-ошибки брокера. Наружу (HTTP) отдаются generic-тексты;
// детали (причины) — только в лог вызывающей стороны. errors.Is работает
// по цепочке: большинство ошибок брокера обёрнуты вокруг этих sentinel-ов.
var (
	// ErrInvalidCredentials — неверный email/пароль или несуществующий
	// пользователь: наружу один generic-ответ (prelude, Login).
	ErrInvalidCredentials = errors.New("broker: invalid credentials")
	// ErrInvalidTelegramAuth — подпись Telegram невалидна или auth_date
	// вне окна свежести.
	ErrInvalidTelegramAuth = errors.New("broker: invalid telegram authorization")
	// ErrTelegramDisabled — бот-токен не сконфигурирован, модуль выключен.
	ErrTelegramDisabled = errors.New("broker: telegram login disabled")

	// ErrInvalidEmail — email не прошёл нормализацию/валидацию.
	ErrInvalidEmail = errors.New("broker: invalid email")
	// ErrEmailExists — активный пользователь с таким email уже есть.
	ErrEmailExists = errors.New("broker: email already exists")
	// ErrInvalidPassword — пароль отклонён политикой входа хешера
	// (пустой/сверх лимита длины).
	ErrInvalidPassword = errors.New("broker: invalid password")
	// ErrInvalidToken — одноразовый email-токен не найден/истёк/погашен.
	ErrInvalidToken = errors.New("broker: invalid token")
	// ErrInvalidRefresh — refresh-токен не найден/истёк/невалиден.
	ErrInvalidRefresh = errors.New("broker: invalid refresh token")
	// ErrTOTPInvalid — второй фактор не принят (код/бэкап-код неверны,
	// replay или lockout); наружу один generic-ответ.
	ErrTOTPInvalid = errors.New("broker: invalid totp code")
	// ErrTOTPAlreadyEnabled — TOTP уже включён для пользователя.
	ErrTOTPAlreadyEnabled = errors.New("broker: totp already enabled")
	// ErrOAuthFailed — внешний OAuth2/OIDC флоу завершился неудачей
	// (обмен кода, userinfo, проверка id_token); причина — в цепочке.
	ErrOAuthFailed = errors.New("broker: oauth2 flow failed")
	// ErrOAuthStateInvalid — state-cookie отсутствует/повреждена/истекла
	// или state в callback не совпал (login-CSRF защита).
	ErrOAuthStateInvalid = errors.New("broker: oauth2 state invalid")
	// ErrOAuthLinkingDenied — строгая линковка запрещена: нельзя доверять
	// паре (локальный email_verified, провайдер email_verified).
	ErrOAuthLinkingDenied = errors.New("broker: oauth2 linking denied")
	// ErrOAuthEmailRequired — провайдер не отдал email, а без него нельзя
	// ни привязать, ни создать локальный аккаунт (store.CreateUser
	// требует email_normalized).
	ErrOAuthEmailRequired = errors.New("broker: oauth2 email required")
	// ErrOAuthSignupDenied — создание нового аккаунта через провайдера
	// запрещено политикой (провайдер не в OAUTH_SIGNUP_PROVIDER_IDS):
	// такой провайдер используется только для входа в существующий аккаунт.
	ErrOAuthSignupDenied = errors.New("broker: oauth2 signup denied")
	// ErrFederatedStoreUnavailable — в конфиг не задан
	// FederatedIdentityStore: проверять/записывать линки негде.
	ErrFederatedStoreUnavailable = errors.New("broker: federated identity store not configured")
	// ErrInvalidConfig — конфигурация AuthService невалидна (fail-fast
	// в NewAuthService).
	ErrInvalidConfig = errors.New("broker: invalid config")
)
