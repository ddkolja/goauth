// Package broker — бизнес-логика авторизации поверх store-интерфейсов:
// регистрация/подтверждение/сброс/смена пароля, локальный логин с
// TOTP-прерыванием, refresh с grace/rotation, внешний OAuth2+PKCE со
// строгой линковкой. Публичный пакет; контракт —
// .hermes/plans/goauth/prelude.md (VERSION 1) с поправкой этапа 4:
// access/id JWT выпускает zitadel OP (этап 5), брокер владеет паролем,
// сессиями, refresh-семьями и 2FA-прерыванием (см. LoginResult).
package broker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/store"
)

// Kind-алиасы email-токенов хранилища.
const (
	kindConfirm = store.KindConfirmEmail
	kindReset   = store.KindPasswordReset
)

// DefaultPasswordSemaphoreCap — дефолтный предел параллельных argon2id
// вычислений (stage-3 nit): пик памяти = cap × m из DefaultPasswordParams.
const DefaultPasswordSemaphoreCap = 2

// Назначения конвертного шифрования (совпадают с HKDF info в internal/crypto).
const (
	PurposeTOTP       = "totp"
	PurposeOAuthState = "state-cookie"
)

// AAD — дополнительные аутентифицированные данные конверта (строка).
// Формат: "table|column|row_id" (для строк БД) или "purpose:<назначение>".
type AAD string

// Bytes возвращает байтовое представление AAD для AEAD (AES-GCM).
func (a AAD) Bytes() []byte { return []byte(a) }

// PasswordHasher — потребительский интерфейс хеширования и проверки паролей
// (argon2id PHC). Если Config.Hasher == nil, NewAuthService создаёт дефолтный
// хешер с параметрами OWASP и семафором Config.PasswordSemaphoreCap.
type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Verify(ctx context.Context, phc, password string) (bool, error)
	VerifyWithRehash(ctx context.Context, phc, password string) (ok bool, newPHC string, err error)
	VerifyDummy(ctx context.Context, password string) (bool, error)
}

// EnvelopeKeyring — потребительский интерфейс конвертного шифрования
// (TOTP-секреты в БД и зашифрованная OAuth state-cookie).
type EnvelopeKeyring interface {
	Encrypt(purpose string, aad AAD, plaintext []byte) ([]byte, error)
	Decrypt(purpose string, aad AAD, envelope []byte) ([]byte, error)
}

// BackupCodeStore — потребительский интерфейс одноразового погашения
// резервных кодов 2FA (совпадает с store.EphemeralStore.ConsumeBackupCode;
// *store/postgres.DB удовлетворяет интерфейсу).
type BackupCodeStore interface {
	ConsumeBackupCode(ctx context.Context, userID int64, codeHash []byte) error
}

// TOTPConfig — политика защиты TOTP от перебора: после MaxFailedAttempts
// неудач пользователь блокируется на Lockout (дефолт 5 / 15 минут).
type TOTPConfig struct {
	MaxFailedAttempts int
	Lockout           time.Duration
}

// DefaultTOTPConfig возвращает дефолтную политику TOTP (5 неудач / 15 минут).
func DefaultTOTPConfig() TOTPConfig {
	p := totp.DefaultPolicy()
	return TOTPConfig{
		MaxFailedAttempts: p.MaxFailedAttempts,
		Lockout:           p.Lockout,
	}
}

// Дефолты конфига (DefaultConfig).
const (
	defaultSessionTTL       = 24 * time.Hour // absolute TTL cookie-сессии
	defaultRefreshTTL       = 30 * 24 * time.Hour
	defaultRefreshGrace     = 10 * time.Second
	defaultPendingTOTPTTL   = 5 * time.Minute
	defaultStateCookieTTL   = 10 * time.Minute
	defaultTOTPIssuer       = "goauth"
	defaultSessionTokenByte = 32
	defaultChallengeByte    = 32
	defaultUpstreamTimeout  = 10 * time.Second
	defaultJWKSCacheTTL     = 15 * time.Minute
	jwksRefetchMinInterval  = 2 * time.Second // anti-herd: не чаще 1 refetch / 2 c при unknown-kid
)

// AuthenticatedUser — проверенная идентичность после пароля (или внешнего
// провайдера). ID внутренний (для store и этапа 5 Storage-адаптера),
// наружу отдаётся только Sub.
type AuthenticatedUser struct {
	UserID          int64
	Sub             string
	EmailNormalized string
	EmailVerified   bool
	TotpEnabled     bool
}

// LoginStatus — исход логина/финализации.
type LoginStatus int

const (
	// LoginSuccess — сессия и refresh-семья созданы.
	LoginSuccess LoginStatus = iota
	// LoginTOTPRequired — пароль принят, но финализация заблокирована
	// до TOTP/резервного кода (прерывание 2FA).
	LoginTOTPRequired
)

// LoginResult — результат логина (локального, OAuth или смены пароля).
//
// Форма для этапа 5 (zitadel OP): брокер НЕ выпускает access/id JWT.
// Успешный LoginResult даёт stage-5 Storage-адаптеру sub + RefreshFamilyID
// для oauth_codes.family_id и сырой RefreshToken, который адаптер вернёт
// из CreateAccessAndRefreshTokens; access/id JWT выпустит OP на /token.
// При LoginTOTPRequired сессии/семьи ещё нет: web/OP показывает запрос
// второго фактора и зовёт CompleteTOTPLogin — только она финализирует.
type LoginResult struct {
	User          AuthenticatedUser
	Status        LoginStatus
	TOTPChallenge string // только при LoginTOTPRequired (одноразовый, короткий TTL)
	SessionToken  string // сырое значение cookie сессии (в БД только хэш), только при LoginSuccess
	SessionExpiry time.Time
	// OIDCRequestID — непрозрачный ID запроса входа, переданный в
	// BeginOAuthFlowForRequest; связывает OAuth-флоу с pending auth
	// request на этапе 5. Пусто при обычном BeginOAuthFlow.
	OIDCRequestID   string
	RefreshToken    string // сырой refresh-токен, только при LoginSuccess
	RefreshFamilyID string
	RefreshExpiry   time.Time
}

// RefreshResult — результат ротации refresh (access JWT выпускает OP).
type RefreshResult struct {
	RefreshToken string
	UserID       int64
	FamilyID     string // пусто: store.RotateRefreshToken семью не возвращает
	ExpiresAt    time.Time
}

// pendingTOTP — незавершённый логин между паролем и вторым фактором.
// Живёт только в памяти процесса (без тикеров: истёкшие вычищаются лениво
// на Begin/Complete); рестарт процесса = повторный логин.
// requestID — точная привязка к запросу входа (BeginOAuthFlowForRequest):
// завершить challenge можно только с тем же самым requestID (непустой —
// только через CompleteTOTPLoginForRequest с тем же requestID; пустой —
// локальный логин и прямой OAuth — только с пустым requestID).
type pendingTOTP struct {
	user      AuthenticatedUser
	requestID string
	expires   time.Time
}

// Config — конфигурация AuthService. Нулевые TTL/лимиты заменяются
// дефолтами DefaultConfig; PasswordSemaphoreCap==0 => DefaultPasswordSemaphoreCap (2).
type Config struct {
	BaseURL string // абсолютный http(s) URL для ссылок писем
	Mailer  Mailer

	Users       store.UserStore
	Sessions    store.SessionStore
	Refresh     store.RefreshStore
	EmailTokens store.EmailTokenStore
	Totp        store.TotpStore
	// BackupCodes потребляет резервные коды (тот же *postgres.DB обычно);
	// nil допустим — резервные коды тогда не принимаются.
	BackupCodes BackupCodeStore
	// Federated необязателен для локальных флоу; OAuth-callback без него
	// вернёт ErrFederatedStoreUnavailable.
	Federated        FederatedIdentityStore
	PasswordResetter store.PasswordResetter // опционально: транзакционный сброс пароля; иначе определяется через EmailTokens/Users

	Hasher  PasswordHasher  // nil => создаётся дефолтный argon2id-хешер с семафором cap
	Keyring EnvelopeKeyring // конверт: TOTP-секреты и state-cookie

	PasswordSemaphoreCap int
	SessionTTL           time.Duration
	RefreshTTL           time.Duration
	RefreshGrace         time.Duration
	PendingTOTPTTL       time.Duration
	StateCookieTTL       time.Duration
	TOTP                 TOTPConfig
	TOTPIssuer           string
	Providers            map[string]OAuthProvider
	// UpstreamTimeout — лимит одного upstream-сетевого вызова (token
	// exchange, userinfo, JWKS). 0 => defaultUpstreamTimeout (10 c);
	// < 0 => ErrInvalidConfig.
	UpstreamTimeout time.Duration
	// JWKSCacheTTL — срок жизни закэшированных JWKS-ключей per-provider.
	// 0 => defaultJWKSCacheTTL (15 мин); < 0 => ErrInvalidConfig.
	JWKSCacheTTL time.Duration
	HTTPClient   *http.Client // nil => собственный &http.Client{} в AuthService (Timeout не задан, таймауты контекстные)
	Now          func() time.Time
}

// DefaultConfig возвращает конфиг с дефолтами (включая семафор cap=2).
func DefaultConfig() Config {
	return Config{
		PasswordSemaphoreCap: DefaultPasswordSemaphoreCap,
		SessionTTL:           defaultSessionTTL,
		RefreshTTL:           defaultRefreshTTL,
		RefreshGrace:         defaultRefreshGrace,
		PendingTOTPTTL:       defaultPendingTOTPTTL,
		StateCookieTTL:       defaultStateCookieTTL,
		UpstreamTimeout:      defaultUpstreamTimeout,
		JWKSCacheTTL:         defaultJWKSCacheTTL,
		TOTP:                 DefaultTOTPConfig(),
		TOTPIssuer:           defaultTOTPIssuer,
	}
}

// AuthService — брокер авторизации.
type AuthService struct {
	cfg     Config
	hasher  PasswordHasher
	totpSvc *totp.Service
	now     func() time.Time

	mu      sync.Mutex
	pending map[string]pendingTOTP // ключ: string(store.HashToken(challenge))

	httpClient *http.Client

	jwksMu       sync.Mutex
	jwksCache    map[string]jwksEntry   // ключ: JWKS-URL провайдера; ленивая инициализация
	jwksInFlight map[string]*jwksFlight // coalescing параллельных fetchJWKS per URL
}

// NewAuthService валидирует конфиг fail-fast и собирает сервис.
func NewAuthService(cfg Config) (*AuthService, error) {
	def := DefaultConfig()
	if cfg.PasswordSemaphoreCap == 0 {
		cfg.PasswordSemaphoreCap = def.PasswordSemaphoreCap
	}
	if cfg.PasswordSemaphoreCap < 0 {
		return nil, fmt.Errorf("%w: password semaphore cap must be >= 0 (0 = default %d)", ErrInvalidConfig, DefaultPasswordSemaphoreCap)
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = def.SessionTTL
	}
	if cfg.RefreshTTL == 0 {
		cfg.RefreshTTL = def.RefreshTTL
	}
	if cfg.RefreshGrace == 0 {
		cfg.RefreshGrace = def.RefreshGrace
	}
	if cfg.PendingTOTPTTL == 0 {
		cfg.PendingTOTPTTL = def.PendingTOTPTTL
	}
	if cfg.StateCookieTTL == 0 {
		cfg.StateCookieTTL = def.StateCookieTTL
	}
	if cfg.UpstreamTimeout == 0 {
		cfg.UpstreamTimeout = def.UpstreamTimeout
	}
	if cfg.UpstreamTimeout < 0 {
		return nil, fmt.Errorf("%w: upstream timeout must be >= 0 (0 = default %s)", ErrInvalidConfig, defaultUpstreamTimeout)
	}
	if cfg.JWKSCacheTTL == 0 {
		cfg.JWKSCacheTTL = def.JWKSCacheTTL
	}
	if cfg.JWKSCacheTTL < 0 {
		return nil, fmt.Errorf("%w: jwks cache ttl must be >= 0 (0 = default %s)", ErrInvalidConfig, defaultJWKSCacheTTL)
	}
	if cfg.TOTP.MaxFailedAttempts == 0 && cfg.TOTP.Lockout == 0 {
		cfg.TOTP = def.TOTP
	}
	if cfg.TOTPIssuer == "" {
		cfg.TOTPIssuer = def.TOTPIssuer
	}
	if len(cfg.BaseURL) == 0 {
		return nil, fmt.Errorf("%w: base URL is required", ErrInvalidConfig)
	}
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || !base.IsAbs() || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.RawQuery != "" {
		return nil, fmt.Errorf("%w: base URL must be absolute http(s) without query", ErrInvalidConfig)
	}
	if cfg.Mailer == nil {
		return nil, fmt.Errorf("%w: mailer is required", ErrInvalidConfig)
	}
	if cfg.Users == nil || cfg.Sessions == nil || cfg.Refresh == nil || cfg.EmailTokens == nil || cfg.Totp == nil {
		return nil, fmt.Errorf("%w: user/session/refresh/email-token/totp stores are required", ErrInvalidConfig)
	}
	if cfg.Keyring == nil {
		return nil, fmt.Errorf("%w: keyring is required", ErrInvalidConfig)
	}
	for id, p := range cfg.Providers {
		if p.OIDC && strings.TrimSpace(p.Issuer) == "" {
			return nil, fmt.Errorf("%w: provider %q requires non-empty issuer when OIDC is enabled", ErrInvalidConfig, id)
		}
	}
	hasher := cfg.Hasher
	if hasher == nil {
		h, err := crypto.NewPasswordHasher(crypto.DefaultPasswordParams(), cfg.PasswordSemaphoreCap)
		if err != nil {
			return nil, fmt.Errorf("%w: password hasher: %w", ErrInvalidConfig, err)
		}
		hasher = h
	}
	totpSvc, err := totp.NewService(cfg.Totp, cfg.BackupCodes, totp.Policy{
		MaxFailedAttempts: cfg.TOTP.MaxFailedAttempts,
		Lockout:           cfg.TOTP.Lockout,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: totp service: %w", ErrInvalidConfig, err)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	return &AuthService{
		cfg:        cfg,
		hasher:     hasher,
		totpSvc:    totpSvc,
		now:        now,
		pending:    make(map[string]pendingTOTP),
		httpClient: httpClient,
	}, nil
}

// Hasher возвращает хешер паролей (диагностика/тесты wiring).
func (s *AuthService) Hasher() PasswordHasher { return s.hasher }

// NormalizeEmail нормализует и валидирует email: trim, lower-case,
// один '@', локальная часть <=64, домен с точкой, длина <=254, без пробелов/контролов.
func NormalizeEmail(email string) (string, error) {
	e := strings.ToLower(strings.TrimSpace(email))
	if len(e) == 0 || len(e) > 254 {
		return "", fmt.Errorf("%w: length", ErrInvalidEmail)
	}
	for _, r := range e {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: whitespace/control", ErrInvalidEmail)
		}
	}
	local, domain, ok := strings.Cut(e, "@")
	if !ok || strings.Contains(domain, "@") || local == "" || len(local) > 64 || domain == "" || !strings.Contains(domain, ".") {
		return "", fmt.Errorf("%w: shape", ErrInvalidEmail)
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", fmt.Errorf("%w: dot placement", ErrInvalidEmail)
	}
	return e, nil
}

func authUserFromStore(u store.User) AuthenticatedUser {
	email := ""
	if u.EmailNormalized != nil {
		email = *u.EmailNormalized
	}
	return AuthenticatedUser{
		UserID:          u.ID,
		Sub:             u.Sub,
		EmailNormalized: email,
		EmailVerified:   u.EmailVerified,
		TotpEnabled:     u.TotpEnabled,
	}
}

func isCtxErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func ctxErr(err error) error {
	if isCtxErr(err) {
		return err
	}
	return nil
}

// --- Регистрация / подтверждение -------------------------------------------

// Register создаёт пользователя с email_verified=false и шлёт письмо
// подтверждения. Дубль активного email — ErrEmailExists (этап 6 решает,
// показывать ли это наружу или generic-текст).
func (s *AuthService) Register(ctx context.Context, email, password string) error {
	normalized, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	phc, err := s.hasher.Hash(ctx, password)
	if err != nil {
		if cerr := ctxErr(err); cerr != nil {
			return fmt.Errorf("broker: register: %w", err)
		}
		return fmt.Errorf("%w: %w", ErrInvalidPassword, err)
	}
	user, err := s.cfg.Users.CreateUser(ctx, store.NewUser{EmailNormalized: normalized, PasswordHash: phc})
	if err != nil {
		if errors.Is(err, store.ErrEmailExists) {
			return fmt.Errorf("%w: %w", ErrEmailExists, err)
		}
		return fmt.Errorf("broker: register: %w", err)
	}
	if err := s.sendConfirmation(ctx, user.ID, normalized); err != nil {
		// Пользователь создан (неверифицирован); ошибку не прячем —
		// вызывающий должен уметь переотправку/повтор (этап 6).
		return fmt.Errorf("broker: register: %w", err)
	}
	return nil
}

// ConfirmEmail гасит одноразовый токен и помечает email верифицированным.
// Сессию не создаёт — пользователь логинится заново.
func (s *AuthService) ConfirmEmail(ctx context.Context, token string) error {
	if strings.TrimSpace(token) == "" {
		return ErrInvalidToken
	}
	userID, err := s.cfg.EmailTokens.Consume(ctx, kindConfirm, token)
	if err != nil {
		if cerr := ctxErr(err); cerr != nil {
			return fmt.Errorf("broker: confirm email: %w", err)
		}
		return fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if err := s.cfg.Users.SetEmailVerified(ctx, userID); err != nil {
		return fmt.Errorf("broker: confirm email: %w", err)
	}
	return nil
}

// --- Парольная проверка ----------------------------------------------------

// VerifyPassword проверяет email+пароль без создания сессии/семьи.
// Неизвестный пользователь и federated-only (нет password_hash) проходят
// dummy-verify, чтобы не отличаться по работе от неверного пароля.
// Успех + устаревшие параметры PHC => best-effort rehash (ошибка обновления
// логин не блокирует: старый хэш валиден).
// Это примитив для этапа 5: zitadel Storage-адаптер зовёт его из проверки
// пароля, а Login — удобная обёртка для прямых (не-OIDC) логинов.
func (s *AuthService) VerifyPassword(ctx context.Context, email, password string) (AuthenticatedUser, error) {
	normalized, err := NormalizeEmail(email)
	if err != nil {
		_, derr := s.hasher.VerifyDummy(ctx, password) // та же работа, результат всегда false
		if cerr := ctxErr(derr); cerr != nil {
			return AuthenticatedUser{}, cerr
		}
		return AuthenticatedUser{}, ErrInvalidCredentials
	}
	user, err := s.cfg.Users.UserByEmail(ctx, normalized)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_, _ = s.hasher.VerifyDummy(ctx, password) // та же работа argon2id
			return AuthenticatedUser{}, ErrInvalidCredentials
		}
		if cerr := ctxErr(err); cerr != nil {
			return AuthenticatedUser{}, fmt.Errorf("broker: verify password: %w", err)
		}
		return AuthenticatedUser{}, fmt.Errorf("broker: verify password: %w", err)
	}
	if user.PasswordHash == nil || *user.PasswordHash == "" {
		_, _ = s.hasher.VerifyDummy(ctx, password) // federated-only: та же работа
		return AuthenticatedUser{}, ErrInvalidCredentials
	}
	ok, newPHC, err := s.hasher.VerifyWithRehash(ctx, *user.PasswordHash, password)
	if err != nil {
		if cerr := ctxErr(err); cerr != nil {
			return AuthenticatedUser{}, cerr
		}
		_, derr := s.hasher.VerifyDummy(ctx, password) // та же работа при повреждённом PHC
		if cerr := ctxErr(derr); cerr != nil {
			return AuthenticatedUser{}, cerr
		}
		return AuthenticatedUser{}, ErrInvalidCredentials
	}
	if !ok {
		return AuthenticatedUser{}, ErrInvalidCredentials
	}
	if newPHC != "" {
		// Rehash — оптимизация, не условие входа.
		_ = s.cfg.Users.UpdatePasswordHash(ctx, user.ID, newPHC) // best-effort rehash: старый хэш валиден, ошибку не возвращаем
	}
	return authUserFromStore(user), nil
}

// Login — локальный логин: VerifyPassword + (TOTP-прерывание | финализация).
// Access JWT здесь не выпускается (этап 5 / zitadel OP); см. LoginResult.
func (s *AuthService) Login(ctx context.Context, email, password string) (LoginResult, error) {
	user, err := s.VerifyPassword(ctx, email, password)
	if err != nil {
		return LoginResult{}, err
	}
	return s.finishLogin(ctx, user, "")
}

// finishLogin применяет 2FA-прерывание или финализирует сессию+семью.
// requestID привязывает TOTP-challenge к запросу входа ("" — без привязки).
func (s *AuthService) finishLogin(ctx context.Context, user AuthenticatedUser, requestID string) (LoginResult, error) {
	if user.TotpEnabled {
		challenge, err := s.beginPending(ctx, user, requestID)
		if err != nil {
			return LoginResult{}, fmt.Errorf("broker: begin totp challenge: %w", err)
		}
		return LoginResult{User: user, Status: LoginTOTPRequired, TOTPChallenge: challenge}, nil
	}
	return s.finalizeLogin(ctx, user)
}

// FinalizeLogin создаёт cookie-сессию и refresh-семью для уже полностью
// аутентифицированного пользователя. ВНИМАНИЕ: 2FA здесь НЕ проверяется —
// вызывающий обязан сначала применить VerifyTOTP/CompleteTOTPLogin, если
// TotpEnabled. Нужен этапу 5 (OP Storage после своей проверки второго
// фактора) и OAuth-пути после линковки без TOTP.
func (s *AuthService) FinalizeLogin(ctx context.Context, user AuthenticatedUser) (LoginResult, error) {
	return s.finalizeLogin(ctx, user)
}

// FinalizeSessionReuse создаёт новую cookie-сессию и refresh-семью при
// повторном использовании активной SSO-сессии, сохраняя исходные authTime и
// expiresAt (абсолютный TTL сессии и OIDC auth_time/max_age не сдвигаются).
// Нулевые/некорректные границы (expiresAt <= authTime) возвращают
// store.ErrInvalidInput; истёкшая сессия (expiresAt <= now) — store.ErrTokenExpired.
func (s *AuthService) FinalizeSessionReuse(ctx context.Context, user AuthenticatedUser, authTime, expiresAt time.Time) (LoginResult, error) {
	now := s.now()
	if authTime.IsZero() || expiresAt.IsZero() || !expiresAt.After(authTime) {
		return LoginResult{}, fmt.Errorf("broker: invalid session window: %w", store.ErrInvalidInput)
	}
	if !expiresAt.After(now) {
		return LoginResult{}, fmt.Errorf("broker: session expired: %w", store.ErrTokenExpired)
	}
	return s.finalizeLoginWindow(ctx, user, now, authTime, expiresAt)
}

func (s *AuthService) finalizeLogin(ctx context.Context, user AuthenticatedUser) (LoginResult, error) {
	now := s.now()
	return s.finalizeLoginWindow(ctx, user, now, now, now.Add(s.cfg.SessionTTL))
}

func (s *AuthService) finalizeLoginWindow(ctx context.Context, user AuthenticatedUser, now, authTime, expiresAt time.Time) (LoginResult, error) {
	// Сначала семья: при падении сессии её можно отозвать одним токеном.
	familyID, refreshToken, err := s.cfg.Refresh.CreateRefreshFamily(ctx, user.UserID, s.cfg.RefreshTTL)
	if err != nil {
		return LoginResult{}, fmt.Errorf("broker: create refresh family: %w", err)
	}
	sessionToken, err := crypto.RandomToken(defaultSessionTokenByte)
	if err != nil {
		_ = s.cfg.Refresh.RevokeRefreshToken(ctx, refreshToken) // best-effort откат семьи
		return LoginResult{}, fmt.Errorf("broker: session token: %w", err)
	}
	sess, err := s.cfg.Sessions.CreateSession(ctx, store.NewSession{
		TokenHash: store.HashToken(sessionToken),
		Sub:       user.Sub,
		AuthTime:  authTime,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		_ = s.cfg.Refresh.RevokeRefreshToken(ctx, refreshToken) // best-effort откат семьи
		return LoginResult{}, fmt.Errorf("broker: create session: %w", err)
	}
	return LoginResult{
		User:            user,
		Status:          LoginSuccess,
		SessionToken:    sessionToken,
		SessionExpiry:   sess.ExpiresAt,
		RefreshToken:    refreshToken,
		RefreshFamilyID: familyID,
		RefreshExpiry:   now.Add(s.cfg.RefreshTTL),
	}, nil
}

// --- TOTP-прерывание -------------------------------------------------------

func challengeKey(challenge string) string {
	return string(store.HashToken(challenge))
}

func (s *AuthService) purgeExpiredPendingLocked(now time.Time) {
	for k, p := range s.pending {
		if now.After(p.expires) {
			delete(s.pending, k)
		}
	}
}

func (s *AuthService) beginPending(_ context.Context, user AuthenticatedUser, requestID string) (string, error) {
	challenge, err := crypto.RandomToken(defaultChallengeByte)
	if err != nil {
		return "", err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredPendingLocked(now)
	s.pending[challengeKey(challenge)] = pendingTOTP{user: user, requestID: requestID, expires: now.Add(s.cfg.PendingTOTPTTL)}
	return challenge, nil
}

func (s *AuthService) purgeUserPending(userID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, p := range s.pending {
		if p.user.UserID == userID {
			delete(s.pending, k)
		}
	}
}

// CompleteTOTPLogin завершает прерванный логин кодом второго фактора
// (TOTP или резервный код) без привязки к запросу входа. Для challenge,
// выданного с непустой привязкой (федеративный/OIDC-флоу с request_id),
// возвращает ErrTOTPInvalid — используйте CompleteTOTPLoginForRequest.
func (s *AuthService) CompleteTOTPLogin(ctx context.Context, challenge, code string) (LoginResult, error) {
	return s.CompleteTOTPLoginForRequest(ctx, challenge, code, "")
}

// CompleteTOTPLoginForRequest завершает прерванный логин кодом второго
// фактора с точной привязкой к запросу входа (p.requestID == requestID).
// При несовпадении requestID (в том числе если прямой challenge с пустым
// p.requestID пытаются использовать для непустого requestID, или наоборот)
// возвращается ErrTOTPInvalid, а challenge НЕ сжигается (повтор с верным
// requestID в окне TTL разрешён). Неудачный код challenge не сжигает
// (защищает lockout 5/15мин в internal/totp); успех сжигает challenge и
// финализирует сессию+семью.
func (s *AuthService) CompleteTOTPLoginForRequest(ctx context.Context, challenge, code, requestID string) (LoginResult, error) {
	if challenge == "" {
		return LoginResult{}, ErrTOTPInvalid
	}
	key := challengeKey(challenge)
	s.mu.Lock()
	p, ok := s.pending[key]
	s.purgeExpiredPendingLocked(s.now())
	s.mu.Unlock()
	if !ok || s.now().After(p.expires) {
		return LoginResult{}, ErrTOTPInvalid
	}
	if p.requestID != requestID {
		// Несовпадение привязки запроса: challenge остаётся валиден для своего requestID.
		return LoginResult{}, ErrTOTPInvalid
	}
	// Свежая загрузка по sub: TOTP-стейт мог измениться после пароля.
	fresh, err := s.verifySecondFactor(ctx, p.user.Sub, code)
	if err != nil {
		return LoginResult{}, err
	}
	s.mu.Lock()
	delete(s.pending, key)
	s.mu.Unlock()
	res, err := s.finalizeLogin(ctx, fresh)
	if err != nil {
		return LoginResult{}, err
	}
	// Привязка едет с результатом: oidc.CompleteLoginWithResult сверит
	// res.OIDCRequestID с request_id из формы (defense-in-depth).
	res.OIDCRequestID = p.requestID
	return res, nil
}

// VerifyTOTP проверяет второй фактор по sub без pending-challenge —
// примитив для этапа 5 (zitadel login flow ведёт свою последовательность
// шагов) и для повторной аутентификации.
func (s *AuthService) VerifyTOTP(ctx context.Context, sub, code string) (AuthenticatedUser, error) {
	return s.verifySecondFactor(ctx, sub, code)
}

func (s *AuthService) verifySecondFactor(ctx context.Context, sub, code string) (AuthenticatedUser, error) {
	u, err := s.cfg.Users.UserBySub(ctx, sub)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return AuthenticatedUser{}, ErrTOTPInvalid
		}
		return AuthenticatedUser{}, fmt.Errorf("broker: verify totp: %w", err)
	}
	secret, err := s.decryptTOTPSecret(u)
	if err != nil {
		return AuthenticatedUser{}, fmt.Errorf("%w: %w", ErrTOTPInvalid, err)
	}
	if err := s.totpSvc.VerifyOrBackupCodeAt(ctx, u, secret, code, s.now()); err != nil {
		return AuthenticatedUser{}, fmt.Errorf("%w: %w", ErrTOTPInvalid, err)
	}
	return authUserFromStore(u), nil
}

func (s *AuthService) decryptTOTPSecret(u store.User) (string, error) {
	if len(u.TotpSecretEnc) == 0 {
		return "", nil
	}
	aad, err := crypto.NewRowAAD("users", "totp_secret_enc", u.ID)
	if err != nil {
		return "", err
	}
	pt, err := s.cfg.Keyring.Decrypt(PurposeTOTP, AAD(aad), u.TotpSecretEnc)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

func (s *AuthService) encryptTOTPSecret(userID int64, secret string) ([]byte, error) {
	aad, err := crypto.NewRowAAD("users", "totp_secret_enc", userID)
	if err != nil {
		return nil, err
	}
	return s.cfg.Keyring.Encrypt(PurposeTOTP, AAD(aad), []byte(secret))
}

// --- Refresh / Logout ------------------------------------------------------

// Refresh ротирует refresh-токен (grace/family — store). Access JWT не
// выпускается: этап 5 на /token зовёт Refresh и минтит JWT по sub.
func (s *AuthService) Refresh(ctx context.Context, refresh string) (RefreshResult, error) {
	if strings.TrimSpace(refresh) == "" {
		return RefreshResult{}, ErrInvalidRefresh
	}
	newToken, userID, err := s.cfg.Refresh.RotateRefreshToken(ctx, refresh, s.cfg.RefreshTTL, s.cfg.RefreshGrace)
	if err != nil {
		if errors.Is(err, store.ErrTokenReuse) || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrTokenExpired) {
			return RefreshResult{}, fmt.Errorf("%w: %w", ErrInvalidRefresh, err)
		}
		return RefreshResult{}, fmt.Errorf("broker: refresh: %w", err)
	}
	return RefreshResult{
		RefreshToken: newToken,
		UserID:       userID,
		ExpiresAt:    s.now().Add(s.cfg.RefreshTTL),
	}, nil
}

// Logout отзывает refresh-токен (idempotent для пустого/неизвестного).
// Cookie-сессию чистит web-слой; одиночного отзыва сессии в store нет.
func (s *AuthService) Logout(ctx context.Context, refresh string) error {
	if strings.TrimSpace(refresh) == "" {
		return nil
	}
	if err := s.cfg.Refresh.RevokeRefreshToken(ctx, refresh); err != nil {
		return fmt.Errorf("broker: logout: %w", err)
	}
	return nil
}

// revokeAll отзывает все сессии+семьи и чистит pending-challenge.
func (s *AuthService) revokeAll(ctx context.Context, userID int64) error {
	if err := s.cfg.Sessions.RevokeUserSessions(ctx, userID); err != nil {
		return fmt.Errorf("broker: revoke sessions: %w", err)
	}
	if err := s.cfg.Refresh.RevokeUserRefreshTokens(ctx, userID); err != nil {
		return fmt.Errorf("broker: revoke refresh tokens: %w", err)
	}
	s.purgeUserPending(userID)
	return nil
}
