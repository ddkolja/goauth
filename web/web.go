// Package web — HTTP-поверхность goauth: страницы login/2FA/register/
// reset/profile/TOTP, OAuth2-callback, cookie-сессии (__Host-),
// security headers, rate limiting и монтаж zitadel OP-handler.
//
// Публичный пакет. Handlers вызывают broker.AuthService и login-seam
// oidc.Storage; OP-endpoints (/authorize, /token, ...) обслуживает
// zitadel-провайдер из этапа 5, смонтированный в Mount.
package web

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/internal/ratelimit"
	"github.com/mastererik/goauth/oidc"
	"github.com/mastererik/goauth/store"
)

// Cookie-имена. __Host- префикс требует Secure, Path=/ и без Domain —
// атрибуты ставятся newSessionCookie.
const (
	// SessionCookieName — cookie stateful-сессии (в БД — только хэш).
	SessionCookieName = "__Host-goauth-session"
	// totpChallengeCookieName — одноразовый challenge прерванного логина
	// (Path=/login, HttpOnly, Secure, SameSite=Lax; значение — случайный
	// токен брокера, не секрет сессии).
	totpChallengeCookieName = "goauth-totp-challenge"
	// oauthLinkMarkerCookieName — route-hint cookie для маршрутизации OAuth
	// callback в self-service привязку (Path=/oauth).
	oauthLinkMarkerCookieName = "goauth-oauth-link"
)

// Дефолты.
const (
	defaultSessionIdleTTL     = 12 * time.Hour // prelude: idle 12ч
	defaultTouchThreshold     = time.Minute    // как часто обновлять last_seen
	defaultLoginRatePerMin    = 5              // prelude: 5/мин на IP и на аккаунт/email
	defaultLoginRateBurst     = 5
	defaultFormRatePerMin     = 30 // мягкий лимит на рендер GET-форм
	defaultFormRateBurst      = 20 // не отнимает квоту у POST /login и POST /login/2fa
	defaultTOTPRatePerMin     = 10 // > 5, чтобы DB TOTP lockout (5/15m) срабатывал раньше IP 429
	defaultTOTPRateBurst      = 10
	defaultTokenRatePerMinute = 600 // /token: высокая квота по client_id, не по IP
	defaultTokenRateBurst     = 100
	// defaultStateCookieTTL — дефолт TTL OAuth state-cookie; совпадает с
	// дефолтом broker.Config.StateCookieTTL (единый источник — broker).
	defaultStateCookieTTL = 10 * time.Minute
	maxBodyBytes          = 16 << 10 // MaxBytesReader на всех POST
)

// Config — конфигурация Server. Broker и Storage — потребительские
// интерфейсы web (объявлены ниже): конкретные *broker.AuthService и
// *oidc.Storage реализуют их, тесты подставляют fake.
type Config struct {
	// Broker — бизнес-логика (обязателен).
	Broker BrokerService
	// Provider — zitadel OP-handler (обязателен: /authorize, /token...).
	Provider op.OpenIDProvider
	// Storage — login-seam OP (обязателен: страница /login с request_id).
	Storage LoginSeam
	// Sessions — cookie-сессии (обязателен).
	Sessions store.SessionStore
	// Users — для профиля (обязателен).
	Users store.UserStore

	// BaseURL — абсолютный URL приложения (редиректы после действий).
	BaseURL string

	// SessionIdleTTL — idle-таймаут сессии (0 => 12ч).
	SessionIdleTTL time.Duration
	// TouchThreshold — минимальный интервал обновления last_seen (0 => 1м).
	TouchThreshold time.Duration
	// StateCookieTTL — TTL OAuth state-cookie (0 => 10м, дефолт broker).
	// cmd/server прокидывает broker.Config.StateCookieTTL.
	StateCookieTTL time.Duration

	// TrustedProxies — адреса/CIDR доверенных прокси (X-Forwarded-For).
	TrustedProxies map[string]bool

	// Rate-параметры (0 => дефолты).
	LoginRatePerMinute int
	LoginRateBurst     int
	TokenRatePerMinute int
	TokenRateBurst     int

	// PasswordAuthDisabled закрывает регистрацию, подтверждение email,
	// сброс и смену пароля (404, формы скрыты) и вход по паролю для всех,
	// кроме email из PasswordLoginEmails. Внешние провайдеры и TOTP-шаг
	// после них не затрагиваются.
	PasswordAuthDisabled bool
	// PasswordLoginEmails — нормализованные (lower-case) email, которым
	// остаётся вход по паролю при PasswordAuthDisabled (админ на время
	// миграции сайтов). Пусто => парольный вход закрыт полностью.
	PasswordLoginEmails map[string]bool

	// OAuthProviders — id провайдеров для кнопок входа (ключи broker.Config.Providers).
	OAuthProviders []string

	// SessionToucher — опциональный расширенный SessionStore с touch и
	// одиночным отзывом (реализация store/postgres). nil => idle-таймаут
	// проверяется только по last_seen_at строки (без touch) и одиночный
	// отзыв недоступен — logout тогда полагается на absolute TTL.
	SessionToucher SessionToucher

	Now func() time.Time
}

// SessionToucher — потребительский интерфейс web: touch last_seen
// (idle 12ч) и одиночный отзыв сессии. Объявлен у потребителя (prelude),
// чтобы не ломать существующие реализации store.SessionStore.
type SessionToucher interface {
	TouchSessionLastSeen(ctx context.Context, tokenHash []byte, now time.Time) error
	RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error
}

// BrokerService — потребительский интерфейс web над бизнес-логикой:
// методы по фактическим вызовам handlers.go. Реализуется *broker.AuthService.
type BrokerService interface {
	// Локальный вход.
	Login(ctx context.Context, email, password string) (broker.LoginResult, error)
	CompleteTOTPLogin(ctx context.Context, challenge, code string) (broker.LoginResult, error)
	CompleteTOTPLoginForRequest(ctx context.Context, challenge, code, requestID string) (broker.LoginResult, error)
	// Регистрация и email.
	Register(ctx context.Context, email, password string) error
	ConfirmEmail(ctx context.Context, token string) error
	// Пароль.
	RequestPasswordReset(ctx context.Context, email string) error
	ResetPassword(ctx context.Context, token, newPassword string) error
	ChangePassword(ctx context.Context, sub, currentPassword, newPassword string) (broker.LoginResult, error)
	// TOTP-профиль.
	BeginTOTPEnrollment(ctx context.Context, sub string) (broker.TOTPEnrollment, error)
	ConfirmTOTPEnrollment(ctx context.Context, sub, code string) ([]string, error)
	// Федеративный вход.
	BeginOAuthFlow(ctx context.Context, providerID string) (authURL, stateCookieValue string, err error)
	BeginOAuthFlowForRequest(ctx context.Context, providerID, requestID string) (authURL, stateCookieValue string, err error)
	HandleOAuthCallback(ctx context.Context, providerID, code, stateParam, stateCookieValue string) (broker.LoginResult, error)
}

// OAuthLinker — опциональный потребительский интерфейс привязки внешнего
// провайдера к активному пользователю (/profile). Реализуется *broker.AuthService.
type OAuthLinker interface {
	BeginOAuthLinkFlow(ctx context.Context, providerID, userSub string) (authURL, stateCookieValue string, err error)
	HandleOAuthLinkCallback(ctx context.Context, providerID, code, stateParam, stateCookieValue, currentUserSub string) error
}

// LoginSeam — потребительский интерфейс web над login-seam OP:
// методы по фактическим вызовам handlers.go. Реализуется *oidc.Storage.
type LoginSeam interface {
	PendingRequest(ctx context.Context, requestID string) (oidc.PendingAuthRequest, error)
	PasswordLogin(ctx context.Context, requestID, email, password string) (oidc.LoginOutcome, error)
	TOTPLogin(ctx context.Context, requestID, code string) (oidc.LoginOutcome, error)
	CompleteLoginWithResult(ctx context.Context, requestID string, res broker.LoginResult, amr []string) error
	CompleteSessionLogin(ctx context.Context, requestID, sub string, authTime, expiresAt time.Time, amr []string) (broker.LoginResult, error)
}

// Compile-time проверки: конкретные типы wiring'а реализуют интерфейсы
// (cmd/server присваивает их полям Config без изменений).
var (
	_ BrokerService = (*broker.AuthService)(nil)
	_ OAuthLinker   = (*broker.AuthService)(nil)
	_ LoginSeam     = (*oidc.Storage)(nil)
)

// Server — HTTP-сервер приложения (handlers + монтаж OP).
type Server struct {
	cfg            normalizedConfig
	tpl            *templates
	cop            *http.CrossOriginProtection
	perIP          *ratelimit.Registry
	perFormIP      *ratelimit.Registry
	perLoginIP     *ratelimit.Registry
	perTOTPIP      *ratelimit.Registry
	perConfirmIP   *ratelimit.Registry
	perOAuthIP     *ratelimit.Registry
	perProfileIP   *ratelimit.Registry
	perIdentity    *ratelimit.Registry
	perClientToken *ratelimit.Registry
}

// New валидирует конфигурацию fail-fast и собирает сервер.
func New(cfg Config) (*Server, error) {
	nc, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	tpl, err := parseTemplates()
	if err != nil {
		return nil, fmt.Errorf("web: templates: %w", err)
	}
	loginRate := nc.loginRatePerMin
	formRate := max(defaultFormRatePerMin, loginRate)
	formBurst := max(defaultFormRateBurst, nc.loginRateBurst)
	totpRate := max(defaultTOTPRatePerMin, loginRate)
	totpBurst := max(defaultTOTPRateBurst, nc.loginRateBurst)
	return &Server{
		cfg:            nc,
		tpl:            tpl,
		cop:            http.NewCrossOriginProtection(),
		perIP:          ratelimit.NewRegistry(float64(loginRate), nc.loginRateBurst),
		perFormIP:      ratelimit.NewRegistry(float64(formRate), formBurst),
		perLoginIP:     ratelimit.NewRegistry(float64(loginRate), nc.loginRateBurst),
		perTOTPIP:      ratelimit.NewRegistry(float64(totpRate), totpBurst),
		perConfirmIP:   ratelimit.NewRegistry(float64(loginRate), nc.loginRateBurst),
		perOAuthIP:     ratelimit.NewRegistry(float64(loginRate), nc.loginRateBurst),
		perProfileIP:   ratelimit.NewRegistry(float64(loginRate), nc.loginRateBurst),
		perIdentity:    ratelimit.NewRegistry(float64(loginRate), nc.loginRateBurst),
		perClientToken: ratelimit.NewRegistry(float64(nc.tokenRatePerMin), nc.tokenRateBurst),
	}, nil
}

type normalizedConfig struct {
	cfg             Config
	basePath        string
	sessionIdleTTL  time.Duration
	touchThreshold  time.Duration
	loginRatePerMin int
	loginRateBurst  int
	tokenRatePerMin int
	tokenRateBurst  int
	now             func() time.Time
}

func normalizeConfig(cfg Config) (normalizedConfig, error) {
	nc := normalizedConfig{cfg: cfg}
	if cfg.Broker == nil || cfg.Provider == nil || cfg.Storage == nil || cfg.Sessions == nil || cfg.Users == nil {
		return nc, fmt.Errorf("%w: broker/provider/storage/sessions/users are required", ErrInvalidConfig)
	}
	if cfg.BaseURL == "" {
		return nc, fmt.Errorf("%w: base URL is required", ErrInvalidConfig)
	}
	nc.sessionIdleTTL = cfg.SessionIdleTTL
	if nc.sessionIdleTTL == 0 {
		nc.sessionIdleTTL = defaultSessionIdleTTL
	}
	nc.touchThreshold = cfg.TouchThreshold
	if nc.touchThreshold == 0 {
		nc.touchThreshold = defaultTouchThreshold
	}
	nc.loginRatePerMin = cfg.LoginRatePerMinute
	if nc.loginRatePerMin == 0 {
		nc.loginRatePerMin = defaultLoginRatePerMin
	}
	nc.loginRateBurst = cfg.LoginRateBurst
	if nc.loginRateBurst == 0 {
		nc.loginRateBurst = defaultLoginRateBurst
	}
	nc.tokenRatePerMin = cfg.TokenRatePerMinute
	if nc.tokenRatePerMin == 0 {
		nc.tokenRatePerMin = defaultTokenRatePerMinute
	}
	nc.tokenRateBurst = cfg.TokenRateBurst
	if nc.tokenRateBurst == 0 {
		nc.tokenRateBurst = defaultTokenRateBurst
	}
	nc.now = cfg.Now
	if nc.now == nil {
		nc.now = time.Now
	}
	return nc, nil
}

// Mount регистрирует все маршруты в mux (метод-специфичные шаблоны
// ServeMux Go 1.22): страницы приложения, ассеты, OP-endpoints zitadel.
func (s *Server) Mount(mux *http.ServeMux) {
	// sec: security headers + MaxBytesReader на POST (все собственные страницы).
	sec := func(h http.HandlerFunc) http.Handler {
		return s.securityHeaders(s.wrap(h))
	}
	formLimiter := s.rateLimitWith(s.perFormIP)
	loginSubmitLimiter := s.rateLimitWith(s.perLoginIP)
	totpSubmitLimiter := s.rateLimitWith(s.perTOTPIP)
	authLimiter := s.rateLimitWith(s.perIP)
	confirmLimiter := s.rateLimitWith(s.perConfirmIP)
	oauthLimiter := s.rateLimitWith(s.perOAuthIP)
	profileLimiter := s.rateLimitWith(s.perProfileIP)

	mux.HandleFunc("GET /assets/style.css", s.assetStylesheet)
	mux.HandleFunc("GET /favicon.ico", s.favicon)
	mux.HandleFunc("GET /healthz", s.health)

	// Публичные страницы.
	mux.Handle("GET /data-deletion", sec(http.HandlerFunc(s.dataDeletionPage)))
	mux.Handle("GET /login", formLimiter(sec(http.HandlerFunc(s.loginPage))))
	mux.Handle("POST /login", loginSubmitLimiter(sec(http.HandlerFunc(s.loginSubmit))))
	mux.Handle("POST /login/2fa", totpSubmitLimiter(sec(http.HandlerFunc(s.login2FA))))
	mux.Handle("GET /register", formLimiter(sec(http.HandlerFunc(s.registerPage))))
	mux.Handle("POST /register", s.passwordOnly(authLimiter(sec(http.HandlerFunc(s.registerSubmit)))))
	mux.Handle("GET /confirm-email", s.passwordOnly(confirmLimiter(sec(http.HandlerFunc(s.confirmEmailPage)))))
	mux.Handle("POST /confirm-email", s.passwordOnly(confirmLimiter(sec(http.HandlerFunc(s.confirmEmailPage)))))
	mux.Handle("GET /password-reset", s.passwordOnly(formLimiter(sec(http.HandlerFunc(s.resetRequestPage)))))
	mux.Handle("POST /password-reset", s.passwordOnly(authLimiter(sec(http.HandlerFunc(s.resetRequestSubmit)))))
	mux.Handle("GET /password-reset/confirm", s.passwordOnly(sec(http.HandlerFunc(s.resetConfirmPage))))
	mux.Handle("POST /password-reset/confirm", s.passwordOnly(authLimiter(sec(http.HandlerFunc(s.resetConfirmSubmit)))))

	// Авторизованные (cookie-сессия).
	mux.Handle("GET /{$}", sec(s.requireSession(s.homeRedirect)))
	mux.Handle("GET /profile", sec(s.requireSession(s.profilePage)))
	mux.Handle("POST /profile/change-password", s.passwordOnly(profileLimiter(sec(s.requireSession(s.changePasswordSubmit)))))
	mux.Handle("GET /profile/totp/setup", profileLimiter(sec(s.requireSession(s.totpSetupPage))))
	mux.Handle("POST /profile/totp/confirm", profileLimiter(sec(s.requireSession(s.totpConfirmSubmit))))
	mux.Handle("POST /profile/oauth/{provider}/link", profileLimiter(sec(s.requireSession(s.profileOAuthLinkBegin))))
	mux.Handle("POST /logout", profileLimiter(sec(s.requireSession(s.logoutSubmit))))

	// Федеративный вход.
	mux.Handle("GET /oauth/{provider}/begin", oauthLimiter(sec(http.HandlerFunc(s.oauthBegin))))
	mux.Handle("GET /oauth/{provider}/callback", oauthLimiter(sec(http.HandlerFunc(s.oauthCallback))))
	// Sign in with Apple присылает callback формой (response_mode=form_post).
	mux.Handle("POST /oauth/{provider}/callback", oauthLimiter(sec(http.HandlerFunc(s.oauthCallback))))

	// OP-endpoints zitadel (mount отдельных путей: mux корня занят web).
	opHandler := s.cfg.cfg.Provider
	authzPath := s.cfg.cfg.Provider.AuthorizationEndpoint().Relative()
	endSessionPath := s.cfg.cfg.Provider.EndSessionEndpoint().Relative()
	opPaths := []string{
		"/.well-known/openid-configuration",
		authzPath,
		authzPath + "/callback",
		s.cfg.cfg.Provider.TokenEndpoint().Relative(),
		s.cfg.cfg.Provider.IntrospectionEndpoint().Relative(),
		s.cfg.cfg.Provider.UserinfoEndpoint().Relative(),
		s.cfg.cfg.Provider.RevocationEndpoint().Relative(),
		endSessionPath,
		s.cfg.cfg.Provider.KeysEndpoint().Relative(),
	}
	seen := map[string]bool{}
	for _, p := range opPaths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		h := s.opEndpoints(opHandler)
		switch p {
		case authzPath:
			h = s.authorizeEndpoint(h)
		case endSessionPath:
			h = s.endSessionEndpoint(h)
		}
		mux.Handle(p, h)
	}
}

// wrap применяется ко всем собственным страницам: MaxBytesReader на POST.
func (s *Server) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) favicon(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) allowedOAuthProvider(id string) (string, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", false
	}
	for _, p := range s.cfg.cfg.OAuthProviders {
		if p == id {
			return p, true
		}
	}
	return "", false
}

func (s *Server) authorizeEndpoint(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sc, ok := s.sessionFromRequest(r); ok {
			r = r.WithContext(oidc.WithSessionSubject(r.Context(), sc.Session.Sub))
		}
		validHint, hasValidHint := s.allowedOAuthProvider(r.URL.Query().Get("idp_hint"))
		if r.URL.Query().Has("idp_hint") {
			u := *r.URL
			q := u.Query()
			q.Del("idp_hint")
			u.RawQuery = q.Encode()
			r2 := r.Clone(r.Context())
			r2.URL = &u
			r = r2
		}
		if !hasValidHint {
			next.ServeHTTP(w, r)
			return
		}
		bw := newBufferedResponseWriter()
		next.ServeHTTP(bw, r)
		if bw.code == http.StatusFound || bw.code == http.StatusSeeOther {
			if loc := bw.header.Get("Location"); loc != "" {
				if lu, err := url.Parse(loc); err == nil && lu.Path == "/login" && lu.Query().Get("request_id") != "" {
					lq := lu.Query()
					lq.Set("idp_hint", validHint)
					lu.RawQuery = lq.Encode()
					bw.header.Set("Location", lu.String())
				}
			}
		}
		flushBufferedResponse(w, bw)
	})
}

// endSessionEndpoint буферизует ответ OP /end_session и очищает браузерную
// сессию (__Host-goauth-session в cookie + отзыв в БД), только если OP
// завершился 2xx/3xx И запрос подтверждён id_token_hint либо same-origin POST
// (защита от анонимного cross-site GET logout DoS).
func (s *Server) endSessionEndpoint(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		sameOriginPOST := s.isSameOriginPOST(r)
		bw := newBufferedResponseWriter()
		next.ServeHTTP(bw, r)

		status := bw.code
		if status == 0 {
			status = http.StatusOK
		}
		hasHint := strings.TrimSpace(r.FormValue("id_token_hint")) != ""
		if status >= http.StatusOK && status < http.StatusBadRequest && (hasHint || sameOriginPOST) {
			if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
				s.revokeSession(r.Context(), store.HashToken(c.Value))
			}
			clearSessionCookie(bw)
		}
		flushBufferedResponse(w, bw)
	})
}

func flushBufferedResponse(w http.ResponseWriter, bw *bufferedResponseWriter) {
	status := bw.code
	if status == 0 {
		status = http.StatusOK
	}
	for k, vals := range bw.header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(status)
	if bw.body.Len() > 0 {
		_, _ = w.Write(bw.body.Bytes())
	}
}

func (s *Server) isSameOriginPOST(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	if len(r.Header.Values("Sec-Fetch-Site")) > 1 {
		return false
	}
	cop := s.cop
	if cop == nil {
		cop = &http.CrossOriginProtection{}
	}
	if err := cop.Check(r); err != nil {
		if r.Header.Get("Sec-Fetch-Site") == "" {
			if origin := r.Header.Get("Origin"); origin != "" && s.sameOrigin(origin, r.Host) {
				return true
			}
		}
		return false
	}
	if r.Header.Get("Sec-Fetch-Site") == "" {
		if origin := r.Header.Get("Origin"); origin != "" && !s.sameOrigin(origin, r.Host) {
			return false
		}
	}
	return true
}

type bufferedResponseWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{header: make(http.Header)}
}

func (b *bufferedResponseWriter) Header() http.Header { return b.header }

func (b *bufferedResponseWriter) WriteHeader(statusCode int) {
	if b.code == 0 {
		b.code = statusCode
	}
}

func (b *bufferedResponseWriter) Write(p []byte) (int, error) {
	if b.code == 0 {
		b.code = http.StatusOK
	}
	return b.body.Write(p)
}

func (s *Server) rateLimitWith(reg *ratelimit.Registry) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := ratelimit.ClientIP(r, s.cfg.cfg.TrustedProxies)
			if !reg.Allow("ip:" + ip) {
				retryAfter(w)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// passwordOnly оборачивает маршруты парольной модели (регистрация, сброс,
// подтверждение email, смена пароля): при PasswordAuthDisabled — 404.
func (s *Server) passwordOnly(h http.Handler) http.Handler {
	if !s.cfg.cfg.PasswordAuthDisabled {
		return h
	}
	return http.HandlerFunc(s.notFound)
}

// passwordLoginAllowed — разрешён ли вход по паролю для email.
func (s *Server) passwordLoginAllowed(email string) bool {
	if !s.cfg.cfg.PasswordAuthDisabled {
		return true
	}
	return s.cfg.cfg.PasswordLoginEmails[strings.ToLower(strings.TrimSpace(email))]
}
