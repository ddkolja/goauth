// Конфигурация cmd/server из переменных окружения: fail-fast валидация
// (любая ошибка останавливает запуск до открытия соединений). Секреты
// только из env; файлы конфигурации секретов не содержат.
package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	icrypto "github.com/mastererik/goauth/internal/crypto"
)

// Config — окружение сервера после валидации.
type Config struct {
	DatabaseURL string
	Issuer      string
	BaseURL     string
	HTTPAddr    string

	MasterKey          []byte
	MasterKeyID        string
	PreviousMasterKeys map[string][]byte

	AccessTTL          time.Duration
	RefreshTTL         time.Duration
	RefreshGrace       time.Duration
	SessionAbsoluteTTL time.Duration
	SessionIdleTTL     time.Duration
	UpstreamTimeout    time.Duration

	TrustedProxies    map[string]bool
	TelegramBotToken  string // опционально; логин через Telegram пока не смонтирован
	TOTPIssuer        string
	Argon             icrypto.PasswordParams
	PasswordSemaphore int

	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration

	// PasswordAuthDisabled (PASSWORD_AUTH_DISABLED=true) закрывает регистрацию,
	// сброс/смену пароля и парольный вход для всех, кроме PASSWORD_LOGIN_EMAILS
	// (список через запятую).
	PasswordAuthDisabled bool
	PasswordLoginEmails  map[string]bool

	OAuthProviders []OAuthProviderConfig // порядок из OAUTH_PROVIDER_IDS
	Mailer         MailerConfig
}

// MailerConfig — настройки отправки писем подтверждения и сброса пароля.
type MailerConfig struct {
	Kind    string // log (default) или smtp
	Host    string
	Port    int
	User    string
	Pass    string
	From    string
	TLSMode string // starttls (default) или smtps
}

// OAuthProviderConfig — провайдер внешнего входа из env-переменных с
// префиксом OAUTH_<ID>_ (например OAUTH_GOOGLE_CLIENT_ID для id google).
type OAuthProviderConfig struct {
	ID                   string
	Kind                 string // google, github, telegram, oidc, oauth2
	ClientID             string
	ClientSecret         string // опционально: публичный клиент, PKCE S256
	Issuer               string // непустой => OIDC
	AuthURL              string
	TokenURL             string
	JWKSURL              string // пусто => discovery или Issuer+"/.well-known/jwks.json"
	UserInfoURL          string
	EmailsURL            string
	RedirectURL          string // всегда вычисляется из BaseURL + /oauth/<id>/callback
	Scopes               []string
	OIDC                 bool
	TrustEmailForLinking bool
	SubjectAsSub         bool
	// SignupWithoutEmail — создавать аккаунт при первом входе, если
	// провайдер не отдаёт email; включено для kind=telegram.
	SignupWithoutEmail bool
	// SignupDisabled — провайдер не входит в OAUTH_SIGNUP_PROVIDER_IDS:
	// новый аккаунт через него не создаётся, только вход существующего.
	SignupDisabled bool
	// Sign in with Apple (KIND=apple): Team ID, Key ID и ключ .p8 из
	// файла OAUTH_<ID>_PRIVATE_KEY_FILE — из них собирается client_secret-JWT.
	AppleTeamID     string
	AppleKeyID      string
	AppleKeyFile    string
	ApplePrivateKey *ecdsa.PrivateKey
}

// Дефолты (prelude): access 15м, refresh 30д, grace 10с, сессия
// absolute 24ч / idle 12ч.
const (
	defaultAccessTTL          = 15 * time.Minute
	defaultRefreshTTL         = 30 * 24 * time.Hour
	defaultRefreshGrace       = 10 * time.Second
	defaultSessionAbsoluteTTL = 24 * time.Hour
	defaultSessionIdleTTL     = 12 * time.Hour
	defaultUpstreamTimeout    = 10 * time.Second
	defaultSemaphoreCap       = 2
	defaultSMTPPort           = 587
)

// errConfig — конвейер ошибок конфигурации (все ошибки собираются
// в одну, чтобы fail-fast сообщал обо всём сразу).
type errConfig struct{ errs []error }

func (e *errConfig) addf(format string, args ...any) {
	e.errs = append(e.errs, fmt.Errorf(format, args...))
}

func (e *errConfig) orNil() error { return errors.Join(e.errs...) }

// loadConfig читает окружение через getenv (в тестах — подставная).
func loadConfig(getenv func(string) string) (Config, error) {
	ec := &errConfig{}
	cfg := Config{
		Argon:             icrypto.DefaultPasswordParams(),
		PasswordSemaphore: defaultSemaphoreCap,
	}

	cfg.DatabaseURL = strings.TrimSpace(getenv("DATABASE_URL"))
	if cfg.DatabaseURL == "" {
		ec.addf("DATABASE_URL is required")
	} else if _, err := url.Parse(cfg.DatabaseURL); err != nil {
		ec.addf("DATABASE_URL: %w", err)
	}

	cfg.Issuer = strings.TrimSpace(getenv("ISSUER"))
	var issuerURL *url.URL
	if cfg.Issuer == "" {
		ec.addf("ISSUER is required")
	} else if u, err := url.Parse(cfg.Issuer); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		ec.addf("ISSUER must be an absolute http(s) URL (got %q)", cfg.Issuer)
	} else {
		issuerURL = u
	}

	cfg.BaseURL = strings.TrimSpace(getenv("BASE_URL"))
	var baseURL *url.URL
	if cfg.BaseURL == "" {
		ec.addf("BASE_URL is required")
	} else if u, err := url.Parse(cfg.BaseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		ec.addf("BASE_URL must be an absolute http(s) URL (got %q)", cfg.BaseURL)
	} else {
		baseURL = u
	}

	// Issuer и BaseURL обязаны совпадать по схеме, хосту и порту (иначе
	// discovery-метаданные, cookie и redirect'ы расходятся с фактическим публичным адресом).
	if issuerURL != nil && baseURL != nil {
		if !strings.EqualFold(issuerURL.Scheme, baseURL.Scheme) ||
			!strings.EqualFold(issuerURL.Hostname(), baseURL.Hostname()) ||
			effectivePort(issuerURL) != effectivePort(baseURL) {
			ec.addf("ISSUER (%q) scheme, host, and port must match BASE_URL (%q)", cfg.Issuer, cfg.BaseURL)
		}
	}

	cfg.MasterKeyID = strings.TrimSpace(getenv("APP_MASTER_KEY_ID"))
	if cfg.MasterKeyID == "" {
		cfg.MasterKeyID = "master"
	}
	if !isValidKeyID(cfg.MasterKeyID) {
		ec.addf("APP_MASTER_KEY_ID: invalid key_id %q", cfg.MasterKeyID)
	}
	var keyErr error
	cfg.MasterKey, keyErr = decodeMasterKey(getenv("APP_MASTER_KEY"))
	if keyErr != nil {
		ec.addf("APP_MASTER_KEY: %w", keyErr)
	}
	cfg.PreviousMasterKeys = parsePreviousMasterKeys(ec, getenv("APP_MASTER_KEY_PREVIOUS"), cfg.MasterKeyID)

	cfg.AccessTTL = durationEnv(ec, getenv, "ACCESS_TTL", defaultAccessTTL)
	cfg.RefreshTTL = durationEnv(ec, getenv, "REFRESH_TTL", defaultRefreshTTL)
	cfg.RefreshGrace = durationEnv(ec, getenv, "REFRESH_GRACE", defaultRefreshGrace)
	cfg.SessionAbsoluteTTL = durationEnv(ec, getenv, "SESSION_ABSOLUTE_TTL", defaultSessionAbsoluteTTL)
	cfg.SessionIdleTTL = durationEnv(ec, getenv, "SESSION_IDLE_TTL", defaultSessionIdleTTL)
	cfg.UpstreamTimeout = durationEnv(ec, getenv, "UPSTREAM_TIMEOUT", defaultUpstreamTimeout)
	if cfg.AccessTTL <= 0 || cfg.RefreshTTL <= 0 || cfg.RefreshGrace < 0 ||
		cfg.SessionAbsoluteTTL <= 0 || cfg.SessionIdleTTL <= 0 || cfg.UpstreamTimeout <= 0 {
		ec.addf("TTLs must be positive (grace >= 0)")
	}
	if cfg.SessionIdleTTL > cfg.SessionAbsoluteTTL {
		ec.addf("SESSION_IDLE_TTL (%s) must not exceed SESSION_ABSOLUTE_TTL (%s)",
			cfg.SessionIdleTTL, cfg.SessionAbsoluteTTL)
	}

	cfg.TrustedProxies = map[string]bool{}
	if raw := strings.TrimSpace(getenv("TRUSTED_PROXIES")); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if _, _, err := net.ParseCIDR(item); err != nil && net.ParseIP(item) == nil {
				ec.addf("TRUSTED_PROXIES: %q must be an IP or CIDR", item)
				continue
			}
			cfg.TrustedProxies[item] = true
		}
	}

	cfg.TelegramBotToken = strings.TrimSpace(getenv("TELEGRAM_BOT_TOKEN"))
	cfg.TOTPIssuer = strings.TrimSpace(getenv("TOTP_ISSUER"))
	if cfg.TOTPIssuer == "" {
		cfg.TOTPIssuer = "goauth"
	}

	intRangeEnv(ec, getenv, "ARGON_MEMORY_KIB", 1, 1<<20, func(v int) { cfg.Argon.Memory = uint32(v) })
	intRangeEnv(ec, getenv, "ARGON_ITERATIONS", 1, 64, func(v int) { cfg.Argon.Iterations = uint32(v) })
	intRangeEnv(ec, getenv, "ARGON_PARALLELISM", 1, 255, func(v int) { cfg.Argon.Parallelism = uint8(v) })
	intEnv(ec, getenv, "PASSWORD_SEMAPHORE_CAP", func(v int) { cfg.PasswordSemaphore = v })

	cfg.HTTPAddr = strings.TrimSpace(getenv("HTTP_ADDR"))
	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = ":8080"
	}
	cfg.ReadHeaderTimeout = durationEnv(ec, getenv, "HTTP_READ_HEADER_TIMEOUT", 10*time.Second)
	cfg.ReadTimeout = durationEnv(ec, getenv, "HTTP_READ_TIMEOUT", 30*time.Second)
	cfg.WriteTimeout = durationEnv(ec, getenv, "HTTP_WRITE_TIMEOUT", 60*time.Second)
	cfg.IdleTimeout = durationEnv(ec, getenv, "HTTP_IDLE_TIMEOUT", 2*time.Minute)
	cfg.ShutdownTimeout = durationEnv(ec, getenv, "HTTP_SHUTDOWN_TIMEOUT", 10*time.Second)

	cfg.PasswordAuthDisabled = boolEnv(ec, getenv, "PASSWORD_AUTH_DISABLED", false)
	cfg.PasswordLoginEmails = map[string]bool{}
	for _, item := range strings.Split(getenv("PASSWORD_LOGIN_EMAILS"), ",") {
		if e := strings.ToLower(strings.TrimSpace(item)); e != "" {
			cfg.PasswordLoginEmails[e] = true
		}
	}
	cfg.OAuthProviders = oauthProvidersEnv(ec, getenv, cfg.BaseURL)
	cfg.Mailer = mailerEnv(ec, getenv)

	return cfg, ec.orNil()
}

// mailerEnv читает MAILER (log по умолчанию, или smtp) и fail-fast проверяет
// параметры SMTP: при MAILER=log (или неустановленном) любые SMTP_* запрещены,
// при MAILER=smtp валидируются параметры доставки. Пароль/логин никогда не
// печатаются в ошибках.
func mailerEnv(ec *errConfig, getenv func(string) string) MailerConfig {
	kind := strings.ToLower(strings.TrimSpace(getenv("MAILER")))
	if kind == "" {
		kind = "log"
	}
	mc := MailerConfig{Kind: kind}
	switch kind {
	case "log":
		var setSMTP []string
		for _, name := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_FROM", "SMTP_USER", "SMTP_PASS", "SMTP_TLS_MODE"} {
			v := getenv(name)
			if name != "SMTP_PASS" {
				v = strings.TrimSpace(v)
			}
			if v != "" {
				setSMTP = append(setSMTP, name)
			}
		}
		if len(setSMTP) > 0 {
			ec.addf("MAILER=log: SMTP variables (%s) are configured; set MAILER=smtp or unset SMTP_*", strings.Join(setSMTP, ", "))
		}
		return mc
	case "smtp":
	default:
		ec.addf("MAILER: must be one of log, smtp (got %q)", kind)
		return mc
	}

	mc.Host = strings.TrimSpace(getenv("SMTP_HOST"))
	if mc.Host == "" {
		ec.addf("SMTP_HOST is required when MAILER=smtp")
	} else if strings.ContainsAny(mc.Host, " \t\r\n\x00") || (strings.Contains(mc.Host, ":") && net.ParseIP(mc.Host) == nil) {
		ec.addf("SMTP_HOST must be a hostname or IP without port")
	}

	mc.Port = defaultSMTPPort
	if strings.TrimSpace(getenv("SMTP_PORT")) != "" {
		intRangeEnv(ec, getenv, "SMTP_PORT", 1, 65535, func(v int) { mc.Port = v })
	}

	mc.From = strings.TrimSpace(getenv("SMTP_FROM"))
	if mc.From == "" {
		ec.addf("SMTP_FROM is required when MAILER=smtp")
	} else if hasHeaderControl(mc.From) {
		ec.addf("SMTP_FROM must not contain CR/LF")
	} else if addr, err := mail.ParseAddress(mc.From); err != nil || addr.Address == "" {
		ec.addf("SMTP_FROM must be a valid email address")
	}

	mc.User = strings.TrimSpace(getenv("SMTP_USER"))
	mc.Pass = getenv("SMTP_PASS")
	if (mc.User == "") != (mc.Pass == "") {
		ec.addf("SMTP_USER and SMTP_PASS must both be set or both be empty")
	} else if hasHeaderControl(mc.User) || hasHeaderControl(mc.Pass) {
		ec.addf("SMTP_USER and SMTP_PASS must not contain CR/LF")
	}

	mc.TLSMode = strings.ToLower(strings.TrimSpace(getenv("SMTP_TLS_MODE")))
	if mc.TLSMode == "" {
		mc.TLSMode = "starttls"
	}
	if mc.TLSMode != "starttls" && mc.TLSMode != "smtps" {
		ec.addf("SMTP_TLS_MODE: must be one of starttls, smtps (got %q)", mc.TLSMode)
	}
	return mc
}

// providerIDPrefix — детерминированное преобразование id провайдера в
// префикс env-переменных: заглавные буквы, не-алфанумерные символы — '_'.
func providerIDPrefix(id string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'Z':
			return r
		case r >= 'a' && r <= 'z':
			return r - 32
		default:
			return '_'
		}
	}, id)
}

// oauthProvidersEnv читает OAUTH_PROVIDER_IDS, prefixed-переменные
// OAUTH_<PREFIX>_<SUFFIX> и политики уровня goauth (OAUTH_TRUST_EMAIL_PROVIDER_IDS,
// OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS); все ошибки собираются в errConfig.
func oauthProvidersEnv(ec *errConfig, getenv func(string) string, baseURL string) []OAuthProviderConfig {
	raw := strings.TrimSpace(getenv("OAUTH_PROVIDER_IDS"))
	var seenPrefix map[string]bool
	knownIDs := map[string]bool{}
	var providers []OAuthProviderConfig
	if raw != "" {
		for _, id := range strings.Split(raw, ",") {
			id = strings.TrimSpace(id)
			if id == "" {
				ec.addf("OAUTH_PROVIDER_IDS: empty provider id in list")
				continue
			}
			// Коллизия по env-префиксу: разные id с одинаковым префиксом
			// (Google+google) читали бы одни и те же переменные.
			prefix := providerIDPrefix(id)
			if seenPrefix[prefix] {
				ec.addf("OAUTH_PROVIDER_IDS: duplicate provider prefix %q", prefix)
				continue
			}
			if seenPrefix == nil {
				seenPrefix = map[string]bool{}
			}
			seenPrefix[prefix] = true
			knownIDs[id] = true
			providers = append(providers, oauthProviderEnv(ec, getenv, baseURL, id))
		}
	}

	trustEmailIDs := parseProviderIDPolicy(ec, getenv, "OAUTH_TRUST_EMAIL_PROVIDER_IDS", knownIDs)
	subjectAsSubIDs := parseProviderIDPolicy(ec, getenv, "OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS", knownIDs)
	signupIDs := parseProviderIDPolicy(ec, getenv, "OAUTH_SIGNUP_PROVIDER_IDS", knownIDs)
	for i := range providers {
		if signupIDs != nil && !signupIDs[providers[i].ID] {
			providers[i].SignupDisabled = true
		}
		if trustEmailIDs[providers[i].ID] {
			if strings.EqualFold(providers[i].ID, "telegram") || providers[i].Kind == "telegram" {
				ec.addf("OAUTH_TRUST_EMAIL_PROVIDER_IDS: provider %q (telegram) does not provide email and cannot be trusted for linking", providers[i].ID)
			} else {
				providers[i].TrustEmailForLinking = true
			}
		}
		providers[i].SubjectAsSub = subjectAsSubIDs[providers[i].ID]
	}
	return providers
}

// parseProviderIDPolicy читает список id провайдеров политики goauth и
// проверяет fail-fast, что каждый id присутствует в OAUTH_PROVIDER_IDS.
func parseProviderIDPolicy(ec *errConfig, getenv func(string) string, name string, knownIDs map[string]bool) map[string]bool {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return nil
	}
	set := map[string]bool{}
	for _, id := range strings.Split(raw, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			ec.addf("%s: empty provider id in list", name)
			continue
		}
		if name == "OAUTH_TRUST_EMAIL_PROVIDER_IDS" && strings.EqualFold(id, "telegram") {
			ec.addf("%s: provider %q (telegram) does not provide email and cannot be trusted for linking", name, id)
			continue
		}
		if !knownIDs[id] {
			ec.addf("%s: unknown provider id %q (not in OAUTH_PROVIDER_IDS)", name, id)
			continue
		}
		set[id] = true
	}
	return set
}

// effectivePort возвращает явный порт URL или стандартный порт для http/https.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

// isValidHTTPURL проверяет, что строка является абсолютным http(s) URL.
func isValidHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Hostname() != ""
}

// oauthProviderEnv читает переменные одного провайдера с учётом пресета KIND.
// Для OIDC с непустым ISSUER пустые AUTH_URL/TOKEN_URL допускаются (заполняются
// через OIDC Discovery в main.go); для non-OIDC оба URL обязательны.
func oauthProviderEnv(ec *errConfig, getenv func(string) string, baseURL, id string) OAuthProviderConfig {
	prefix := "OAUTH_" + providerIDPrefix(id) + "_"
	env := func(suffix string) string { return strings.TrimSpace(getenv(prefix + suffix)) }

	p := OAuthProviderConfig{
		ID:           id,
		ClientID:     env("CLIENT_ID"),
		ClientSecret: env("CLIENT_SECRET"),
		Issuer:       env("ISSUER"),
		AuthURL:      env("AUTH_URL"),
		TokenURL:     env("TOKEN_URL"),
		JWKSURL:      env("JWKS_URL"),
		UserInfoURL:  env("USERINFO_URL"),
		EmailsURL:    env("EMAILS_URL"),
		RedirectURL:  strings.TrimRight(baseURL, "/") + "/oauth/" + id + "/callback",
	}

	kind := strings.ToLower(env("KIND"))
	if kind == "" {
		switch id {
		case "google", "github", "telegram", "apple":
			kind = id
		default:
			if p.Issuer != "" {
				kind = "oidc"
			} else {
				kind = "oauth2"
			}
		}
	}
	switch kind {
	case "google", "github", "telegram", "apple", "oidc", "oauth2":
		p.Kind = kind
	default:
		ec.addf("%sKIND: must be one of google, github, telegram, apple, oidc, oauth2 (got %q)", prefix, kind)
	}

	var defaultScopes []string
	var defaultOIDC bool
	switch p.Kind {
	case "google":
		if p.Issuer == "" {
			p.Issuer = "https://accounts.google.com"
		}
		if p.AuthURL == "" {
			p.AuthURL = "https://accounts.google.com/o/oauth2/v2/auth"
		}
		if p.TokenURL == "" {
			p.TokenURL = "https://oauth2.googleapis.com/token"
		}
		if p.JWKSURL == "" {
			p.JWKSURL = "https://www.googleapis.com/oauth2/v3/certs"
		}
		if p.UserInfoURL == "" {
			p.UserInfoURL = "https://openidconnect.googleapis.com/v1/userinfo"
		}
		defaultScopes = []string{"openid", "profile", "email"}
		defaultOIDC = true
	case "github":
		if p.AuthURL == "" {
			p.AuthURL = "https://github.com/login/oauth/authorize"
		}
		if p.TokenURL == "" {
			p.TokenURL = "https://github.com/login/oauth/access_token"
		}
		if p.UserInfoURL == "" {
			p.UserInfoURL = "https://api.github.com/user"
		}
		if p.EmailsURL == "" {
			p.EmailsURL = "https://api.github.com/user/emails"
		}
		defaultScopes = []string{"read:user", "user:email"}
		defaultOIDC = false
	case "telegram":
		if p.Issuer == "" {
			p.Issuer = "https://oauth.telegram.org"
		}
		if p.AuthURL == "" {
			p.AuthURL = "https://oauth.telegram.org/auth"
		}
		if p.TokenURL == "" {
			p.TokenURL = "https://oauth.telegram.org/token"
		}
		if p.JWKSURL == "" {
			p.JWKSURL = "https://oauth.telegram.org/.well-known/jwks.json"
		}
		defaultScopes = []string{"openid", "profile"}
		defaultOIDC = true
		p.SignupWithoutEmail = true
	case "apple":
		if p.Issuer == "" {
			p.Issuer = "https://appleid.apple.com"
		}
		if p.AuthURL == "" {
			p.AuthURL = "https://appleid.apple.com/auth/authorize"
		}
		if p.TokenURL == "" {
			p.TokenURL = "https://appleid.apple.com/auth/token"
		}
		if p.JWKSURL == "" {
			p.JWKSURL = "https://appleid.apple.com/auth/keys"
		}
		defaultScopes = []string{"name", "email"}
		defaultOIDC = true
	case "oidc":
		defaultScopes = []string{"openid", "profile", "email"}
		defaultOIDC = true
	default:
		defaultScopes = []string{"openid", "profile", "email"}
		defaultOIDC = p.Issuer != ""
	}

	if raw := env("SCOPES"); raw != "" {
		for _, s := range strings.Split(raw, ",") {
			if s = strings.TrimSpace(s); s != "" {
				p.Scopes = append(p.Scopes, s)
			}
		}
	} else {
		p.Scopes = defaultScopes
	}
	p.OIDC = boolEnv(ec, getenv, prefix+"OIDC", defaultOIDC)

	if p.Kind == "apple" {
		p.AppleTeamID = env("TEAM_ID")
		p.AppleKeyID = env("KEY_ID")
		p.AppleKeyFile = env("PRIVATE_KEY_FILE")
		if p.AppleTeamID == "" {
			ec.addf("%sTEAM_ID is required for apple", prefix)
		}
		if p.AppleKeyID == "" {
			ec.addf("%sKEY_ID is required for apple", prefix)
		}
		if p.AppleKeyFile == "" {
			ec.addf("%sPRIVATE_KEY_FILE is required for apple", prefix)
		} else if pemBytes, err := os.ReadFile(p.AppleKeyFile); err != nil {
			ec.addf("%sPRIVATE_KEY_FILE: %v", prefix, err)
		} else if key, err := parseApplePrivateKey(pemBytes); err != nil {
			ec.addf("%sPRIVATE_KEY_FILE: %v", prefix, err)
		} else {
			p.ApplePrivateKey = key
		}
	}
	if p.ClientID == "" {
		ec.addf("%sCLIENT_ID is required", prefix)
	}
	if p.Issuer != "" && !isValidHTTPURL(p.Issuer) {
		ec.addf("%sISSUER must be an absolute http(s) URL (got %q)", prefix, p.Issuer)
	}
	if p.OIDC && p.Issuer == "" {
		ec.addf("%sISSUER is required when OIDC is enabled", prefix)
	}
	if !p.OIDC || p.Issuer == "" {
		if p.AuthURL == "" {
			ec.addf("%sAUTH_URL is required", prefix)
		}
		if p.TokenURL == "" {
			ec.addf("%sTOKEN_URL is required", prefix)
		}
	}
	for _, u := range []struct{ name, val string }{
		{"AUTH_URL", p.AuthURL},
		{"TOKEN_URL", p.TokenURL},
		{"JWKS_URL", p.JWKSURL},
		{"USERINFO_URL", p.UserInfoURL},
		{"EMAILS_URL", p.EmailsURL},
	} {
		if u.val != "" && !isValidHTTPURL(u.val) {
			ec.addf("%s%s must be an absolute http(s) URL (got %q)", prefix, u.name, u.val)
		}
	}
	return p
}

// boolEnv читает опциональную bool-переменную.
func boolEnv(ec *errConfig, getenv func(string) string, name string, def bool) bool {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return def
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		ec.addf("%s: must be a boolean (got %q)", name, raw)
		return def
	}
	return b
}

// isValidKeyID повторяет инварианты идентификатора ключа internal/crypto
// (непустой, до 64 печатных ASCII-символов без разделителей '|', '/', '\').
func isValidKeyID(id string) bool {
	if id == "" || len(id) > 64 || strings.ContainsAny(id, "|\x00/\\") {
		return false
	}
	for _, r := range id {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// parsePreviousMasterKeys читает опциональный APP_MASTER_KEY_PREVIOUS формата
// "key_id1:key1,key_id2:key2" (ключи декодируются через decodeMasterKey).
// Секреты в сообщения об ошибках не попадают.
func parsePreviousMasterKeys(ec *errConfig, raw, activeID string) map[string][]byte {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	prev := map[string][]byte{}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			ec.addf("APP_MASTER_KEY_PREVIOUS: empty entry in list")
			continue
		}
		keyID, rawKey, ok := strings.Cut(entry, ":")
		keyID = strings.TrimSpace(keyID)
		if !ok {
			ec.addf("APP_MASTER_KEY_PREVIOUS: entry must have format key_id:key")
			continue
		}
		if keyID == "" {
			ec.addf("APP_MASTER_KEY_PREVIOUS: empty key_id in entry")
			continue
		}
		if !isValidKeyID(keyID) {
			ec.addf("APP_MASTER_KEY_PREVIOUS: invalid key_id %q", keyID)
			continue
		}
		if keyID == activeID {
			ec.addf("APP_MASTER_KEY_PREVIOUS: key_id %q collides with active APP_MASTER_KEY_ID", keyID)
			continue
		}
		if _, exists := prev[keyID]; exists {
			ec.addf("APP_MASTER_KEY_PREVIOUS: duplicate key_id %q", keyID)
			continue
		}
		decoded, err := decodeMasterKey(rawKey)
		if err != nil {
			ec.addf("APP_MASTER_KEY_PREVIOUS: key %q: %w", keyID, err)
			continue
		}
		prev[keyID] = decoded
	}
	return prev
}

// decodeMasterKey принимает hex (64 символа = 32 байта) или base64.
func decodeMasterKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("is required")
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) >= 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) >= 32 {
		return b, nil
	}
	return nil, errors.New("must be hex or base64, at least 32 bytes of key material")
}

// durationEnv читает опциональную duration-переменную.
func durationEnv(ec *errConfig, getenv func(string) string, name string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		ec.addf("%s: %w", name, err)
		return def
	}
	return d
}

// intRangeEnv читает опциональную int-переменную и проверяет [minVal, maxVal].
func intRangeEnv(ec *errConfig, getenv func(string) string, name string, minVal, maxVal int, set func(int)) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		ec.addf("%s: %w", name, err)
		return
	}
	if v < minVal || v > maxVal {
		ec.addf("%s must be in [%d, %d] (got %d)", name, minVal, maxVal, v)
		return
	}
	set(v)
}

// intEnv читает опциональную int-переменную.
func intEnv(ec *errConfig, getenv func(string) string, name string, set func(int)) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		ec.addf("%s: %w", name, err)
		return
	}
	if v <= 0 {
		ec.addf("%s must be positive (got %d)", name, v)
		return
	}
	set(v)
}

// parseApplePrivateKey разбирает .p8 Sign in with Apple (PEM, PKCS#8,
// ECDSA P-256) в ключ для подписи client_secret-JWT.
func parseApplePrivateKey(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block in private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is %T, want ECDSA (P-256)", parsed)
	}
	return key, nil
}
