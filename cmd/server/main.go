// Command server — точка входа приложения goauth: конфигурация из env
// (fail-fast), wiring postgres/broker/oidc/web, http.Server с таймаутами
// из конфига и graceful shutdown по SIGINT/SIGTERM.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mastererik/goauth/broker"
	icrypto "github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/oidc"
	"github.com/mastererik/goauth/store/postgres"
	"github.com/mastererik/goauth/web"
)

// logMailer — Mailer без SMTP: письма не отправляются, факт регистрации/
// сброса фиксируется в лог. Ссылки писем (содержат токен) в лог не
// пишутся. Для продакшена используйте MAILER=smtp (mailer_smtp.go);
// наружу страницы регистрации/сброса остаются generic в обоих случаях.
type logMailer struct{}

func (logMailer) SendEmailConfirmation(_ context.Context, to string, _ string) error {
	slog.Info("email confirmation requested", "to", to)
	return nil
}

func (logMailer) SendPasswordReset(_ context.Context, to string, _ string) error {
	slog.Info("password reset requested", "to", to)
	return nil
}

// brokerKeyringAdapter адаптирует *icrypto.Keyring к broker.EnvelopeKeyring
// с сохранением байт-в-байт формата конверта и AAD.
type brokerKeyringAdapter struct{ kr *icrypto.Keyring }

func (a brokerKeyringAdapter) Encrypt(purpose string, aad broker.AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, icrypto.AAD(aad), plaintext)
}

func (a brokerKeyringAdapter) Decrypt(purpose string, aad broker.AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, icrypto.AAD(aad), envelope)
}

// oidcKeyringAdapter адаптирует *icrypto.Keyring к oidc.EnvelopeKeyring
// с сохранением байт-в-байт формата конверта, AAD и HKDF-субключей.
type oidcKeyringAdapter struct{ kr *icrypto.Keyring }

func (a oidcKeyringAdapter) Encrypt(purpose string, aad oidc.AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, icrypto.AAD(aad), plaintext)
}

func (a oidcKeyringAdapter) Decrypt(purpose string, aad oidc.AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, icrypto.AAD(aad), envelope)
}

func (a oidcKeyringAdapter) DeriveKey(purpose, keyID string) ([]byte, error) {
	return a.kr.DeriveKey(purpose, keyID)
}

func (a oidcKeyringAdapter) ActiveKeyID() string {
	return a.kr.ActiveKeyID()
}

var (
	_ broker.EnvelopeKeyring = brokerKeyringAdapter{}
	_ broker.PasswordHasher  = (*icrypto.PasswordHasher)(nil)
	_ oidc.EnvelopeKeyring   = oidcKeyringAdapter{}
)

func main() {
	if err := run(); err != nil {
		slog.Error("server exited with error", "err", err)
		os.Exit(1)
	}
}

func run() error {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	slog.Info("config loaded",
		"issuer", cfg.Issuer, "base_url", cfg.BaseURL,
		"access_ttl", cfg.AccessTTL.String(), "session_idle_ttl", cfg.SessionIdleTTL.String(),
		"trusted_proxies", len(cfg.TrustedProxies),
		"mailer", cfg.Mailer.Kind)

	// Ключи и хэширование.
	kr, err := buildKeyring(cfg)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	hasher, err := icrypto.NewPasswordHasher(cfg.Argon, cfg.PasswordSemaphore)
	if err != nil {
		return fmt.Errorf("hasher: %w", err)
	}

	// Хранилище (postgres: пользователи, сессии, токены, OIDC-runtime,
	// федеративные идентичности — один *DB реализует все интерфейсы).
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	db, err := postgres.Open(ctx, cfg.DatabaseURL, postgres.PoolConfig{})
	cancel()
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	defer db.Close()

	mailer, err := buildMailer(cfg)
	if err != nil {
		return fmt.Errorf("mailer: %w", err)
	}

	// Брокер: бизнес-логика + федеративный вход.
	bcfg := broker.DefaultConfig()
	bcfg.BaseURL = cfg.BaseURL
	bcfg.Mailer = mailer
	bcfg.Users = db
	bcfg.Sessions = db
	bcfg.Refresh = db
	bcfg.EmailTokens = db
	bcfg.Totp = db
	bcfg.BackupCodes = db
	bcfg.Federated = db
	bcfg.Hasher = hasher
	bcfg.Keyring = brokerKeyringAdapter{kr: kr}
	bcfg.SessionTTL = cfg.SessionAbsoluteTTL
	bcfg.RefreshTTL = cfg.RefreshTTL
	bcfg.RefreshGrace = cfg.RefreshGrace
	bcfg.TOTPIssuer = cfg.TOTPIssuer
	bcfg.UpstreamTimeout = cfg.UpstreamTimeout
	// Upstream OAuth-провайдеры: при пустом AuthURL, TokenURL или JWKSURL у OIDC-провайдера
	// дотягиваем метаданные из /.well-known/openid-configuration.
	if err := resolveOIDCDiscovery(context.Background(), &cfg); err != nil {
		return fmt.Errorf("oidc discovery: %w", err)
	}
	var oauthIDs []string
	if len(cfg.OAuthProviders) > 0 {
		bcfg.Providers = make(map[string]broker.OAuthProvider, len(cfg.OAuthProviders))
		for _, p := range cfg.OAuthProviders {
			bcfg.Providers[p.ID] = broker.OAuthProvider{
				ClientID:             p.ClientID,
				ClientSecret:         p.ClientSecret,
				RedirectURL:          p.RedirectURL,
				AuthURL:              p.AuthURL,
				TokenURL:             p.TokenURL,
				Issuer:               p.Issuer,
				UserInfoURL:          p.UserInfoURL,
				EmailsURL:            p.EmailsURL,
				JWKSURL:              p.JWKSURL,
				Scopes:               p.Scopes,
				OIDC:                 p.OIDC,
				TrustEmailForLinking: p.TrustEmailForLinking,
				SubjectAsLocalSub:    p.SubjectAsSub,

				AllowSignupWithoutEmail: p.SignupWithoutEmail,
				DisableSignup:           p.SignupDisabled,
				AppleTeamID:             p.AppleTeamID,
				AppleKeyID:              p.AppleKeyID,
				ApplePrivateKey:         p.ApplePrivateKey,
			}
			oauthIDs = append(oauthIDs, p.ID)
		}
	}
	svc, err := broker.NewAuthService(bcfg)
	if err != nil {
		return fmt.Errorf("broker: %w", err)
	}

	// OP (zitadel) поверх тех же хранилищ; Runtime — персистентное
	// состояние OP (переживает рестарт процесса).
	initCtx, initCancel := context.WithTimeout(context.Background(), 15*time.Second)
	provider, storage, err := oidc.NewProvider(initCtx, oidc.Config{
		Issuer:         cfg.Issuer,
		AllowInsecure:  strings.HasPrefix(cfg.Issuer, "http://"),
		Broker:         svc,
		Users:          db,
		Clients:        db,
		Keys:           db,
		Ephemeral:      db,
		Sessions:       db,
		Refresh:        db,
		Runtime:        db,
		Keyring:        oidcKeyringAdapter{kr: kr},
		AccessTokenTTL: cfg.AccessTTL,
		RefreshTTL:     cfg.RefreshTTL,
		RefreshGrace:   cfg.RefreshGrace,
	})
	initCancel()
	if err != nil {
		return fmt.Errorf("oidc provider: %w", err)
	}

	server, err := web.New(web.Config{
		Broker: svc, Provider: provider, Storage: storage,
		Sessions: db, Users: db, SessionToucher: db,
		BaseURL:        cfg.BaseURL,
		SessionIdleTTL: cfg.SessionIdleTTL,
		StateCookieTTL: bcfg.StateCookieTTL,
		TrustedProxies: cfg.TrustedProxies,
		OAuthProviders: oauthIDs,

		PasswordAuthDisabled: cfg.PasswordAuthDisabled,
		PasswordLoginEmails:  cfg.PasswordLoginEmails,
	})
	if err != nil {
		return fmt.Errorf("web server: %w", err)
	}

	mux := http.NewServeMux()
	server.Mount(mux)

	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           mux,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}

	// Graceful stop: SIGINT/SIGTERM -> прекращение приёма новых
	// соединений -> Shutdown дожидается активных запросов (до таймаута)
	// -> закрытие пула БД -> выход.
	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", httpSrv.Addr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	case <-sigCtx.Done():
		slog.Info("stop signal received")
	}

	drainCtx, drainCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer drainCancel()
	if err := httpSrv.Shutdown(drainCtx); err != nil {
		slog.Error("http drain failed", "err", err)
	}
	slog.Info("server stopped")
	return nil
}

func buildMailer(cfg Config) (broker.Mailer, error) {
	switch cfg.Mailer.Kind {
	case "", "log":
		return logMailer{}, nil
	case "smtp":
		return newSMTPMailer(cfg.Mailer, cfg.UpstreamTimeout)
	default:
		return nil, fmt.Errorf("unknown mailer %q", cfg.Mailer.Kind)
	}
}

func buildKeyring(cfg Config) (*icrypto.Keyring, error) {
	keys := make(map[string][]byte, 1+len(cfg.PreviousMasterKeys))
	for id, key := range cfg.PreviousMasterKeys {
		if id == cfg.MasterKeyID {
			return nil, fmt.Errorf("previous master key_id %q collides with active key_id", id)
		}
		keys[id] = key
	}
	keys[cfg.MasterKeyID] = cfg.MasterKey
	return icrypto.NewKeyring(keys, cfg.MasterKeyID)
}

type oidcDiscoveryDocument struct {
	Issuer      string `json:"issuer"`
	AuthURL     string `json:"authorization_endpoint"`
	TokenURL    string `json:"token_endpoint"`
	JWKSURL     string `json:"jwks_uri"`
	UserInfoURL string `json:"userinfo_endpoint"`
}

// resolveOIDCDiscovery для OIDC-провайдеров с пустым AuthURL, TokenURL или JWKSURL
// запрашивает <ISSUER>/.well-known/openid-configuration (лимит 256 KiB),
// проверяет doc.Issuer == p.Issuer и валидность http(s) URL, заполняя
// пустые AuthURL, TokenURL, JWKSURL, UserInfoURL до вызова broker.NewAuthService.
func resolveOIDCDiscovery(ctx context.Context, cfg *Config) error {
	timeout := cfg.UpstreamTimeout
	if timeout <= 0 {
		timeout = defaultUpstreamTimeout
	}
	client := &http.Client{Timeout: timeout}
	for i := range cfg.OAuthProviders {
		p := &cfg.OAuthProviders[i]
		if !p.OIDC || (p.AuthURL != "" && p.TokenURL != "" && p.JWKSURL != "") {
			continue
		}
		if p.Issuer == "" {
			return fmt.Errorf("provider %q: issuer is required for OIDC discovery", p.ID)
		}
		if err := fetchOIDCDiscovery(ctx, client, timeout, p); err != nil {
			return err
		}
	}
	return nil
}

func fetchOIDCDiscovery(ctx context.Context, client *http.Client, timeout time.Duration, p *OAuthProviderConfig) error {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	wellKnown := strings.TrimRight(p.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return fmt.Errorf("provider %q: build discovery request: %w", p.ID, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("provider %q: discovery request: %w", p.ID, err)
	}
	defer func() { _ = resp.Body.Close() }() // закрытие тела для возврата соединения в пул

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)) // дренируем ошибку без чтения больших тел
		return fmt.Errorf("provider %q: discovery status %d", p.ID, resp.StatusCode)
	}

	var doc oidcDiscoveryDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&doc); err != nil {
		return fmt.Errorf("provider %q: discovery decode: %w", p.ID, err)
	}
	if doc.Issuer != p.Issuer {
		return fmt.Errorf("provider %q: discovery issuer mismatch: got %q, want %q", p.ID, doc.Issuer, p.Issuer)
	}

	authURL := p.AuthURL
	if authURL == "" {
		authURL = doc.AuthURL
	}
	tokenURL := p.TokenURL
	if tokenURL == "" {
		tokenURL = doc.TokenURL
	}
	if !isValidHTTPURL(authURL) {
		return fmt.Errorf("provider %q: discovery invalid authorization_endpoint %q", p.ID, authURL)
	}
	if !isValidHTTPURL(tokenURL) {
		return fmt.Errorf("provider %q: discovery invalid token_endpoint %q", p.ID, tokenURL)
	}
	if p.JWKSURL == "" && doc.JWKSURL != "" && !isValidHTTPURL(doc.JWKSURL) {
		return fmt.Errorf("provider %q: discovery invalid jwks_uri %q", p.ID, doc.JWKSURL)
	}
	if p.UserInfoURL == "" && doc.UserInfoURL != "" && !isValidHTTPURL(doc.UserInfoURL) {
		return fmt.Errorf("provider %q: discovery invalid userinfo_endpoint %q", p.ID, doc.UserInfoURL)
	}

	p.AuthURL = authURL
	p.TokenURL = tokenURL
	if p.JWKSURL == "" {
		p.JWKSURL = doc.JWKSURL
	}
	if p.UserInfoURL == "" {
		p.UserInfoURL = doc.UserInfoURL
	}
	return nil
}
