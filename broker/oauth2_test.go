package broker

import (
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/store"
)

// Fake upstream-провайдер: OIDC (token с id_token + JWKS + userinfo)
// или plain OAuth2 (только userinfo, facebook-style).

type fakeProvider struct {
	srv *httptest.Server

	key      *rsa.PrivateKey // JWKS публика от этого ключа
	signKey  *rsa.PrivateKey // ключ подписи id_token (обычно = key)
	otherKey *rsa.PrivateKey
	kid      string

	now func() time.Time

	// Настраиваемые claims.
	subject           string
	email             string
	emailVerified     bool
	expOffset         time.Duration
	aud               string // пусто => clientID
	issOverride       string
	nonceOverride     string // пусто => expectedNonce из cookie
	signWithOther     bool
	audList           bool // aud как JSON-массив
	azpOverride       string
	omitAZP           bool
	algOverride       string
	omitKID           bool
	rawIDToken        string
	claimsRawOverride string

	jwksStatus     int
	jwksBody       string
	jwksDelay      time.Duration
	userinfoStatus int
	userinfoBody   string
	userinfoSub    string
	emailsStatus   int
	emailsBody     string

	mu             sync.Mutex
	tokenHits      int
	userinfoHits   int
	emailsHits     int
	jwksHits       int
	userinfoAccept string
	emailsAccept   string
	verifierSeen   string
	expectedNonce  string // выставляет тест после BeginOAuthFlow
}

func newFakeProvider(t *testing.T, key *rsa.PrivateKey, now func() time.Time) *fakeProvider {
	t.Helper()
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("other key: %v", err)
	}
	p := &fakeProvider{
		key: key, otherKey: other, kid: "test-kid-1", now: now,
		subject: "upstream-sub-1", email: "victim@example.com", emailVerified: true,
		expOffset: 5 * time.Minute,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", p.handleToken)
	mux.HandleFunc("/jwks", p.handleJWKS)
	mux.HandleFunc("/userinfo", p.handleUserInfo)
	mux.HandleFunc("/user/emails", p.handleEmails)
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeProvider) setExpectedNonce(n string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.expectedNonce = n
}

func (p *fakeProvider) hits() (token, userinfo int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokenHits, p.userinfoHits
}

func (p *fakeProvider) verifier() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.verifierSeen
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (p *fakeProvider) iss() string {
	if p.issOverride != "" {
		return p.issOverride
	}
	return p.srv.URL
}

func (p *fakeProvider) audience() string {
	if p.aud != "" {
		return p.aud
	}
	return "oauth-client-1"
}

func (p *fakeProvider) handleToken(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.tokenHits++
	p.mu.Unlock()
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "good-code" {
		http.Error(w, "bad grant", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	p.verifierSeen = r.Form.Get("code_verifier")
	p.mu.Unlock()
	key := p.key
	if p.signWithOther {
		key = p.otherKey
	}
	nonce := p.expectedNonce
	if p.nonceOverride != "" {
		nonce = p.nonceOverride
	}
	now := p.now()
	alg := "RS256"
	if p.algOverride != "" {
		alg = p.algOverride
	}
	header := map[string]any{"alg": alg, "typ": "JWT"}
	if !p.omitKID {
		header["kid"] = p.kid
	}
	audVal := any(p.audience())
	if p.audList {
		audVal = []string{p.audience(), "other-aud"}
	}
	claims := map[string]any{
		"iss": p.iss(), "aud": audVal, "sub": p.subject,
		"email": p.email, "email_verified": p.emailVerified,
		"nonce": nonce, "exp": now.Add(p.expOffset).Unix(), "iat": now.Unix(),
	}
	if p.azpOverride != "" {
		claims["azp"] = p.azpOverride
	} else if p.audList && !p.omitAZP {
		claims["azp"] = p.audience()
	}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	if p.claimsRawOverride != "" {
		cb = []byte(p.claimsRawOverride)
	}
	signing := b64url(hb) + "." + b64url(cb)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, stdcrypto.SHA256, sum[:])
	if err != nil {
		http.Error(w, "sign failed", http.StatusInternalServerError)
		return
	}
	idToken := signing + "." + b64url(sig)
	if p.rawIDToken != "" {
		idToken = p.rawIDToken
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "access-token-1", "token_type": "Bearer",
		"expires_in": 3600, "id_token": idToken,
	})
}

func (p *fakeProvider) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	p.jwksHits++
	kid := p.kid
	delay := p.jwksDelay
	status := p.jwksStatus
	body := p.jwksBody
	p.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if status != 0 {
		http.Error(w, "jwks error", status)
		return
	}
	if body != "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
		return
	}
	pub := p.key.Public().(*rsa.PublicKey)
	n := b64url(pub.N.Bytes())
	e := b64url(big.NewInt(int64(pub.E)).Bytes())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": n, "e": e,
		}},
	})
}

func (p *fakeProvider) jwksFetches() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.jwksHits
}

func (p *fakeProvider) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.userinfoHits++
	p.userinfoAccept = r.Header.Get("Accept")
	status := p.userinfoStatus
	body := p.userinfoBody
	sub := p.subject
	if p.userinfoSub != "" {
		sub = p.userinfoSub
	}
	p.mu.Unlock()
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "no token", http.StatusUnauthorized)
		return
	}
	if status != 0 {
		http.Error(w, "userinfo error", status)
		return
	}
	if body != "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"sub": sub, "id": sub,
		"email": p.email, "email_verified": p.emailVerified,
	})
}

func (p *fakeProvider) handleEmails(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.emailsHits++
	p.emailsAccept = r.Header.Get("Accept")
	status := p.emailsStatus
	body := p.emailsBody
	p.mu.Unlock()
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "no token", http.StatusUnauthorized)
		return
	}
	if status != 0 {
		http.Error(w, "emails error", status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if body != "" {
		_, _ = w.Write([]byte(body))
		return
	}
	_, _ = w.Write([]byte("[]"))
}

func (p *fakeProvider) emailsFetches() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.emailsHits
}

func (p *fakeProvider) acceptHeaders() (userinfo, emails string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.userinfoAccept, p.emailsAccept
}

// plain-провайдер (facebook-style): /token без id_token.
func newPlainProvider(t *testing.T, now func() time.Time) *fakeProvider {
	t.Helper()
	p := &fakeProvider{now: now, subject: "fb-12345", email: "fbuser@example.com", emailVerified: true}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.tokenHits++
		p.mu.Unlock()
		_ = r.ParseForm()
		p.mu.Lock()
		p.verifierSeen = r.Form.Get("code_verifier")
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fb-access", "token_type": "Bearer", "expires_in": 3600,
		})
	})
	mux.HandleFunc("/userinfo", p.handleUserInfo)
	mux.HandleFunc("/user/emails", p.handleEmails)
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func oauthEnv(t *testing.T, prov *fakeProvider, clock *testClock, opts ...func(*Config)) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	// Пересобираем сервис с провайдером (newTestEnv провайдеров не знает).
	cfg := DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	cfg.Mailer = e.mail
	cfg.Users, cfg.Sessions, cfg.Refresh, cfg.EmailTokens, cfg.Totp = e.fake, e.fake, e.fake, e.fake, e.fake
	cfg.BackupCodes, cfg.Federated = e.fake, e.fake
	cfg.Hasher = fastHasher(t, 64)
	cfg.Keyring = testKeyring(t)
	cfg.Now = clock.Now
	for _, opt := range opts {
		opt(&cfg)
	}
	cfg.Providers = map[string]OAuthProvider{
		"google": {
			ClientID: "oauth-client-1", ClientSecret: "oauth-secret",
			RedirectURL: "https://auth.example.com/oauth2/google/callback",
			AuthURL:     prov.srv.URL + "/authorize", TokenURL: prov.srv.URL + "/token",
			Issuer: prov.srv.URL, UserInfoURL: prov.srv.URL + "/userinfo",
			JWKSURL: prov.srv.URL + "/jwks",
			Scopes:  []string{"openid", "email"}, OIDC: true, TrustEmailForLinking: true,
		},
		"facebook": {
			ClientID: "fb-client", ClientSecret: "fb-secret",
			RedirectURL: "https://auth.example.com/oauth2/facebook/callback",
			AuthURL:     prov.srv.URL + "/authorize", TokenURL: prov.srv.URL + "/token",
			UserInfoURL: prov.srv.URL + "/userinfo",
			Scopes:      []string{"email"}, OIDC: false, TrustEmailForLinking: true,
		},
		"github": {
			ClientID: "gh-client", ClientSecret: "gh-secret",
			RedirectURL: "https://auth.example.com/oauth/github/callback",
			AuthURL:     prov.srv.URL + "/authorize", TokenURL: prov.srv.URL + "/token",
			UserInfoURL: prov.srv.URL + "/userinfo",
			EmailsURL:   prov.srv.URL + "/user/emails",
			Scopes:      []string{"read:user", "user:email"}, OIDC: false, TrustEmailForLinking: true,
		},
	}
	svc, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("oauth svc: %v", err)
	}
	e.svc = svc
	e.clock = clock
	return e
}

// upstreamTimeoutTests — T-A2: зависшие upstream-вызовы обрываются по
// cfg.UpstreamTimeout и наружу отдаётся ErrOAuthFailed; HTTPClient nil
// (библиотечный путь) тоже ограничен.
func TestUpstreamTimeout(t *testing.T) {
	block := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block
	}))
	t.Cleanup(hang.Close)
	t.Cleanup(func() { close(block) }) // LIFO: закрывает канал до hang.Close
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	p := newFakeProvider(t, testRSAKey(t), clock.Now)
	p.srv = hang // все upstream URL теперь указывают на зависший сервер
	cfgMut := func(c *Config) { c.UpstreamTimeout = 50 * time.Millisecond }

	t.Run("token exchange", func(t *testing.T) {
		e := oauthEnv(t, p, clock, cfgMut)
		_, _, _, err := beginAndCallback(t, e, p, "google")
		if !errors.Is(err, ErrOAuthFailed) {
			t.Fatalf("want ErrOAuthFailed, got %v", err)
		}
	})
	t.Run("userinfo", func(t *testing.T) {
		e := oauthEnv(t, p, clock, cfgMut)
		prov := e.svc.cfg.Providers["facebook"]
		_, err := e.svc.fetchUserInfo(context.Background(), prov, &oauth2.Token{AccessToken: "x"})
		if !errors.Is(err, ErrOAuthFailed) {
			t.Fatalf("want ErrOAuthFailed, got %v", err)
		}
	})
	t.Run("emails", func(t *testing.T) {
		e := oauthEnv(t, p, clock, cfgMut)
		prov := e.svc.cfg.Providers["github"]
		_, err := e.svc.fetchVerifiedEmail(context.Background(), prov, &oauth2.Token{AccessToken: "x"})
		if !errors.Is(err, ErrOAuthFailed) {
			t.Fatalf("want ErrOAuthFailed, got %v", err)
		}
	})
	t.Run("jwks", func(t *testing.T) {
		e := oauthEnv(t, p, clock, cfgMut)
		_, err := e.svc.publicKeyForKID(context.Background(),
			e.svc.cfg.Providers["google"], "test-kid-1")
		if !errors.Is(err, ErrOAuthFailed) {
			t.Fatalf("want ErrOAuthFailed, got %v", err)
		}
	})
	t.Run("default when unset", func(t *testing.T) {
		e := oauthEnv(t, p, clock)
		if e.svc.cfg.UpstreamTimeout != defaultUpstreamTimeout {
			t.Fatalf("want default %s, got %s", defaultUpstreamTimeout, e.svc.cfg.UpstreamTimeout)
		}
	})
}

func TestUpstreamTimeoutNegativeConfig(t *testing.T) {
	e := newTestEnv(t)
	cfg := DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	cfg.Mailer = e.mail
	cfg.Users, cfg.Sessions, cfg.Refresh, cfg.EmailTokens, cfg.Totp = e.fake, e.fake, e.fake, e.fake, e.fake
	cfg.BackupCodes, cfg.Federated = e.fake, e.fake
	cfg.Hasher = fastHasher(t, 64)
	cfg.Keyring = testKeyring(t)
	cfg.UpstreamTimeout = -time.Second
	if _, err := NewAuthService(cfg); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("want ErrInvalidConfig, got %v", err)
	}
}

// beginAndCallback: Begin -> (подставить nonce провайдеру) -> callback.
func beginAndCallback(t *testing.T, e *testEnv, prov *fakeProvider, providerID string) (LoginResult, string, string, error) {
	t.Helper()
	ctx := context.Background()
	authURL, cookieVal, err := e.svc.BeginOAuthFlow(ctx, providerID)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	payload, err := e.svc.decryptState(cookieVal)
	if err != nil {
		t.Fatalf("decrypt state: %v", err)
	}
	prov.setExpectedNonce(payload.Nonce)
	res, err := e.svc.HandleOAuthCallback(ctx, providerID, "good-code", payload.State, cookieVal)
	return res, authURL, payload.Verifier, err
}

func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	return k
}

func TestOAuthGoogleNewAccountAndReturning(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	e := oauthEnv(t, prov, clock)
	ctx := context.Background()

	res, authURL, verifier, err := beginAndCallback(t, e, prov, "google")
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	if res.Status != LoginSuccess || res.SessionToken == "" || res.RefreshToken == "" {
		t.Fatalf("result: %+v", res)
	}
	// PKCE: verifier доехал до /token, challenge в authURL = S256(verifier).
	if prov.verifier() != verifier {
		t.Errorf("verifier at token endpoint = %q, want cookie verifier", prov.verifier())
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("auth url: %v", err)
	}
	q := u.Query()
	sum := sha256.Sum256([]byte(verifier))
	if q.Get("code_challenge") != b64url(sum[:]) || q.Get("code_challenge_method") != "S256" {
		t.Errorf("pkce params: challenge=%q method=%q", q.Get("code_challenge"), q.Get("code_challenge_method"))
	}
	if q.Get("state") == "" || q.Get("nonce") == "" {
		t.Errorf("state/nonce missing in auth url: %s", authURL)
	}
	stored, ok := e.fake.userByEmailDirect("victim@example.com")
	if !ok {
		t.Fatal("oauth user must be created")
	}
	if !stored.EmailVerified {
		t.Error("google-verified email on new account must set local verified=true")
	}
	if res.User.UserID != stored.ID {
		t.Errorf("result user %d, stored %d", res.User.UserID, stored.ID)
	}

	// Возвращающийся пользователь по привязке (provider,subject).
	res2, _, _, err := beginAndCallback(t, e, prov, "google")
	if err != nil {
		t.Fatalf("callback2: %v", err)
	}
	if res2.User.UserID != stored.ID {
		t.Errorf("returning user mismatch: %d vs %d", res2.User.UserID, stored.ID)
	}
	if len(e.fake.links) != 1 {
		t.Errorf("links: %v, want exactly 1", e.fake.links)
	}
	_ = ctx
}

func TestOAuthLinkHappyPath(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.email = "local@example.com"
	e := oauthEnv(t, prov, clock)
	local := e.registerConfirmed(t, "local@example.com", "password-123")

	res, _, _, err := beginAndCallback(t, e, prov, "google")
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	if res.User.UserID != local.ID {
		t.Fatalf("linked user = %d, want local %d", res.User.UserID, local.ID)
	}
	if len(e.fake.links) != 1 || e.fake.links[0] != "google:upstream-sub-1" {
		t.Fatalf("links: %v", e.fake.links)
	}
}

func TestOAuthLinkUnverifiedLocalResetsCredentials(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.email = "hijack@example.com"
	e := oauthEnv(t, prov, clock)
	ctx := context.Background()
	// Атакующий зарегистрировал (не подтвердил) email жертвы.
	if err := e.svc.Register(ctx, "hijack@example.com", "attacker-password"); err != nil {
		t.Fatalf("register: %v", err)
	}

	// Владелец ящика входит через доверенного провайдера (email_verified=true):
	// привязка разрешена, но пароль атакующего сброшен, сессии отозваны.
	res, _, _, err := beginAndCallback(t, e, prov, "google")
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	if !res.User.EmailVerified {
		t.Fatal("email must become verified after provider-confirmed link")
	}
	if len(e.fake.links) != 1 {
		t.Fatalf("link must be written: %v", e.fake.links)
	}
	if len(e.fake.revokedSessions) == 0 || len(e.fake.revokedRefresh) == 0 {
		t.Fatal("pre-existing sessions and refresh families must be revoked")
	}
	if _, err := e.svc.Login(ctx, "hijack@example.com", "attacker-password"); err == nil {
		t.Fatal("attacker password must no longer work")
	}
}

func TestOAuthLinkingDeniedProviderUnverified(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.email = "local2@example.com"
	prov.emailVerified = false
	e := oauthEnv(t, prov, clock)
	e.registerConfirmed(t, "local2@example.com", "password-123")

	if _, _, _, err := beginAndCallback(t, e, prov, "google"); !errors.Is(err, ErrOAuthLinkingDenied) {
		t.Fatalf("callback err=%v, want ErrOAuthLinkingDenied", err)
	}
	if e.fake.sessionCount() != 0 {
		t.Fatal("no session on denied linking")
	}
}

func TestOAuthDisableSignupBlocksNewAccountOnly(t *testing.T) {
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	// Новый аккаунт через github при DisableSignup запрещён.
	prov := newPlainProvider(t, clock.Now)
	prov.email = "signup-denied@example.com"
	prov.emailVerified = true
	e := oauthEnv(t, prov, clock)
	gh := e.svc.cfg.Providers["github"]
	gh.DisableSignup = true
	e.svc.cfg.Providers["github"] = gh
	if _, _, _, err := beginAndCallback(t, e, prov, "github"); !errors.Is(err, ErrOAuthSignupDenied) {
		t.Fatalf("callback err=%v, want ErrOAuthSignupDenied", err)
	}
	if e.fake.sessionCount() != 0 || len(e.fake.links) != 0 {
		t.Fatal("denied signup must not create session or link")
	}

	// Существующий аккаунт с тем же email линкуется trusted-провайдером
	// (доверенный email, email_verified=true) — запрет касается только signup.
	prov2 := newPlainProvider(t, clock.Now)
	prov2.email = "signup-denied@example.com"
	prov2.emailVerified = true
	e2 := oauthEnv(t, prov2, clock)
	gh2 := e2.svc.cfg.Providers["github"]
	gh2.DisableSignup = true
	e2.svc.cfg.Providers["github"] = gh2
	e2.registerConfirmed(t, "signup-denied@example.com", "password-123")
	res, _, _, err := beginAndCallback(t, e2, prov2, "github")
	if err != nil {
		t.Fatalf("existing account login via github must still work: %v", err)
	}
	if res.User.UserID == 0 {
		t.Fatal("expected existing user on link path")
	}
}

func TestOAuthFacebookNotTrustedForLinking(t *testing.T) {
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newPlainProvider(t, clock.Now)
	prov.email = "local3@example.com"
	prov.emailVerified = true // facebook claim говорит verified — всё равно нельзя
	e := oauthEnv(t, prov, clock)
	e.registerConfirmed(t, "local3@example.com", "password-123")

	if _, _, _, err := beginAndCallback(t, e, prov, "facebook"); !errors.Is(err, ErrOAuthLinkingDenied) {
		t.Fatalf("callback err=%v, want ErrOAuthLinkingDenied", err)
	}
	if len(e.fake.links) != 0 || e.fake.sessionCount() != 0 {
		t.Fatal("facebook linking must not write link/session")
	}
}

func TestOAuthFacebookNewAccountUnverified(t *testing.T) {
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newPlainProvider(t, clock.Now)
	e := oauthEnv(t, prov, clock)

	res, _, _, err := beginAndCallback(t, e, prov, "facebook")
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	if res.Status != LoginSuccess {
		t.Fatalf("result: %+v", res)
	}
	stored, ok := e.fake.userByEmailDirect("fbuser@example.com")
	if !ok {
		t.Fatal("facebook new account must be created")
	}
	if stored.EmailVerified {
		t.Error("facebook email must not mark local verified on new account")
	}
}

func TestOAuthStateCookieCSRFAndTamper(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	e := oauthEnv(t, prov, clock)
	ctx := context.Background()

	// Атрибуты cookie.
	c := NewOAuthStateCookie("value", 10*time.Minute)
	if !strings.HasPrefix(c.Name, "__Host-") || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Fatalf("state cookie attrs: %+v", c)
	}

	_, cookieVal, err := e.svc.BeginOAuthFlow(ctx, "google")
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	payload, err := e.svc.decryptState(cookieVal)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	prov.setExpectedNonce(payload.Nonce)

	// Чужой state (login-CSRF): провайдер не дёргаем.
	if _, err := e.svc.HandleOAuthCallback(ctx, "google", "good-code", "attacker-state", cookieVal); !errors.Is(err, ErrOAuthStateInvalid) {
		t.Errorf("wrong state: %v, want ErrOAuthStateInvalid", err)
	}
	if th, _ := prov.hits(); th != 0 {
		t.Errorf("token endpoint hits = %d, want 0 on state mismatch", th)
	}

	// Подделанная cookie: первый символ base64url всегда 'A' (version=1),
	// поэтому меняем символ в середине.
	tb := []byte(cookieVal)
	mid := len(tb) / 2
	if tb[mid] == 'A' {
		tb[mid] = 'B'
	} else {
		tb[mid] = 'A'
	}
	tampered := string(tb)
	if _, err := e.svc.HandleOAuthCallback(ctx, "google", "good-code", payload.State, tampered); !errors.Is(err, ErrOAuthStateInvalid) {
		t.Errorf("tampered cookie: %v, want ErrOAuthStateInvalid", err)
	}
	if th, _ := prov.hits(); th != 0 {
		t.Errorf("token endpoint hits = %d, want 0 on tampered cookie", th)
	}

	// Истёкшая cookie (TTL 10 мин, сдвигаем часы).
	clock.Advance(11 * time.Minute)
	if _, err := e.svc.HandleOAuthCallback(ctx, "google", "good-code", payload.State, cookieVal); !errors.Is(err, ErrOAuthStateInvalid) {
		t.Errorf("expired cookie: %v, want ErrOAuthStateInvalid", err)
	}
	if th, _ := prov.hits(); th != 0 {
		t.Errorf("token endpoint hits = %d, want 0 on expired cookie", th)
	}
}

func TestOAuthIDTokenValidation(t *testing.T) {
	key := testRSAKey(t)
	cases := []struct {
		name   string
		mutate func(p *fakeProvider)
	}{
		{"nonce mismatch", func(p *fakeProvider) { p.nonceOverride = "wrong-nonce" }},
		{"expired", func(p *fakeProvider) { p.expOffset = -time.Minute }},
		{"wrong aud", func(p *fakeProvider) { p.aud = "someone-else" }},
		{"wrong iss", func(p *fakeProvider) { p.issOverride = "https://evil.example" }},
		{"bad signature", func(p *fakeProvider) { p.signWithOther = true }},
		{"malformed jwt", func(p *fakeProvider) { p.rawIDToken = "not-a-jwt" }},
		{"malformed header", func(p *fakeProvider) { p.rawIDToken = b64url([]byte("{bad")) + ".e30.e30" }},
		{"missing kid", func(p *fakeProvider) { p.omitKID = true }},
		{"alg not RS256", func(p *fakeProvider) { p.algOverride = "HS256" }},
		{"tampered claims json", func(p *fakeProvider) { p.claimsRawOverride = "{bad-json" }},
		{"multi-aud missing azp", func(p *fakeProvider) { p.audList = true; p.omitAZP = true }},
		{"multi-aud azp mismatch", func(p *fakeProvider) { p.audList = true; p.azpOverride = "other-client" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
			prov := newFakeProvider(t, key, clock.Now)
			tc.mutate(prov)
			e := oauthEnv(t, prov, clock)

			res, _, _, err := beginAndCallback(t, e, prov, "google")
			if !errors.Is(err, ErrOAuthFailed) {
				t.Fatalf("err=%v res=%+v, want ErrOAuthFailed", err, res)
			}
			if e.fake.sessionCount() != 0 {
				t.Fatal("no session on id_token validation failure")
			}
			if _, ok := e.fake.userByEmailDirect(prov.email); ok {
				t.Fatal("no user may be created on id_token validation failure")
			}
		})
	}
}

func TestOAuthTOTPInterruption(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.email = "totpoauth@example.com"
	e := oauthEnv(t, prov, clock)
	local := e.registerConfirmed(t, "totpoauth@example.com", "password-123")
	secret, _ := enrollTOTP(t, e, local.Sub)
	clock.Advance(31 * time.Second) // enrollment code уже продвинул timestep

	res, _, _, err := beginAndCallback(t, e, prov, "google")
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	if res.Status != LoginTOTPRequired || res.TOTPChallenge == "" || res.SessionToken != "" {
		t.Fatalf("oauth login must be interrupted by TOTP: %+v", res)
	}
	if e.fake.sessionCount() != 0 {
		t.Fatal("no session before second factor (oauth path)")
	}
	code, err := totp.CodeAt(secret, totp.Timestep(clock.Now()))
	if err != nil {
		t.Fatalf("code at: %v", err)
	}
	done, err := e.svc.CompleteTOTPLogin(context.Background(), res.TOTPChallenge, code)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if done.Status != LoginSuccess || done.User.UserID != local.ID {
		t.Fatalf("done: %+v", done)
	}
}

// TestOAuthRequestIDAndSubjectAsLocalSub: пайплайн requestID через
// state-cookie в LoginResult.OIDCRequestID (успех и TOTP-ветка),
// пустой OIDCRequestID у BeginOAuthFlow и SubjectAsLocalSub в
// новом аккаунте (фейковый store честно сохраняет NewUser.Sub).
func TestOAuthRequestIDPlumbing(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.email = "rid-new@example.com"
	e := oauthEnv(t, prov, clock)
	ctx := context.Background()

	// BeginOAuthFlow: пустой OIDCRequestID.
	resPlain, _, _, err := beginAndCallback(t, e, prov, "google")
	if err != nil {
		t.Fatalf("plain begin/callback: %v", err)
	}
	if resPlain.OIDCRequestID != "" {
		t.Errorf("BeginOAuthFlow OIDCRequestID = %q, want empty", resPlain.OIDCRequestID)
	}

	// BeginOAuthFlowForRequest: requestID доехал до результата (новый аккаунт).
	const rid = "req-abc-123"
	authURL, cookieVal, err := e.svc.BeginOAuthFlowForRequest(ctx, "google", rid)
	if err != nil {
		t.Fatalf("begin for request: %v", err)
	}
	if !strings.Contains(authURL, "code_challenge") {
		t.Fatalf("auth url missing pkce: %s", authURL)
	}
	payload, err := e.svc.decryptState(cookieVal)
	if err != nil {
		t.Fatalf("decrypt state: %v", err)
	}
	if payload.RequestID != rid {
		t.Fatalf("payload request id = %q, want %q", payload.RequestID, rid)
	}
	prov.setExpectedNonce(payload.Nonce)
	res, err := e.svc.HandleOAuthCallback(ctx, "google", "good-code", payload.State, cookieVal)
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	if res.Status != LoginSuccess || res.OIDCRequestID != rid {
		t.Fatalf("result: status=%v oidc_request_id=%q, want success/%q", res.Status, res.OIDCRequestID, rid)
	}

	// TOTP-ветка: linked-аккаунт с включённым TOTP — результат из finishLogin.
	prov.email = "rid-totp@example.com"
	e2 := oauthEnv(t, prov, clock)
	local := e2.registerConfirmed(t, "rid-totp@example.com", "password-123")
	secret, _ := enrollTOTP(t, e2, local.Sub)
	clock.Advance(31 * time.Second)

	authURL2, cookieVal2, err := e2.svc.BeginOAuthFlowForRequest(ctx, "google", rid)
	if err != nil {
		t.Fatalf("begin totp: %v", err)
	}
	if authURL2 == "" {
		t.Fatal("auth url empty")
	}
	payload2, err := e2.svc.decryptState(cookieVal2)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	prov.setExpectedNonce(payload2.Nonce)
	res2, err := e2.svc.HandleOAuthCallback(ctx, "google", "good-code", payload2.State, cookieVal2)
	if err != nil {
		t.Fatalf("callback totp: %v", err)
	}
	if res2.Status != LoginTOTPRequired || res2.OIDCRequestID != rid {
		t.Fatalf("totp result: status=%v oidc_request_id=%q, want totp-required/%q", res2.Status, res2.OIDCRequestID, rid)
	}
	code, err := totp.CodeAt(secret, totp.Timestep(clock.Now()))
	if err != nil {
		t.Fatalf("code at: %v", err)
	}
	// Привязка challenge к rid: чужой requestID (и пустой) — ErrTOTPInvalid,
	// challenge НЕ сжигается; верный requestID — успех.
	if _, err := e2.svc.CompleteTOTPLoginForRequest(ctx, res2.TOTPChallenge, code, "req-other-999"); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("wrong request id: err=%v, want ErrTOTPInvalid", err)
	}
	if _, err := e2.svc.CompleteTOTPLogin(ctx, res2.TOTPChallenge, code); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("empty request id on bound challenge: err=%v, want ErrTOTPInvalid", err)
	}
	if e2.fake.sessionCount() != 0 {
		t.Fatal("mismatched request id must not finalize login")
	}
	done, err := e2.svc.CompleteTOTPLoginForRequest(ctx, res2.TOTPChallenge, code, rid)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if done.Status != LoginSuccess || done.User.UserID != local.ID {
		t.Fatalf("done: %+v", done)
	}
	if done.OIDCRequestID != rid {
		t.Fatalf("done oidc_request_id = %q, want %q", done.OIDCRequestID, rid)
	}
	// После погашения повтор с верным requestID — ErrTOTPInvalid.
	if _, err := e2.svc.CompleteTOTPLoginForRequest(ctx, res2.TOTPChallenge, code, rid); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("challenge reuse: err=%v, want ErrTOTPInvalid", err)
	}
}

// TestOAuthRequestIDEmptyOnError: при ошибке линковки resolveFederatedLogin
// возвращается нулевой LoginResult — OIDCRequestID пуст даже если RequestID
// был в state-cookie.
func TestOAuthRequestIDEmptyOnError(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.email = "" // линковка упадёт с ErrOAuthEmailRequired
	e := oauthEnv(t, prov, clock)
	ctx := context.Background()

	const rid = "req-err-1"
	if _, cookieVal, err := e.svc.BeginOAuthFlowForRequest(ctx, "google", rid); err != nil {
		t.Fatalf("begin for request: %v", err)
	} else {
		payload, err := e.svc.decryptState(cookieVal)
		if err != nil {
			t.Fatalf("decrypt state: %v", err)
		}
		prov.setExpectedNonce(payload.Nonce)
		res, err := e.svc.HandleOAuthCallback(ctx, "google", "good-code", payload.State, cookieVal)
		if !errors.Is(err, ErrOAuthEmailRequired) {
			t.Fatalf("err=%v, want ErrOAuthEmailRequired", err)
		}
		if res != (LoginResult{}) {
			t.Fatalf("result on error = %+v, want zero LoginResult", res)
		}
		if res.OIDCRequestID != "" {
			t.Fatalf("oidc_request_id = %q, want empty", res.OIDCRequestID)
		}
	}
}

func TestOAuthSubjectAsLocalSub(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.email = "subflag@example.com"
	e := oauthEnv(t, prov, clock)
	// Включаем флаг у провайдера google (конфиг живёт в сервисе по значению).
	pcfg := e.svc.cfg.Providers["google"]
	pcfg.SubjectAsLocalSub = true
	e.svc.cfg.Providers["google"] = pcfg

	res, _, _, err := beginAndCallback(t, e, prov, "google")
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	if res.Status != LoginSuccess {
		t.Fatalf("result: %+v", res)
	}
	stored, ok := e.fake.userByEmailDirect("subflag@example.com")
	if !ok {
		t.Fatal("user must be created")
	}
	if stored.Sub != prov.subject {
		t.Errorf("stored sub = %q, want upstream subject %q", stored.Sub, prov.subject)
	}

	// Без флага — случайный sub, не равный upstream subject.
	e2 := oauthEnv(t, prov, clock)
	res2, _, _, err := beginAndCallback(t, e2, prov, "google")
	if err != nil {
		t.Fatalf("callback no-flag: %v", err)
	}
	if res2.Status != LoginSuccess {
		t.Fatalf("result no-flag: %+v", res2)
	}
	stored2, ok := e2.fake.userByEmailDirect("subflag@example.com")
	if !ok {
		t.Fatal("user must be created (no flag)")
	}
	if stored2.Sub == prov.subject || stored2.Sub == "" {
		t.Errorf("stored sub = %q, want random non-empty != upstream subject", stored2.Sub)
	}
}

// TestOAuthMissingEmailAndNoFederatedStore регрессия: без email и без
// привязки — ErrOAuthEmailRequired; без Federated store — ErrFederatedStoreUnavailable.
func TestOAuthMissingEmailAndNoFederatedStore(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.email = ""
	e := oauthEnv(t, prov, clock)
	// У провайдера userinfo тоже без email — отключаем его в конфиге не нужно:
	// userinfo фейка отдаёт тот же пустой email.
	if _, _, _, err := beginAndCallback(t, e, prov, "google"); !errors.Is(err, ErrOAuthEmailRequired) {
		t.Fatalf("err=%v, want ErrOAuthEmailRequired", err)
	}

	// Без FederatedIdentityStore callback не работает (документированный гэп wiring).
	e2 := oauthEnv(t, prov, clock)
	e2.svc.cfg.Federated = nil
	if _, _, _, err := beginAndCallback(t, e2, prov, "google"); !errors.Is(err, ErrFederatedStoreUnavailable) {
		t.Fatalf("err=%v, want ErrFederatedStoreUnavailable", err)
	}
}

func TestOAuthUnknownProviderAndBadCodeAndCookieFromRequest(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	e := oauthEnv(t, prov, clock)
	ctx := context.Background()

	if _, _, err := e.svc.BeginOAuthFlow(ctx, "nosuch"); !errors.Is(err, ErrOAuthFailed) {
		t.Errorf("begin unknown provider: %v, want ErrOAuthFailed", err)
	}
	if _, err := e.svc.HandleOAuthCallback(ctx, "google", "", "state", "cookie"); !errors.Is(err, ErrOAuthFailed) {
		t.Errorf("callback empty code: %v, want ErrOAuthFailed", err)
	}

	// Битый код обмена: state валиден, провайдер отклоняет code.
	_, cookieVal, err := e.svc.BeginOAuthFlow(ctx, "google")
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	payload, err := e.svc.decryptState(cookieVal)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	prov.setExpectedNonce(payload.Nonce)
	if _, err := e.svc.HandleOAuthCallback(ctx, "google", "bad-code", payload.State, cookieVal); !errors.Is(err, ErrOAuthFailed) {
		t.Errorf("bad code exchange: %v, want ErrOAuthFailed", err)
	}

	// CookieFromRequest: есть/нет.
	req := httptest.NewRequest(http.MethodGet, "https://auth.example.com/cb", nil)
	if got := OAuthStateCookieFromRequest(req); got != "" {
		t.Errorf("missing cookie: %q, want empty", got)
	}
	req.AddCookie(NewOAuthStateCookie("cookie-value-1", time.Minute))
	if got := OAuthStateCookieFromRequest(req); got != "cookie-value-1" {
		t.Errorf("cookie from request: %q", got)
	}
	// Короткий TTL cookie поднимается минимум до 1 секунды.
	if c := NewOAuthStateCookie("v", 0); c.MaxAge != 1 {
		t.Errorf("cookie maxage floor: %d, want 1", c.MaxAge)
	}
}

// aud массивом (OIDC стандарт) принимается.
func TestOAuthIDTokenAudienceArray(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.audList = true
	e := oauthEnv(t, prov, clock)
	res, _, _, err := beginAndCallback(t, e, prov, "google")
	if err != nil {
		t.Fatalf("callback with aud array: %v", err)
	}
	if res.Status != LoginSuccess {
		t.Fatalf("result: %+v", res)
	}
}

// TestTrustedForLinkingFacebookNormalization: исключение facebook не
// обходится регистром/пробелами в providerID; разрешённые id проходят по
// TrustEmailForLinking конфига.
func TestTrustedForLinkingFacebookNormalization(t *testing.T) {
	trusted := OAuthProvider{TrustEmailForLinking: true}
	untrusted := OAuthProvider{TrustEmailForLinking: false}
	tests := []struct {
		name       string
		providerID string
		p          OAuthProvider
		want       bool
	}{
		{"google trusted", "google", trusted, true},
		{"github trusted", "github", trusted, true},
		{"google untrusted config", "google", untrusted, false},
		{"facebook", "facebook", trusted, false},
		{"Facebook", "Facebook", trusted, false},
		{"FACEBOOK", "FACEBOOK", trusted, false},
		{"facebook padded", " facebook ", trusted, false},
		{"FACEBOOK padded upper", " FACEBOOK ", trusted, false},
		{"facebook untrusted config", "facebook", untrusted, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := trustedForLinking(tt.providerID, tt.p); got != tt.want {
				t.Fatalf("trustedForLinking(%q) = %v, want %v", tt.providerID, got, tt.want)
			}
		})
	}
}

func TestOAuthIDTokenWeakRSAJWKSRejected(t *testing.T) {
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate 1024-bit rsa key: %v", err)
	}
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, weakKey, clock.Now)
	e := oauthEnv(t, prov, clock)

	if _, _, _, err := beginAndCallback(t, e, prov, "google"); !errors.Is(err, ErrOAuthFailed) {
		t.Fatalf("weak RSA key in JWKS: err=%v, want ErrOAuthFailed", err)
	}
	if e.fake.sessionCount() != 0 {
		t.Fatal("no session on weak RSA key rejection")
	}
}

func TestOAuthJWKSAndUserInfoHTTPErrors(t *testing.T) {
	key := testRSAKey(t)
	cases := []struct {
		name       string
		providerID string
		mutate     func(p *fakeProvider)
	}{
		{"jwks 500", "google", func(p *fakeProvider) { p.jwksStatus = http.StatusInternalServerError }},
		{"jwks bad json", "google", func(p *fakeProvider) { p.jwksBody = "{not-json" }},
		{"jwks unknown kid", "google", func(p *fakeProvider) { p.jwksBody = `{"keys":[]}` }},
		{"userinfo 500 oidc", "google", func(p *fakeProvider) { p.userinfoStatus = http.StatusInternalServerError }},
		{"userinfo sub mismatch", "google", func(p *fakeProvider) { p.userinfoSub = "different-sub" }},
		{"userinfo bad json plain", "facebook", func(p *fakeProvider) { p.userinfoBody = "{not-json" }},
		{"userinfo 401 plain", "facebook", func(p *fakeProvider) { p.userinfoStatus = http.StatusUnauthorized }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
			prov := newFakeProvider(t, key, clock.Now)
			tc.mutate(prov)
			e := oauthEnv(t, prov, clock)

			if _, _, _, err := beginAndCallback(t, e, prov, tc.providerID); !errors.Is(err, ErrOAuthFailed) {
				t.Fatalf("err=%v, want ErrOAuthFailed", err)
			}
			if e.fake.sessionCount() != 0 {
				t.Fatal("no session on upstream HTTP error")
			}
		})
	}
}

func TestOAuthJWKSSingleflightConcurrentFetch(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.jwksDelay = 30 * time.Millisecond
	e := oauthEnv(t, prov, clock)
	p := e.svc.cfg.Providers["google"]
	ctx := context.Background()

	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	pubs := make(chan *rsa.PublicKey, n)
	start := make(chan struct{})
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			pub, err := e.svc.publicKeyForKID(ctx, p, prov.kid)
			errs <- err
			pubs <- pub
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	close(pubs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent publicKeyForKID: %v", err)
		}
	}
	for pub := range pubs {
		if pub == nil || pub.N.Cmp(key.N) != 0 {
			t.Fatalf("unexpected public key from singleflight: %v", pub)
		}
	}
	if got := prov.jwksFetches(); got != 1 {
		t.Fatalf("jwks fetches = %d, want 1 (singleflight)", got)
	}
}

func TestOAuthInvalidProviderConfig(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	ctx := context.Background()

	cases := []struct {
		name        string
		mutate      func(p *OAuthProvider)
		wantInvalid bool
	}{
		{"oidc missing issuer", func(p *OAuthProvider) { p.Issuer = "" }, true},
		{"oidc whitespace issuer", func(p *OAuthProvider) { p.Issuer = "   " }, true},
		{"missing auth url", func(p *OAuthProvider) { p.AuthURL = "" }, false},
		{"missing token url", func(p *OAuthProvider) { p.TokenURL = "" }, false},
		{"missing client id", func(p *OAuthProvider) { p.ClientID = "" }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := oauthEnv(t, prov, clock)
			p := e.svc.cfg.Providers["google"]
			tc.mutate(&p)
			e.svc.cfg.Providers["google"] = p

			_, _, err := e.svc.BeginOAuthFlow(ctx, "google")
			if !errors.Is(err, ErrOAuthFailed) {
				t.Fatalf("BeginOAuthFlow err=%v, want ErrOAuthFailed", err)
			}
			if tc.wantInvalid && !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("BeginOAuthFlow err=%v, want ErrInvalidConfig", err)
			}
			if _, err := e.svc.HandleOAuthCallback(ctx, "google", "code", "state", "cookie"); !errors.Is(err, ErrOAuthFailed) {
				t.Fatalf("HandleOAuthCallback err=%v, want ErrOAuthFailed", err)
			}
		})
	}
}

func TestOAuthPKCECodeChallengeS256(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	e := oauthEnv(t, prov, clock)

	authURL, cookieVal, err := e.svc.BeginOAuthFlow(context.Background(), "google")
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	payload, err := e.svc.decryptState(cookieVal)
	if err != nil {
		t.Fatalf("decrypt state: %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse auth url: %v", err)
	}
	q := u.Query()
	if got := q.Get("code_challenge_method"); got != "S256" {
		t.Fatalf("code_challenge_method = %q, want S256", got)
	}
	sum := sha256.Sum256([]byte(payload.Verifier))
	wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if got := q.Get("code_challenge"); got != wantChallenge {
		t.Fatalf("code_challenge = %q, want %q", got, wantChallenge)
	}
}

func TestFlexibleIDUnmarshal(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "string", raw: `"12345"`, want: "12345"},
		{name: "opaque string", raw: `"user-abc"`, want: "user-abc"},
		{name: "integer", raw: `12345`, want: "12345"},
		{name: "zero", raw: `0`, want: "0"},
		{name: "large int", raw: `9007199254740993`, want: "9007199254740993"},
		{name: "float", raw: `12.34`, wantErr: true},
		{name: "float zero frac", raw: `12.0`, wantErr: true},
		{name: "exponent", raw: `1e5`, wantErr: true},
		{name: "bool true", raw: `true`, wantErr: true},
		{name: "bool false", raw: `false`, wantErr: true},
		{name: "object", raw: `{"id":1}`, wantErr: true},
		{name: "array", raw: `[1]`, wantErr: true},
		{name: "empty string", raw: `""`, wantErr: true},
		{name: "whitespace string", raw: `"   "`, wantErr: true},
		{name: "null", raw: `null`, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got flexibleID
			err := json.Unmarshal([]byte(tc.raw), &got)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got %q", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.raw, err)
			}
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOAuthUserInfoNumericIDAndAcceptHeader(t *testing.T) {
	cases := []struct {
		name         string
		userinfoBody string
		wantSubject  string
		wantEmail    string
		wantErr      error
	}{
		{
			name:         "numeric id",
			userinfoBody: `{"id":987654321,"email":"num@example.com","email_verified":true}`,
			wantSubject:  "987654321",
			wantEmail:    "num@example.com",
		},
		{
			name:         "numeric sub",
			userinfoBody: `{"sub":424242,"email":"numsub@example.com","email_verified":true}`,
			wantSubject:  "424242",
			wantEmail:    "numsub@example.com",
		},
		{
			name:         "non-integer id rejected",
			userinfoBody: `{"id":12.34,"email":"bad@example.com","email_verified":true}`,
			wantErr:      ErrOAuthFailed,
		},
		{
			name:         "bool id rejected",
			userinfoBody: `{"id":true,"email":"bad@example.com","email_verified":true}`,
			wantErr:      ErrOAuthFailed,
		},
		{
			name:         "empty id rejected",
			userinfoBody: `{"id":"","email":"bad@example.com","email_verified":true}`,
			wantErr:      ErrOAuthFailed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
			prov := newPlainProvider(t, clock.Now)
			prov.userinfoBody = tc.userinfoBody
			e := oauthEnv(t, prov, clock)

			res, _, _, err := beginAndCallback(t, e, prov, "github")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err=%v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("callback: %v", err)
			}
			if res.Status != LoginSuccess {
				t.Fatalf("status=%v, want LoginSuccess", res.Status)
			}
			uiAccept, _ := prov.acceptHeaders()
			if uiAccept != "application/json" {
				t.Errorf("userinfo Accept = %q, want application/json", uiAccept)
			}
			wantLink := "github:" + tc.wantSubject
			if len(e.fake.links) != 1 || e.fake.links[0] != wantLink {
				t.Fatalf("links = %v, want [%s]", e.fake.links, wantLink)
			}
			stored, ok := e.fake.userByEmailDirect(tc.wantEmail)
			if !ok || !stored.EmailVerified {
				t.Fatalf("stored user missing or unverified: ok=%v user=%+v", ok, stored)
			}
			// Повторный вход с тем же числовым id находит того же пользователя.
			res2, _, _, err := beginAndCallback(t, e, prov, "github")
			if err != nil || res2.User.UserID != stored.ID {
				t.Fatalf("returning login: res=%+v err=%v", res2, err)
			}
		})
	}
}

func TestOAuthEmailsURL(t *testing.T) {
	cases := []struct {
		name             string
		providerID       string
		userinfoBody     string
		emailsBody       string
		emailsStatus     int
		emailsDelay      time.Duration
		preCreateLocal   string
		localConfirmed   bool
		wantEmail        string
		wantVerified     bool
		wantEmailsCalls  int
		wantErr          error
		expectLinkedOnly bool
	}{
		{
			name:            "primary and verified preferred",
			providerID:      "github",
			userinfoBody:    `{"id":101,"email":null}`,
			emailsBody:      `[{"email":"secondary@example.com","primary":false,"verified":true},{"email":"Primary@Example.com","primary":true,"verified":true}]`,
			wantEmail:       "primary@example.com",
			wantVerified:    true,
			wantEmailsCalls: 1,
		},
		{
			name:            "first verified fallback when primary unverified",
			providerID:      "github",
			userinfoBody:    `{"id":102}`,
			emailsBody:      `[{"email":"unverified-primary@example.com","primary":true,"verified":false},{"email":"first-verified@example.com","primary":false,"verified":true},{"email":"second-verified@example.com","primary":false,"verified":true}]`,
			wantEmail:       "first-verified@example.com",
			wantVerified:    true,
			wantEmailsCalls: 1,
		},
		{
			name:            "only unverified ignored on new account",
			providerID:      "github",
			userinfoBody:    `{"id":103}`,
			emailsBody:      `[{"email":"nope@example.com","primary":true,"verified":false}]`,
			wantEmailsCalls: 1,
			wantErr:         ErrOAuthEmailRequired,
		},
		{
			name:            "empty emails list on new account",
			providerID:      "github",
			userinfoBody:    `{"id":104}`,
			emailsBody:      `[]`,
			wantEmailsCalls: 1,
			wantErr:         ErrOAuthEmailRequired,
		},
		{
			name:            "skipped when userinfo already verified",
			providerID:      "github",
			userinfoBody:    `{"id":105,"email":"direct@example.com","email_verified":true}`,
			emailsBody:      `[{"email":"other@example.com","primary":true,"verified":true}]`,
			wantEmail:       "direct@example.com",
			wantVerified:    true,
			wantEmailsCalls: 0,
		},
		{
			name:            "emails http 500 fails",
			providerID:      "github",
			userinfoBody:    `{"id":106}`,
			emailsStatus:    http.StatusInternalServerError,
			wantEmailsCalls: 1,
			wantErr:         ErrOAuthFailed,
		},
		{
			name:            "emails bad json fails",
			providerID:      "github",
			userinfoBody:    `{"id":107}`,
			emailsBody:      `{bad`,
			wantEmailsCalls: 1,
			wantErr:         ErrOAuthFailed,
		},
		{
			name:            "emails timeout fails",
			providerID:      "github",
			userinfoBody:    `{"id":108}`,
			emailsDelay:     120 * time.Millisecond,
			wantEmailsCalls: 1,
			wantErr:         ErrOAuthFailed,
		},
		{
			name:             "github links confirmed local account via emails url",
			providerID:       "github",
			userinfoBody:     `{"id":109}`,
			emailsBody:       `[{"email":"confirmed@example.com","primary":true,"verified":true}]`,
			preCreateLocal:   "confirmed@example.com",
			localConfirmed:   true,
			wantEmail:        "confirmed@example.com",
			wantVerified:     true,
			wantEmailsCalls:  1,
			expectLinkedOnly: true,
		},
		{
			name:             "github links unconfirmed local account when provider confirms email",
			providerID:       "github",
			userinfoBody:     `{"id":110}`,
			emailsBody:       `[{"email":"unconfirmed@example.com","primary":true,"verified":true}]`,
			preCreateLocal:   "unconfirmed@example.com",
			localConfirmed:   false,
			wantEmail:        "unconfirmed@example.com",
			wantVerified:     true,
			wantEmailsCalls:  1,
			expectLinkedOnly: true,
		},
		{
			name:            "facebook guard denies linking even with emails url",
			providerID:      "facebook",
			userinfoBody:    `{"id":111}`,
			emailsBody:      `[{"email":"fb-local@example.com","primary":true,"verified":true}]`,
			preCreateLocal:  "fb-local@example.com",
			localConfirmed:  true,
			wantEmailsCalls: 1,
			wantErr:         ErrOAuthLinkingDenied,
		},
		{
			name:            "facebook new account via emails url stays unverified",
			providerID:      "facebook",
			userinfoBody:    `{"id":112}`,
			emailsBody:      `[{"email":"fb-new@example.com","primary":true,"verified":true}]`,
			wantEmail:       "fb-new@example.com",
			wantVerified:    false,
			wantEmailsCalls: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
			prov := newPlainProvider(t, clock.Now)
			prov.userinfoBody = tc.userinfoBody
			prov.emailsStatus = tc.emailsStatus
			prov.emailsBody = tc.emailsBody
			if tc.emailsDelay > 0 {
				block := make(chan struct{})
				t.Cleanup(func() { close(block) })
				mux := http.NewServeMux()
				mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token": "gh-access", "token_type": "Bearer", "expires_in": 3600,
					})
				})
				mux.HandleFunc("/userinfo", prov.handleUserInfo)
				mux.HandleFunc("/user/emails", func(w http.ResponseWriter, r *http.Request) {
					prov.mu.Lock()
					prov.emailsHits++
					prov.mu.Unlock()
					select {
					case <-time.After(tc.emailsDelay):
					case <-block:
					}
					_, _ = w.Write([]byte(`[]`))
				})
				prov.srv.Close()
				prov.srv = httptest.NewServer(mux)
				t.Cleanup(prov.srv.Close)
			}

			var opts []func(*Config)
			if tc.emailsDelay > 0 {
				opts = append(opts, func(c *Config) { c.UpstreamTimeout = 40 * time.Millisecond })
			}
			e := oauthEnv(t, prov, clock, opts...)
			if tc.providerID == "facebook" {
				fb := e.svc.cfg.Providers["facebook"]
				fb.EmailsURL = prov.srv.URL + "/user/emails"
				fb.TrustEmailForLinking = true
				e.svc.cfg.Providers["facebook"] = fb
			}
			if tc.preCreateLocal != "" {
				if tc.localConfirmed {
					e.registerConfirmed(t, tc.preCreateLocal, "password-123")
				} else if err := e.svc.Register(context.Background(), tc.preCreateLocal, "password-123"); err != nil {
					t.Fatalf("register unconfirmed: %v", err)
				}
			}

			res, _, _, err := beginAndCallback(t, e, prov, tc.providerID)
			if got := prov.emailsFetches(); got != tc.wantEmailsCalls {
				t.Errorf("emails hits = %d, want %d", got, tc.wantEmailsCalls)
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err=%v, want %v", err, tc.wantErr)
				}
				if e.fake.sessionCount() != 0 {
					t.Fatal("no session may be created on error")
				}
				return
			}
			if err != nil {
				t.Fatalf("callback: %v", err)
			}
			if res.Status != LoginSuccess {
				t.Fatalf("status=%v, want LoginSuccess", res.Status)
			}
			if tc.wantEmailsCalls > 0 {
				_, emailsAccept := prov.acceptHeaders()
				if emailsAccept != "application/json" {
					t.Errorf("emails Accept = %q, want application/json", emailsAccept)
				}
			}
			stored, ok := e.fake.userByEmailDirect(tc.wantEmail)
			if !ok {
				t.Fatalf("user %q not found", tc.wantEmail)
			}
			if !tc.expectLinkedOnly && stored.EmailVerified != tc.wantVerified {
				t.Errorf("stored.EmailVerified = %v, want %v", stored.EmailVerified, tc.wantVerified)
			}
		})
	}
}

func TestOAuthDefaultEmailNeverAutoVerified(t *testing.T) {
	cases := []struct {
		name           string
		userinfoBody   string
		preCreateLocal string
		wantEmail      string
		wantVerified   bool
		wantErr        error
	}{
		{
			name:         "default_email fallback stays unverified",
			userinfoBody: `{"sub":"ya-1","default_email":"ya1@example.com"}`,
			wantEmail:    "ya1@example.com",
			wantVerified: false,
		},
		{
			name:         "default_email ignores email_verified=true",
			userinfoBody: `{"sub":"ya-2","default_email":"ya2@example.com","email_verified":true}`,
			wantEmail:    "ya2@example.com",
			wantVerified: false,
		},
		{
			name:           "default_email cannot link confirmed local account",
			userinfoBody:   `{"sub":"ya-3","default_email":"ya3@example.com","email_verified":true}`,
			preCreateLocal: "ya3@example.com",
			wantErr:        ErrOAuthLinkingDenied,
		},
		{
			name:         "explicit email wins over default_email",
			userinfoBody: `{"sub":"ya-4","email":"real@example.com","default_email":"fallback@example.com","email_verified":true}`,
			wantEmail:    "real@example.com",
			wantVerified: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
			prov := newPlainProvider(t, clock.Now)
			prov.userinfoBody = tc.userinfoBody
			e := oauthEnv(t, prov, clock)
			gh := e.svc.cfg.Providers["github"]
			gh.EmailsURL = "" // проверяем поведение чистого /userinfo без /user/emails
			e.svc.cfg.Providers["github"] = gh

			if tc.preCreateLocal != "" {
				e.registerConfirmed(t, tc.preCreateLocal, "password-123")
			}

			res, _, _, err := beginAndCallback(t, e, prov, "github")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err=%v, want %v", err, tc.wantErr)
				}
				if len(e.fake.links) != 0 || e.fake.sessionCount() != 0 {
					t.Fatal("denied linking must not create link or session")
				}
				return
			}
			if err != nil {
				t.Fatalf("callback: %v", err)
			}
			if res.Status != LoginSuccess {
				t.Fatalf("status=%v, want LoginSuccess", res.Status)
			}
			stored, ok := e.fake.userByEmailDirect(tc.wantEmail)
			if !ok {
				t.Fatalf("user %q not found", tc.wantEmail)
			}
			if stored.EmailVerified != tc.wantVerified {
				t.Errorf("stored.EmailVerified = %v, want %v", stored.EmailVerified, tc.wantVerified)
			}
		})
	}
}

func rsaJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"kid": kid,
		"use": "sig",
		"alg": "RS256",
		"n":   b64url(pub.N.Bytes()),
		"e":   b64url(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func TestOAuthGoogleJWKS(t *testing.T) {
	keyOld := testRSAKey(t)
	keyCurrent := testRSAKey(t)

	cases := []struct {
		name    string
		signKey *rsa.PrivateKey
		kid     string
		wantErr error
	}{
		{
			name:    "google certs multiple RSA keys uses current kid",
			signKey: keyCurrent,
			kid:     "google-kid-current",
		},
		{
			name:    "google certs selects rotated previous kid",
			signKey: keyOld,
			kid:     "google-kid-old",
		},
		{
			name:    "unknown kid rejected",
			signKey: keyCurrent,
			kid:     "google-kid-missing",
			wantErr: ErrOAuthFailed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
			prov := newFakeProvider(t, tc.signKey, clock.Now)
			prov.kid = tc.kid
			prov.email = "google-user@example.com"
			prov.emailVerified = true

			var wellKnownHits atomic.Int32
			jwksPayload, err := json.Marshal(map[string]any{
				"keys": []map[string]any{
					rsaJWK("google-kid-old", keyOld.Public().(*rsa.PublicKey)),
					rsaJWK("google-kid-current", keyCurrent.Public().(*rsa.PublicKey)),
				},
			})
			if err != nil {
				t.Fatalf("marshal jwks: %v", err)
			}

			mux := http.NewServeMux()
			mux.HandleFunc("/token", prov.handleToken)
			mux.HandleFunc("/v1/userinfo", prov.handleUserInfo)
			mux.HandleFunc("/oauth2/v3/certs", func(w http.ResponseWriter, _ *http.Request) {
				prov.mu.Lock()
				prov.jwksHits++
				prov.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(jwksPayload)
			})
			mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
				wellKnownHits.Add(1)
				http.NotFound(w, nil)
			})
			prov.srv.Close()
			prov.srv = httptest.NewServer(mux)
			t.Cleanup(prov.srv.Close)

			e := oauthEnv(t, prov, clock)
			g := e.svc.cfg.Providers["google"]
			g.AuthURL = prov.srv.URL + "/o/oauth2/v2/auth"
			g.TokenURL = prov.srv.URL + "/token"
			g.Issuer = prov.srv.URL
			g.JWKSURL = prov.srv.URL + "/oauth2/v3/certs"
			g.UserInfoURL = prov.srv.URL + "/v1/userinfo"
			e.svc.cfg.Providers["google"] = g

			res, _, _, err := beginAndCallback(t, e, prov, "google")
			if got := wellKnownHits.Load(); got != 0 {
				t.Fatalf("/.well-known/jwks.json hits = %d, want 0 when JWKSURL is set", got)
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("callback: %v", err)
			}
			if res.Status != LoginSuccess {
				t.Fatalf("status = %v, want LoginSuccess", res.Status)
			}
			if got := prov.jwksFetches(); got != 1 {
				t.Fatalf("certs fetches = %d, want 1", got)
			}
			stored, ok := e.fake.userByEmailDirect("google-user@example.com")
			if !ok || !stored.EmailVerified {
				t.Fatalf("stored user = %+v (ok=%v), want verified user", stored, ok)
			}
		})
	}
}

func TestOAuthGitHubEmailsPrimaryVerified(t *testing.T) {
	cases := []struct {
		name           string
		userinfoBody   string
		emailsBody     string
		preCreateLocal string
		wantEmail      string
		wantVerified   bool
		wantErr        error
	}{
		{
			name:         "private email in /user resolves primary verified from /user/emails",
			userinfoBody: `{"id":55001,"login":"octocat","email":null}`,
			emailsBody: `[
				{"email":"unverified@example.com","primary":false,"verified":false},
				{"email":"secondary@example.com","primary":false,"verified":true},
				{"email":"Octo@Example.COM","primary":true,"verified":true}
			]`,
			wantEmail:    "octo@example.com",
			wantVerified: true,
		},
		{
			name:         "unverified /user email without email_verified falls back to primary verified",
			userinfoBody: `{"id":55002,"login":"octo2","email":"public-unverified@example.com"}`,
			emailsBody: `[
				{"email":"public-unverified@example.com","primary":false,"verified":false},
				{"email":"Primary-Verified@Example.COM","primary":true,"verified":true},
				{"email":"other-verified@example.com","primary":false,"verified":true}
			]`,
			preCreateLocal: "primary-verified@example.com",
			wantEmail:      "primary-verified@example.com",
			wantVerified:   true,
		},
		{
			name:         "primary verified listed first wins over later verified entries",
			userinfoBody: `{"id":55003,"email":""}`,
			emailsBody: `[
				{"email":"PrimaryFirst@Example.com","primary":true,"verified":true},
				{"email":"later@example.com","primary":false,"verified":true}
			]`,
			wantEmail:    "primaryfirst@example.com",
			wantVerified: true,
		},
		{
			name:         "unverified primary in /user/emails cannot link confirmed account",
			userinfoBody: `{"id":55004,"email":"public@example.com"}`,
			emailsBody: `[
				{"email":"public@example.com","primary":true,"verified":false}
			]`,
			preCreateLocal: "public@example.com",
			wantErr:        ErrOAuthLinkingDenied,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
			prov := newPlainProvider(t, clock.Now)
			prov.userinfoBody = tc.userinfoBody
			prov.emailsBody = tc.emailsBody
			e := oauthEnv(t, prov, clock)

			if tc.preCreateLocal != "" {
				e.registerConfirmed(t, tc.preCreateLocal, "password-123")
			}

			res, _, _, err := beginAndCallback(t, e, prov, "github")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if e.fake.sessionCount() != 0 {
					t.Fatal("no session may be created on linking denial")
				}
				return
			}
			if err != nil {
				t.Fatalf("callback: %v", err)
			}
			if res.Status != LoginSuccess {
				t.Fatalf("status = %v, want LoginSuccess", res.Status)
			}
			stored, ok := e.fake.userByEmailDirect(tc.wantEmail)
			if !ok || stored.EmailVerified != tc.wantVerified {
				t.Fatalf("stored user = %+v (ok=%v), want email=%q verified=%v", stored, ok, tc.wantEmail, tc.wantVerified)
			}
		})
	}
}

func TestFetchJWKSMixedKeyTypes(t *testing.T) {
	rsaKey := testRSAKey(t)
	rsaPub := rsaKey.Public().(*rsa.PublicKey)
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("weak rsa key: %v", err)
	}

	cases := []struct {
		name     string
		keys     []map[string]any
		wantKIDs []string
	}{
		{
			name: "telegram mixed OKP + EC + RSA picks only RSA",
			keys: []map[string]any{
				{"kty": "OKP", "kid": "tg-eddsa", "use": "sig", "alg": "EdDSA", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
				{"kty": "EC", "kid": "tg-es256", "use": "sig", "alg": "ES256", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
				rsaJWK("oidc-1", rsaPub),
			},
			wantKIDs: []string{"oidc-1"},
		},
		{
			name: "skips EC, OKP, weak RSA, and invalid RSA fields",
			keys: []map[string]any{
				{"kty": "EC", "kid": "ec-1", "crv": "P-256", "x": "abc", "y": "def"},
				{"kty": "OKP", "kid": "okp-1", "crv": "Ed25519", "x": "abc"},
				rsaJWK("weak-1024", weakKey.Public().(*rsa.PublicKey)),
				{"kty": "RSA", "kid": "bad-n", "n": "!!!", "e": "AQAB"},
				{"kty": "RSA", "kid": "zero-e", "n": b64url(rsaPub.N.Bytes()), "e": "AA"},
				rsaJWK("valid-rsa", rsaPub),
			},
			wantKIDs: []string{"valid-rsa"},
		},
		{
			name: "only EC and OKP yields empty RSA map",
			keys: []map[string]any{
				{"kty": "OKP", "kid": "tg-eddsa", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
				{"kty": "EC", "kid": "tg-es256", "crv": "P-256", "x": "abc", "y": "def"},
			},
			wantKIDs: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"keys": tc.keys})
			}))
			defer srv.Close()

			clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
			prov := newFakeProvider(t, rsaKey, clock.Now)
			e := oauthEnv(t, prov, clock)

			got, err := e.svc.fetchJWKS(context.Background(), srv.URL)
			if err != nil {
				t.Fatalf("fetchJWKS: %v", err)
			}
			if len(got) != len(tc.wantKIDs) {
				t.Fatalf("len(keys) = %d, want %d (keys=%v)", len(got), len(tc.wantKIDs), got)
			}
			for _, kid := range tc.wantKIDs {
				pub, ok := got[kid]
				if !ok || pub.N.Cmp(rsaPub.N) != 0 || pub.E != rsaPub.E {
					t.Fatalf("key %q mismatch: ok=%v pub=%v", kid, ok, pub)
				}
			}
		})
	}
}

func TestOAuthTelegramOIDCMixedJWKS(t *testing.T) {
	rsaKey := testRSAKey(t)
	rsaPub := rsaKey.Public().(*rsa.PublicKey)
	mixedJWKS, err := json.Marshal(map[string]any{
		"keys": []map[string]any{
			{"kty": "OKP", "kid": "tg-eddsa", "use": "sig", "alg": "EdDSA", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
			{"kty": "EC", "kid": "tg-es256", "use": "sig", "alg": "ES256", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
			rsaJWK("oidc-1", rsaPub),
		},
	})
	if err != nil {
		t.Fatalf("marshal mixed jwks: %v", err)
	}

	cases := []struct {
		name      string
		preLinked bool
		wantErr   error
	}{
		{
			name:      "unlinked telegram without email returns ErrOAuthEmailRequired",
			preLinked: false,
			wantErr:   ErrOAuthEmailRequired,
		},
		{
			name:      "pre-linked telegram signs in via RSA key from mixed JWKS",
			preLinked: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
			prov := newFakeProvider(t, rsaKey, clock.Now)
			prov.kid = "oidc-1"
			prov.subject = "99887766"
			prov.jwksBody = string(mixedJWKS)

			mux := http.NewServeMux()
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					http.Error(w, "bad form", http.StatusBadRequest)
					return
				}
				prov.mu.Lock()
				prov.tokenHits++
				nonce := prov.expectedNonce
				prov.mu.Unlock()
				now := clock.Now()
				hb, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "oidc-1"})
				// Telegram id_token: openid+profile only, no email/email_verified.
				cb, _ := json.Marshal(map[string]any{
					"iss":                prov.srv.URL,
					"aud":                "tg-bot-id",
					"sub":                "99887766",
					"name":               "Telegram User",
					"preferred_username": "tguser",
					"nonce":              nonce,
					"exp":                now.Add(5 * time.Minute).Unix(),
					"iat":                now.Unix(),
				})
				signing := b64url(hb) + "." + b64url(cb)
				sum := sha256.Sum256([]byte(signing))
				sig, signErr := rsa.SignPKCS1v15(rand.Reader, rsaKey, stdcrypto.SHA256, sum[:])
				if signErr != nil {
					http.Error(w, "sign", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "tg-access",
					"token_type":   "Bearer",
					"expires_in":   3600,
					"id_token":     signing + "." + b64url(sig),
				})
			})
			mux.HandleFunc("/.well-known/jwks.json", prov.handleJWKS)
			prov.srv.Close()
			prov.srv = httptest.NewServer(mux)
			t.Cleanup(prov.srv.Close)

			e := oauthEnv(t, prov, clock)
			e.svc.cfg.Providers["telegram"] = OAuthProvider{
				ClientID:    "tg-bot-id",
				RedirectURL: "https://auth.example.com/oauth/telegram/callback",
				AuthURL:     prov.srv.URL + "/auth",
				TokenURL:    prov.srv.URL + "/token",
				Issuer:      prov.srv.URL,
				JWKSURL:     prov.srv.URL + "/.well-known/jwks.json",
				Scopes:      []string{"openid", "profile"},
				OIDC:        true,
			}

			var localUserID int64
			if tc.preLinked {
				local := e.registerConfirmed(t, "linked-tg@example.com", "password-123")
				localUserID = local.ID
				if err := e.fake.LinkFederatedIdentity(context.Background(), local.ID, "telegram", "99887766"); err != nil {
					t.Fatalf("link telegram: %v", err)
				}
			}

			res, _, _, err := beginAndCallback(t, e, prov, "telegram")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if e.fake.sessionCount() != 0 {
					t.Fatal("no session may be created for unlinked telegram")
				}
				return
			}
			if err != nil {
				t.Fatalf("callback: %v", err)
			}
			if res.Status != LoginSuccess || res.User.UserID != localUserID {
				t.Fatalf("res = %+v, want LoginSuccess for user %d", res, localUserID)
			}
			if got := prov.jwksFetches(); got != 1 {
				t.Fatalf("jwks fetches = %d, want 1", got)
			}
		})
	}
}

func TestOAuthSelfServiceLinkFlow(t *testing.T) {
	setupTelegram := func(t *testing.T, clock *testClock) (*fakeProvider, *testEnv, *rsa.PrivateKey) {
		t.Helper()
		rsaKey := testRSAKey(t)
		prov := newFakeProvider(t, rsaKey, clock.Now)
		prov.kid = "oidc-1"
		prov.subject = "99887766"
		mux := http.NewServeMux()
		mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			prov.mu.Lock()
			prov.tokenHits++
			nonce := prov.expectedNonce
			sub := prov.subject
			prov.mu.Unlock()
			now := clock.Now()
			hb, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "oidc-1"})
			cb, _ := json.Marshal(map[string]any{
				"iss":   prov.srv.URL,
				"aud":   "tg-bot-id",
				"sub":   sub,
				"nonce": nonce,
				"exp":   now.Add(5 * time.Minute).Unix(),
				"iat":   now.Unix(),
			})
			signing := b64url(hb) + "." + b64url(cb)
			sum := sha256.Sum256([]byte(signing))
			sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, stdcrypto.SHA256, sum[:])
			if err != nil {
				http.Error(w, "sign", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tg-access",
				"token_type":   "Bearer",
				"expires_in":   3600,
				"id_token":     signing + "." + b64url(sig),
			})
		})
		mux.HandleFunc("/.well-known/jwks.json", prov.handleJWKS)
		prov.srv.Close()
		prov.srv = httptest.NewServer(mux)
		t.Cleanup(prov.srv.Close)

		e := oauthEnv(t, prov, clock)
		e.svc.cfg.Providers["telegram"] = OAuthProvider{
			ClientID:    "tg-bot-id",
			RedirectURL: "https://auth.example.com/oauth/telegram/callback",
			AuthURL:     prov.srv.URL + "/auth",
			TokenURL:    prov.srv.URL + "/token",
			Issuer:      prov.srv.URL,
			JWKSURL:     prov.srv.URL + "/.well-known/jwks.json",
			Scopes:      []string{"openid", "profile"},
			OIDC:        true,
		}
		return prov, e, rsaKey
	}

	t.Run("verified user links telegram without email and logs in afterwards", func(t *testing.T) {
		clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
		prov, e, _ := setupTelegram(t, clock)
		ctx := context.Background()

		local := e.registerConfirmed(t, "verified-tg@example.com", "password-123")
		authURL, cookieVal, err := e.svc.BeginOAuthLinkFlow(ctx, "telegram", local.Sub)
		if err != nil {
			t.Fatalf("BeginOAuthLinkFlow: %v", err)
		}
		if authURL == "" || cookieVal == "" {
			t.Fatal("expected authURL and cookieVal")
		}
		payload, err := e.svc.decryptState(cookieVal)
		if err != nil {
			t.Fatalf("decryptState: %v", err)
		}
		if payload.LinkSub != local.Sub {
			t.Fatalf("LinkSub = %q, want %q", payload.LinkSub, local.Sub)
		}
		prov.setExpectedNonce(payload.Nonce)

		if err := e.svc.HandleOAuthLinkCallback(ctx, "telegram", "good-code", payload.State, cookieVal, local.Sub); err != nil {
			t.Fatalf("HandleOAuthLinkCallback: %v", err)
		}
		// Now Telegram login without email succeeds for the linked user.
		res, _, _, err := beginAndCallback(t, e, prov, "telegram")
		if err != nil {
			t.Fatalf("subsequent telegram login: %v", err)
		}
		if res.Status != LoginSuccess || res.User.UserID != local.ID {
			t.Fatalf("res = %+v, want LoginSuccess for user %d", res, local.ID)
		}
	})

	t.Run("verified user links google OIDC", func(t *testing.T) {
		clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
		prov := newFakeProvider(t, testRSAKey(t), clock.Now)
		prov.email = "different-upstream@example.com"
		prov.subject = "g-link-sub-1"
		e := oauthEnv(t, prov, clock)
		ctx := context.Background()

		local := e.registerConfirmed(t, "local-owner@example.com", "password-123")
		_, cookieVal, err := e.svc.BeginOAuthLinkFlow(ctx, "google", local.Sub)
		if err != nil {
			t.Fatalf("BeginOAuthLinkFlow: %v", err)
		}
		payload, err := e.svc.decryptState(cookieVal)
		if err != nil {
			t.Fatalf("decryptState: %v", err)
		}
		prov.setExpectedNonce(payload.Nonce)
		if err := e.svc.HandleOAuthLinkCallback(ctx, "google", "good-code", payload.State, cookieVal, local.Sub); err != nil {
			t.Fatalf("HandleOAuthLinkCallback: %v", err)
		}
		u, err := e.fake.UserByFederatedIdentity(ctx, "google", "g-link-sub-1")
		if err != nil || u.ID != local.ID {
			t.Fatalf("UserByFederatedIdentity = (%d, %v), want %d", u.ID, err, local.ID)
		}
	})

	t.Run("unverified user denied in begin and callback", func(t *testing.T) {
		clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
		prov, e, _ := setupTelegram(t, clock)
		ctx := context.Background()

		if err := e.svc.Register(ctx, "unverified@example.com", "password-123"); err != nil {
			t.Fatalf("register: %v", err)
		}
		unverified, ok := e.fake.userByEmailDirect("unverified@example.com")
		if !ok {
			t.Fatal("unverified user not found")
		}
		if _, _, err := e.svc.BeginOAuthLinkFlow(ctx, "telegram", unverified.Sub); !errors.Is(err, ErrOAuthLinkingDenied) {
			t.Fatalf("BeginOAuthLinkFlow unverified = %v, want ErrOAuthLinkingDenied", err)
		}

		// User verified at begin, then unverified before callback -> denied before token exchange.
		verified := e.registerConfirmed(t, "downgraded@example.com", "password-123")
		_, cookieVal, err := e.svc.BeginOAuthLinkFlow(ctx, "telegram", verified.Sub)
		if err != nil {
			t.Fatalf("BeginOAuthLinkFlow: %v", err)
		}
		payload, err := e.svc.decryptState(cookieVal)
		if err != nil {
			t.Fatalf("decryptState: %v", err)
		}
		e.fake.mu.Lock()
		u := e.fake.users[verified.ID]
		u.EmailVerified = false
		e.fake.users[verified.ID] = u
		e.fake.mu.Unlock()

		if err := e.svc.HandleOAuthLinkCallback(ctx, "telegram", "good-code", payload.State, cookieVal, verified.Sub); !errors.Is(err, ErrOAuthLinkingDenied) {
			t.Fatalf("HandleOAuthLinkCallback unverified = %v, want ErrOAuthLinkingDenied", err)
		}
		if tokenHits, _ := prov.hits(); tokenHits != 0 {
			t.Fatalf("upstream tokenHits = %d, want 0", tokenHits)
		}
	})

	t.Run("sub mismatch and cross-flow cookie misuse denied", func(t *testing.T) {
		clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
		prov, e, _ := setupTelegram(t, clock)
		ctx := context.Background()

		userA := e.registerConfirmed(t, "user-a@example.com", "password-123")
		userB := e.registerConfirmed(t, "user-b@example.com", "password-123")

		_, linkCookie, err := e.svc.BeginOAuthLinkFlow(ctx, "telegram", userA.Sub)
		if err != nil {
			t.Fatalf("BeginOAuthLinkFlow: %v", err)
		}
		linkPayload, err := e.svc.decryptState(linkCookie)
		if err != nil {
			t.Fatalf("decryptState: %v", err)
		}

		// Wrong currentUserSub -> ErrOAuthLinkingDenied before upstream exchange.
		if err := e.svc.HandleOAuthLinkCallback(ctx, "telegram", "good-code", linkPayload.State, linkCookie, userB.Sub); !errors.Is(err, ErrOAuthLinkingDenied) {
			t.Fatalf("sub mismatch = %v, want ErrOAuthLinkingDenied", err)
		}
		if err := e.svc.HandleOAuthLinkCallback(ctx, "telegram", "good-code", linkPayload.State, linkCookie, ""); !errors.Is(err, ErrOAuthLinkingDenied) {
			t.Fatalf("empty sub = %v, want ErrOAuthLinkingDenied", err)
		}
		// Link cookie passed to HandleOAuthCallback -> ErrOAuthFailed.
		if _, err := e.svc.HandleOAuthCallback(ctx, "telegram", "good-code", linkPayload.State, linkCookie); !errors.Is(err, ErrOAuthFailed) {
			t.Fatalf("link cookie on login callback = %v, want ErrOAuthFailed", err)
		}
		// Login cookie passed to HandleOAuthLinkCallback -> ErrOAuthStateInvalid.
		_, loginCookie, err := e.svc.BeginOAuthFlow(ctx, "telegram")
		if err != nil {
			t.Fatalf("BeginOAuthFlow: %v", err)
		}
		loginPayload, err := e.svc.decryptState(loginCookie)
		if err != nil {
			t.Fatalf("decryptState: %v", err)
		}
		if err := e.svc.HandleOAuthLinkCallback(ctx, "telegram", "good-code", loginPayload.State, loginCookie, userA.Sub); !errors.Is(err, ErrOAuthStateInvalid) {
			t.Fatalf("login cookie on link callback = %v, want ErrOAuthStateInvalid", err)
		}
		if tokenHits, _ := prov.hits(); tokenHits != 0 {
			t.Fatalf("upstream tokenHits = %d, want 0", tokenHits)
		}
	})

	t.Run("conflict when external account already linked to another user", func(t *testing.T) {
		clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
		prov, e, _ := setupTelegram(t, clock)
		ctx := context.Background()

		userA := e.registerConfirmed(t, "owner-a@example.com", "password-123")
		userB := e.registerConfirmed(t, "owner-b@example.com", "password-123")

		// User A links Telegram subject 99887766.
		_, cookieA, err := e.svc.BeginOAuthLinkFlow(ctx, "telegram", userA.Sub)
		if err != nil {
			t.Fatalf("BeginOAuthLinkFlow A: %v", err)
		}
		plA, _ := e.svc.decryptState(cookieA)
		prov.setExpectedNonce(plA.Nonce)
		if err := e.svc.HandleOAuthLinkCallback(ctx, "telegram", "good-code", plA.State, cookieA, userA.Sub); err != nil {
			t.Fatalf("link A: %v", err)
		}

		// User B attempts to link the same Telegram subject -> ErrConflict.
		_, cookieB, err := e.svc.BeginOAuthLinkFlow(ctx, "telegram", userB.Sub)
		if err != nil {
			t.Fatalf("BeginOAuthLinkFlow B: %v", err)
		}
		plB, _ := e.svc.decryptState(cookieB)
		prov.setExpectedNonce(plB.Nonce)
		if err := e.svc.HandleOAuthLinkCallback(ctx, "telegram", "good-code", plB.State, cookieB, userB.Sub); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("conflict link B = %v, want store.ErrConflict", err)
		}
	})

	t.Run("deleted user denied in begin and callback", func(t *testing.T) {
		clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
		prov, e, _ := setupTelegram(t, clock)
		ctx := context.Background()

		user := e.registerConfirmed(t, "del-link@example.com", "password-123")
		_, cookieVal, err := e.svc.BeginOAuthLinkFlow(ctx, "telegram", user.Sub)
		if err != nil {
			t.Fatalf("BeginOAuthLinkFlow: %v", err)
		}
		pl, _ := e.svc.decryptState(cookieVal)

		if err := e.fake.SoftDeleteUser(ctx, user.ID); err != nil {
			t.Fatalf("SoftDeleteUser: %v", err)
		}
		if _, _, err := e.svc.BeginOAuthLinkFlow(ctx, "telegram", user.Sub); !errors.Is(err, ErrOAuthLinkingDenied) {
			t.Fatalf("BeginOAuthLinkFlow deleted = %v, want ErrOAuthLinkingDenied", err)
		}
		if err := e.svc.HandleOAuthLinkCallback(ctx, "telegram", "good-code", pl.State, cookieVal, user.Sub); !errors.Is(err, ErrOAuthLinkingDenied) {
			t.Fatalf("HandleOAuthLinkCallback deleted = %v, want ErrOAuthLinkingDenied", err)
		}
		if tokenHits, _ := prov.hits(); tokenHits != 0 {
			t.Fatalf("upstream tokenHits = %d, want 0", tokenHits)
		}
	})

	t.Run("missing federated store or unknown user denied", func(t *testing.T) {
		clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
		_, e, _ := setupTelegram(t, clock)
		ctx := context.Background()

		if _, _, err := e.svc.BeginOAuthLinkFlow(ctx, "telegram", "no-such-sub"); !errors.Is(err, ErrOAuthLinkingDenied) {
			t.Fatalf("unknown user = %v, want ErrOAuthLinkingDenied", err)
		}
		e.svc.cfg.Federated = nil
		if _, _, err := e.svc.BeginOAuthLinkFlow(ctx, "telegram", "any"); !errors.Is(err, ErrFederatedStoreUnavailable) {
			t.Fatalf("nil federated begin = %v, want ErrFederatedStoreUnavailable", err)
		}
		if err := e.svc.HandleOAuthLinkCallback(ctx, "telegram", "c", "s", "ck", "sub"); !errors.Is(err, ErrFederatedStoreUnavailable) {
			t.Fatalf("nil federated callback = %v, want ErrFederatedStoreUnavailable", err)
		}
	})
}

// Провайдер без email (Telegram) с AllowSignupWithoutEmail: первый вход создаёт
// аккаунт без email, повторный возвращает тот же аккаунт.
func TestOAuthSignupWithoutEmail(t *testing.T) {
	key := testRSAKey(t)
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	prov := newFakeProvider(t, key, clock.Now)
	prov.email = ""
	e := oauthEnv(t, prov, clock)
	g := e.svc.cfg.Providers["google"]
	g.AllowSignupWithoutEmail = true
	e.svc.cfg.Providers["google"] = g

	res, _, _, err := beginAndCallback(t, e, prov, "google")
	if err != nil {
		t.Fatalf("first login without email: %v", err)
	}
	if res.Status != LoginSuccess || res.User.EmailNormalized != "" {
		t.Fatalf("res=%+v, want success with empty email", res)
	}
	if len(e.fake.links) != 1 {
		t.Fatalf("link must be written: %v", e.fake.links)
	}
	res2, _, _, err := beginAndCallback(t, e, prov, "google")
	if err != nil || res2.User.UserID != res.User.UserID {
		t.Fatalf("returning login: err=%v res=%+v, want same user %d", err, res2, res.User.UserID)
	}
}

func TestSignAppleClientSecret(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	svc := &AuthService{now: func() time.Time { return now }}
	p := OAuthProvider{
		ClientID: "net.dieza.goauth", Issuer: "https://appleid.apple.com",
		AppleTeamID: "3849YNV3QZ", AppleKeyID: "HHKPXJRYFT", ApplePrivateKey: key,
	}
	secret, err := svc.signAppleClientSecret(p)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	parts := strings.Split(secret, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", secret)
	}
	dec := base64.RawURLEncoding
	hdrRaw, _ := dec.DecodeString(parts[0])
	var hdr struct{ Alg, Kid string }
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		t.Fatalf("header: %v", err)
	}
	if hdr.Alg != "ES256" || hdr.Kid != "HHKPXJRYFT" {
		t.Fatalf("header = %+v", hdr)
	}
	claimsRaw, _ := dec.DecodeString(parts[1])
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		t.Fatalf("claims: %v", err)
	}
	if claims.Iss != "3849YNV3QZ" || claims.Sub != "net.dieza.goauth" || claims.Aud != "https://appleid.apple.com" {
		t.Fatalf("claims = %+v", claims)
	}
	if claims.Iat != now.Unix() || claims.Exp-claims.Iat != 300 {
		t.Fatalf("iat/exp = %d/%d", claims.Iat, claims.Exp)
	}
	sig, _ := dec.DecodeString(parts[2])
	if len(sig) != 64 {
		t.Fatalf("es256 signature must be r||s 64 bytes, got %d", len(sig))
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	ss := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(&key.PublicKey, sum[:], r, ss) {
		t.Fatal("signature does not verify")
	}
	// Без ключа — ошибка конфигурации, не паника.
	p.ApplePrivateKey = nil
	if _, err := svc.signAppleClientSecret(p); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
}
