// Тесты web: полный цикл register→confirm→login→profile (и с 2FA),
// сброс/смена пароля, security headers, no-store на секретных страницах,
// rate limiting, idle-таймаут сессии с touch, OAuth begin, MaxBytesReader.
// Провайдер — настоящий zitadel OP поверх fake-store'ов.
package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mastererik/goauth/broker"
	icrypto "github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/oidc"
	"github.com/mastererik/goauth/store"
)

const (
	wEmail       = "webuser@example.com"
	wPassword    = "a strong web password 42"
	testClientID = "test-client"
)

// captureMailer перехватывает письма: токены подтверждения/сброса достаём
// из actionURL («register/reset via captured mail»).
type captureMailer struct {
	mu         sync.Mutex
	confirmURL string
	resetURL   string
}

func (m *captureMailer) SendEmailConfirmation(_ context.Context, _, actionURL string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.confirmURL = actionURL
	return nil
}

func (m *captureMailer) SendPasswordReset(_ context.Context, _, actionURL string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resetURL = actionURL
	return nil
}

func (m *captureMailer) tokenFrom(rawURL string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Query().Get("token")
}

type webEnv struct {
	fake    *fakeStore
	broker  *broker.AuthService
	server  *Server
	srv     *httptest.Server
	client  *http.Client
	hasher  *icrypto.PasswordHasher
	mailer  *captureMailer
	toucher *touchTrackingStore
}

// touchTrackingStore оборачивает fakeStore для проверки idle-логики web
// (touch и одиночный отзыв).
type touchTrackingStore struct {
	*fakeStore
	lastSeen map[string]time.Time
	revoked  map[string]bool
}

func (t *touchTrackingStore) TouchSessionLastSeen(_ context.Context, hash []byte, at time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastSeen[string(hash)] = at
	return nil
}

func (t *touchTrackingStore) RevokeSessionByTokenHash(_ context.Context, hash []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.revoked[string(hash)] = true
	delete(t.sessions, hex.EncodeToString(hash))
	return nil
}

type testBrokerKeyring struct{ kr *icrypto.Keyring }

func (a testBrokerKeyring) Encrypt(purpose string, aad broker.AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, icrypto.AAD(aad), plaintext)
}

func (a testBrokerKeyring) Decrypt(purpose string, aad broker.AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, icrypto.AAD(aad), envelope)
}

type testOIDCKeyring struct{ kr *icrypto.Keyring }

func (a testOIDCKeyring) Encrypt(purpose string, aad oidc.AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, icrypto.AAD(aad), plaintext)
}

func (a testOIDCKeyring) Decrypt(purpose string, aad oidc.AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, icrypto.AAD(aad), envelope)
}

func (a testOIDCKeyring) DeriveKey(purpose, keyID string) ([]byte, error) {
	return a.kr.DeriveKey(purpose, keyID)
}

func (a testOIDCKeyring) ActiveKeyID() string {
	return a.kr.ActiveKeyID()
}

func newWebEnv(t *testing.T) *webEnv {
	t.Helper()
	return newWebEnvOpt(t, nil)
}

// newWebEnvOpt строит окружение; extra донастраивает broker-конфиг до
// создания AuthService (например, OAuth-провайдеров).
func newWebEnvOpt(t *testing.T, extra func(*broker.Config)) *webEnv {
	t.Helper()
	return newWebEnvWebOpt(t, extra, nil)
}

// newWebEnvWebOpt строит окружение; extra донастраивает broker-конфиг,
// webExtra — web.Config (например, StateCookieTTL).
func newWebEnvWebOpt(t *testing.T, extra func(*broker.Config), webExtra func(*Config)) *webEnv {
	fake := newFakeStore()
	fake.clients[testClientID] = store.Client{
		ClientID: testClientID, RedirectURIs: []string{"https://app.example/cb"},
	}

	kr, err := icrypto.NewKeyring(map[string][]byte{"k1": []byte("01234567890123456789012345678901")}, "k1")
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	hasher, err := icrypto.NewPasswordHasher(icrypto.PasswordParams{
		Memory: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32,
	}, 2)
	if err != nil {
		t.Fatalf("hasher: %v", err)
	}

	tt := &touchTrackingStore{
		fakeStore: fake, lastSeen: map[string]time.Time{}, revoked: map[string]bool{},
	}
	mailer := &captureMailer{}

	bcfg := broker.DefaultConfig()
	bcfg.BaseURL = "https://auth.example.com"
	bcfg.Mailer = mailer
	bcfg.Users = fake
	bcfg.Sessions = tt
	bcfg.Refresh = fake
	bcfg.EmailTokens = fake
	bcfg.Totp = fake
	bcfg.BackupCodes = fake
	bcfg.Federated = tt // fakeStore: линковка федеративных идентичностей (тесты OAuth)
	bcfg.Hasher = hasher
	bcfg.Keyring = testBrokerKeyring{kr: kr}
	if extra != nil {
		extra(&bcfg)
	}
	svc, err := broker.NewAuthService(bcfg)
	if err != nil {
		t.Fatalf("broker: %v", err)
	}

	provider, storage, err := oidc.NewProvider(context.Background(), oidc.Config{
		Issuer: "https://auth.example.com", Audience: "https://api.example.com",
		Broker: svc, Users: fake, Clients: fake, Keys: fake, Ephemeral: fake,
		Sessions: tt, Refresh: fake, Runtime: fake, Keyring: testOIDCKeyring{kr: kr},
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}

	// Кнопки провайдеров на странице логина — ключи broker.Config.Providers.
	oauthIDs := []string{}
	for id := range bcfg.Providers {
		oauthIDs = append(oauthIDs, id)
	}
	baseCfg := Config{
		Broker: svc, Provider: provider, Storage: storage,
		Sessions: tt, Users: fake, SessionToucher: tt,
		BaseURL: "https://auth.example.com",
	}
	baseCfg.OAuthProviders = oauthIDs
	if webExtra != nil {
		webExtra(&baseCfg)
	}
	server, err := New(baseCfg)
	if err != nil {
		t.Fatalf("web server: %v", err)
	}
	mux := http.NewServeMux()
	server.Mount(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return &webEnv{
		fake: fake, broker: svc, server: server, srv: srv, hasher: hasher, mailer: mailer,
		toucher: tt,
		client: &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Jar: newTestJar(),
		},
	}
}

// newTestJar — простейшая cookie-jar для сквозных сценариев.
type testJar struct{ cookies map[string]*http.Cookie }

func newTestJar() *testJar { return &testJar{cookies: map[string]*http.Cookie{}} }

func (j *testJar) SetCookies(u *url.URL, cs []*http.Cookie) {
	for _, c := range cs {
		j.cookies[c.Name] = c
	}
}
func (j *testJar) Cookies(u *url.URL) []*http.Cookie {
	out := []*http.Cookie{}
	for _, c := range j.cookies {
		if c.MaxAge < 0 {
			continue
		}
		out = append(out, c)
	}
	return out
}

func (e *webEnv) postForm(t *testing.T, path string, form url.Values) *http.Response {
	t.Helper()
	resp, err := e.client.PostForm(e.srv.URL+path, form)
	if err != nil {
		t.Fatalf("post %s: %v", path, err)
	}
	return resp
}

func (e *webEnv) get(t *testing.T, path string) *http.Response {
	t.Helper()
	resp, err := e.client.Get(e.srv.URL + path)
	if err != nil {
		t.Fatalf("get %s: %v", path, err)
	}
	return resp
}

func mustStatus(t *testing.T, resp *http.Response, want int, ctx string) {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("%s: status %d, want %d (loc %s)", ctx, resp.StatusCode, want, resp.Header.Get("Location"))
	}
}

func bodyOf(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

// registerAndConfirm — регистрация + подтверждение email по токену из
// перехваченного письма.
func (e *webEnv) registerAndConfirm(t *testing.T) {
	t.Helper()
	resp := e.postForm(t, "/register", url.Values{
		"email": {wEmail}, "password": {wPassword}, "password2": {wPassword},
	})
	mustStatus(t, resp, http.StatusOK, "register")
	token := e.mailer.tokenFrom(e.mailer.confirmURL)
	if token == "" {
		t.Fatalf("no confirm token in captured mail (url %q)", e.mailer.confirmURL)
	}
	resp = e.get(t, "/confirm-email?token="+url.QueryEscape(token))
	mustStatus(t, resp, http.StatusOK, "confirm")
}

func (e *webEnv) loginDirect(t *testing.T) {
	t.Helper()
	resp := e.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "login")
}

// userByEmail возвращает пользователя fake-хранилища (для подготовки 2FA).
func (e *webEnv) userByEmail(t *testing.T) store.User {
	t.Helper()
	u, err := e.fake.UserByEmail(context.Background(), wEmail)
	if err != nil {
		t.Fatalf("user by email: %v", err)
	}
	return u
}

// --- тесты -----------------------------------------------------------------------

func TestRegisterLoginProfileLogoutCycle(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	resp := env.get(t, "/profile")
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "profile")
	if !strings.Contains(body, wEmail) {
		t.Fatalf("profile does not show email")
	}

	// logout отзывает сессию; повторный /profile уводит на /login.
	resp = env.postForm(t, "/logout", url.Values{})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "logout")
	resp = env.get(t, "/profile")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "profile after logout")
	if resp.Header.Get("Location") != "/login" {
		t.Fatalf("post-logout redirect = %q", resp.Header.Get("Location"))
	}
}

func TestPasswordResetFlowViaCapturedMail(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)

	// Запрос сброса: всегда generic-ответ.
	resp := env.postForm(t, "/password-reset", url.Values{"email": {wEmail}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "reset request")
	token := env.mailer.tokenFrom(env.mailer.resetURL)
	if token == "" {
		t.Fatalf("no reset token in captured mail (url %q)", env.mailer.resetURL)
	}

	resp = env.get(t, "/password-reset/confirm?token="+url.QueryEscape(token))
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "reset confirm page")

	newPass := "a new strong password 7"
	resp = env.postForm(t, "/password-reset/confirm", url.Values{
		"token": {token}, "password": {newPass}, "password2": {newPass},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "reset submit")

	// Старый пароль больше не работает, новый — да.
	resp = env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusUnauthorized, "login with old password")
	resp = env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {newPass}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "login with new password")
}

func TestChangePasswordViaProfile(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	newPass := "changed strong password 9"
	resp := env.postForm(t, "/profile/change-password", url.Values{
		"current": {wPassword}, "new": {newPass},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "change password")

	// Старый пароль отклоняется, новый — пускает.
	resp = env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusUnauthorized, "login old")
	resp = env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {newPass}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "login new")
}

func TestLogin2FAFlowDirect(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t) // сессия для активации TOTP

	// Активация 2FA через брокера (страница setup — отдельный тест).
	user := env.userByEmail(t)
	enr, err := env.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	code0, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	if _, err := env.broker.ConfirmTOTPEnrollment(context.Background(), user.Sub, code0); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}

	// Логин прерывается на втором факторе: challenge в cookie.
	resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "login totp challenge")
	hasChallengeCookie := false
	for _, c := range resp.Cookies() {
		if c.Name == totpChallengeCookieName {
			hasChallengeCookie = true
		}
	}
	if !hasChallengeCookie {
		t.Fatalf("2fa challenge cookie missing")
	}

	// Код шага +1 (skew; текущий шаг израсходован активацией).
	code, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	resp = env.postForm(t, "/login/2fa", url.Values{"code": {code}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "login 2fa complete")
	if resp.Header.Get("Location") != "/profile" {
		t.Fatalf("2fa redirect = %q", resp.Header.Get("Location"))
	}
}

func TestSecurityHeadersAndCSP(t *testing.T) {
	env := newWebEnv(t)
	resp := env.get(t, "/login")
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusOK, "login page")
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "style-src 'self'", "img-src 'self'", "base-uri 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("csp = %q, missing %q", csp, want)
		}
	}
	if strings.Contains(csp, "form-action") {
		t.Fatalf("csp = %q, must omit form-action so Chromium allows OAuth/OIDC cross-origin redirects after POST", csp)
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("referrer policy missing")
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("nosniff missing")
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("x-frame-options = %q, want DENY", resp.Header.Get("X-Frame-Options"))
	}
	if resp.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Fatalf("coop = %q, want same-origin", resp.Header.Get("Cross-Origin-Opener-Policy"))
	}
}

func TestMaxBytesReaderRejectsHugeBody(t *testing.T) {
	env := newWebEnv(t)
	big := url.Values{"email": {strings.Repeat("a", 64<<10)}}
	resp := env.postForm(t, "/login", big)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("huge body: status %d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
	}
}

func TestCrossOriginPOSTRejected(t *testing.T) {
	env := newWebEnv(t)
	form := strings.NewReader("email=a@b.c&password=x")
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/login", form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin post: status %d", resp.StatusCode)
	}
}

func TestLoginRateLimitPerIP(t *testing.T) {
	env := newWebEnv(t)
	for i := 0; i < 5; i++ {
		resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {"wrong " + fmt.Sprint(i)}})
		_ = resp.Body.Close()
	}
	resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {"wrong 6"}})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th login: status %d, want 429", resp.StatusCode)
	}
}

func TestSessionIdleTimeoutAndTouch(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	user := env.userByEmail(t)

	// Сессия с last_seen 13 часов назад — idle 12ч истёк.
	sess, err := env.fake.CreateSession(context.Background(), store.NewSession{
		TokenHash: store.HashToken("idle-token"), Sub: user.Sub,
		AuthTime: time.Now().Add(-23 * time.Hour), ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	idleKey := hex.EncodeToString(store.HashToken("idle-token"))
	env.fake.mu.Lock()
	s := env.fake.sessions[idleKey]
	s.LastSeenAt = time.Now().Add(-13 * time.Hour)
	env.fake.sessions[idleKey] = s
	env.fake.mu.Unlock()

	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile", nil)
	req.AddCookie(newSessionCookie("idle-token", sess.ExpiresAt))
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("get profile: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("idle session: status %d, want redirect to login", resp.StatusCode)
	}
	if !env.toucher.revoked[string(store.HashToken("idle-token"))] {
		t.Fatalf("idle session not revoked")
	}

	// Активная сессия с протухшим touch-порогом обновляет last_seen.
	env.fake.mu.Lock()
	env.fake.sessions[idleKey] = store.Session{
		Sub: user.Sub, AuthTime: time.Now().Add(-time.Hour),
		LastSeenAt: time.Now().Add(-5 * time.Minute), ExpiresAt: time.Now().Add(time.Hour),
	}
	env.fake.mu.Unlock()
	req2, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile", nil)
	req2.AddCookie(newSessionCookie("idle-token", time.Now().Add(time.Hour)))
	resp2, err := env.client.Do(req2)
	if err != nil {
		t.Fatalf("get profile 2: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("active session: status %d", resp2.StatusCode)
	}
	if _, touched := env.toucher.lastSeen[string(store.HashToken("idle-token"))]; !touched {
		t.Fatalf("session last_seen not touched")
	}
}

func TestTokenEndpointRateLimitByClient(t *testing.T) {
	env := newWebEnv(t)
	// Квота высокая (600/мин, burst 100): серия быстрых запросов упрётся.
	reqBody := "grant_type=authorization_code&code=x&client_id=" + testClientID
	hit := 0
	for i := 0; i < 120; i++ {
		req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth/token", strings.NewReader(reqBody))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("token post: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			hit++
		}
	}
	if hit == 0 {
		t.Fatalf("token per-client limiter never fired")
	}
}

func TestOAuthBeginRedirectsAndSetsStateCookie(t *testing.T) {
	env := newWebEnvOpt(t, func(cfg *broker.Config) {
		cfg.Providers = map[string]broker.OAuthProvider{
			"testprov": {
				ClientID:    "upstream-client",
				AuthURL:     "https://upstream.example/auth",
				TokenURL:    "https://upstream.example/token",
				RedirectURL: "https://auth.example.com/oauth/testprov/callback",
				Scopes:      []string{"openid", "email"},
			},
		}
	})
	resp := env.get(t, "/oauth/testprov/begin")
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusSeeOther, "oauth begin")
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "https://upstream.example/auth") {
		t.Fatalf("oauth begin location = %q", loc)
	}
	hasState := false
	for _, c := range resp.Cookies() {
		if c.Name == broker.OAuthStateCookieName && c.Value != "" {
			hasState = true
		}
	}
	if !hasState {
		t.Fatalf("state cookie not set")
	}
}

func TestTOTPSetupNoStore(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	user := env.userByEmail(t)

	sess, err := env.fake.CreateSession(context.Background(), store.NewSession{
		TokenHash: store.HashToken("totp-sess"), Sub: user.Sub,
		AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile/totp/setup", nil)
	req.AddCookie(newSessionCookie("totp-sess", sess.ExpiresAt))
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("totp setup: %v", err)
	}
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "totp setup")
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("totp setup cache-control = %q", resp.Header.Get("Cache-Control"))
	}
	if !strings.Contains(body, "otpauth://") {
		t.Fatalf("totp setup fallback: no otpauth URI in page")
	}
}

func TestProfileNoStore(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	resp := env.get(t, "/profile")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "profile")
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("profile cache-control = %q", resp.Header.Get("Cache-Control"))
	}
}

func TestTokenEndpointNoStore(t *testing.T) {
	env := newWebEnv(t)
	reqBody := "grant_type=authorization_code&code=x&client_id=" + testClientID
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth/token", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("token post: %v", err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("token cache-control = %q", resp.Header.Get("Cache-Control"))
	}
}

func TestTokenEndpointOversizedBody413(t *testing.T) {
	env := newWebEnv(t)
	big := "grant_type=authorization_code&code=" + strings.Repeat("x", 64<<10) + "&client_id=" + testClientID
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth/token", strings.NewReader(big))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("token oversized post: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("token oversized body: status %d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("token oversized cache-control = %q", resp.Header.Get("Cache-Control"))
	}
}

func TestOIDCLoginFailedPreservesContextAndRetrySucceeds(t *testing.T) {
	env := newWebEnvOpt(t, func(cfg *broker.Config) {
		cfg.Providers = map[string]broker.OAuthProvider{
			"testprov": {
				ClientID:    "upstream-client",
				AuthURL:     "https://upstream.example/auth",
				TokenURL:    "https://upstream.example/token",
				RedirectURL: "https://auth.example.com/oauth/testprov/callback",
				Scopes:      []string{"openid", "email"},
			},
		}
	})
	env.registerAndConfirm(t)
	rid := pendingRequestID(t, env)

	// Неверный пароль: loginFailed должен сохранить request_id, ClientID, Scopes и OAuthProviders.
	resp := env.postForm(t, "/login", url.Values{
		"email": {wEmail}, "password": {"wrong-password"}, "request_id": {rid},
	})
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusUnauthorized, "oidc login failed")
	if !strings.Contains(body, `name="request_id" value="`+rid+`"`) {
		t.Fatalf("failed login page lost request_id %q", rid)
	}
	if !strings.Contains(body, testClientID) {
		t.Fatalf("failed login page lost ClientID %q", testClientID)
	}
	if !strings.Contains(body, "openid") {
		t.Fatalf("failed login page lost Scopes")
	}
	if !strings.Contains(body, "/oauth/testprov/begin?request_id="+rid) {
		t.Fatalf("failed login page lost OAuthProviders with request_id")
	}

	// Повторный вход с верным паролем завершает OIDC-флоу.
	resp = env.postForm(t, "/login", url.Values{
		"email": {wEmail}, "password": {wPassword}, "request_id": {rid},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "oidc login retry")
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/authorize/callback?id="+rid) {
		t.Fatalf("oidc retry location = %q, want /authorize/callback?id=%s", loc, rid)
	}
}

func TestConfirmEmailPOSTAndBoundedToken(t *testing.T) {
	env := newWebEnv(t)
	resp := env.postForm(t, "/register", url.Values{
		"email": {wEmail}, "password": {wPassword}, "password2": {wPassword},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "register")
	token := env.mailer.tokenFrom(env.mailer.confirmURL)
	if token == "" {
		t.Fatalf("no confirm token")
	}

	// Слишком длинный GET-токен (>512) аккуратно отклоняется, не подтверждая email.
	resp = env.get(t, "/confirm-email?token="+strings.Repeat("a", 600))
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm oversized GET")
	if !strings.Contains(body, "Токен недействителен") {
		t.Fatalf("oversized GET token did not fail cleanly: %q", body)
	}

	// Слишком длинный POST-токен (>512) также отклоняется.
	resp = env.postForm(t, "/confirm-email", url.Values{"token": {strings.Repeat("b", 600)}})
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm oversized POST")
	if !strings.Contains(body, "Токен недействителен") {
		t.Fatalf("oversized POST token did not fail cleanly: %q", body)
	}

	// Валидный POST /confirm-email подтверждает email.
	resp = env.postForm(t, "/confirm-email", url.Values{"token": {token}})
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm POST")
	if !strings.Contains(body, "Email подтверждён") {
		t.Fatalf("POST confirm did not succeed: %q", body)
	}
	if !env.userByEmail(t).EmailVerified {
		t.Fatalf("email not marked verified after POST confirm")
	}
}

func TestResetConfirmPageNoStore(t *testing.T) {
	env := newWebEnv(t)
	resp := env.get(t, "/password-reset/confirm?token=reset-tok-1")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "reset confirm page")
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("reset confirm Cache-Control = %q, want no-store", cc)
	}
}

func TestLogin2FAIdentityRateLimit(t *testing.T) {
	env := newWebEnvWebOpt(t, nil, func(cfg *Config) {
		cfg.TrustedProxies = map[string]bool{"127.0.0.1": true}
	})
	env.registerAndConfirm(t)
	env.loginDirect(t)

	user := env.userByEmail(t)
	enr, err := env.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	code0, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	if _, err := env.broker.ConfirmTOTPEnrollment(context.Background(), user.Sub, code0); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}

	resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "login totp challenge")

	// Ротация IP через X-Forwarded-For: IP-лимит не срабатывает, должен сработать identity-лимит.
	for i := 1; i <= 5; i++ {
		req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/login/2fa", strings.NewReader("code=000000"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
		r2, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("2fa %d: %v", i, err)
		}
		_ = r2.Body.Close()
		if r2.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("2fa attempt %d hit 429 too early", i)
		}
	}

	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/login/2fa", strings.NewReader("code=000000"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", "198.51.100.6")
	resp, err = env.client.Do(req)
	if err != nil {
		t.Fatalf("2fa 6: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th 2fa attempt: status %d, want 429", resp.StatusCode)
	}
}

func TestAdditionalEndpointsRateLimited(t *testing.T) {
	cases := []struct {
		name   string
		method string
		path   string
		body   string
		authed bool
	}{
		{"confirm-email GET", http.MethodGet, "/confirm-email?token=bad", "", false},
		{"confirm-email POST", http.MethodPost, "/confirm-email", "token=bad", false},
		{"oauth begin", http.MethodGet, "/oauth/testprov/begin", "", false},
		{"oauth callback", http.MethodGet, "/oauth/testprov/callback?code=c&state=s", "", false},
		{"totp setup", http.MethodGet, "/profile/totp/setup", "", true},
		{"totp confirm", http.MethodPost, "/profile/totp/confirm", "code=000000", true},
		{"change password", http.MethodPost, "/profile/change-password", "current=a&new=b", true},
		{"logout", http.MethodPost, "/logout", "", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newWebEnv(t)
			var sessCookie *http.Cookie
			if tc.authed {
				env.registerAndConfirm(t)
				user := env.userByEmail(t)
				sess, err := env.fake.CreateSession(context.Background(), store.NewSession{
					TokenHash: store.HashToken("rl-sess"), Sub: user.Sub,
					AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
				})
				if err != nil {
					t.Fatalf("session: %v", err)
				}
				sessCookie = newSessionCookie("rl-sess", sess.ExpiresAt)
			}

			doReq := func() *http.Response {
				var bodyReader io.Reader
				if tc.method == http.MethodPost {
					bodyReader = strings.NewReader(tc.body)
				}
				req, _ := http.NewRequest(tc.method, env.srv.URL+tc.path, bodyReader)
				if tc.method == http.MethodPost {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				if sessCookie != nil {
					req.AddCookie(sessCookie)
				}
				resp, err := env.client.Do(req)
				if err != nil {
					t.Fatalf("%s %s: %v", tc.method, tc.path, err)
				}
				return resp
			}

			for i := 0; i < 5; i++ {
				resp := doReq()
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusTooManyRequests {
					t.Fatalf("attempt %d hit 429 too early", i+1)
				}
			}
			resp := doReq()
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("6th attempt: status %d, want 429", resp.StatusCode)
			}
		})
	}
}

func TestCrossOriginProtection(t *testing.T) {
	cases := []struct {
		name         string
		origin       string
		secFetchSite []string
		host         string
		wantReject   bool
	}{
		{"absent origin", "", nil, "", false},
		{"matching BaseURL", "https://auth.example.com", nil, "", false},
		{"matching BaseURL uppercase", "https://AUTH.EXAMPLE.COM", nil, "", false},
		{"matching BaseURL trailing slash", "https://auth.example.com/", nil, "", false},
		{"scheme mismatch http vs https", "http://auth.example.com", nil, "", true},
		{"scheme mismatch with matching Host", "http://auth.example.com", nil, "auth.example.com", true},
		{"port mismatch", "https://auth.example.com:8443", nil, "", true},
		{"host mismatch", "https://evil.example", nil, "", true},
		{"null origin without Sec-Fetch-Site", "null", nil, "", true},
		{"origin with path", "https://auth.example.com/login", nil, "", true},
		{"origin with path and matching Host", "https://auth.example.com/login", nil, "auth.example.com", true},
		{"origin with userinfo", "https://user@auth.example.com", nil, "", true},
		{"origin with userinfo and matching Host", "https://user@auth.example.com", nil, "auth.example.com", true},
		{"Chrome null origin + Sec-Fetch-Site same-origin", "null", []string{"same-origin"}, "", false},
		{"null origin + Sec-Fetch-Site none", "null", []string{"none"}, "", false},
		{"null origin + Sec-Fetch-Site cross-site", "null", []string{"cross-site"}, "", true},
		{"null origin + Sec-Fetch-Site same-site", "null", []string{"same-site"}, "", true},
		{"matching origin + Sec-Fetch-Site cross-site", "https://auth.example.com", []string{"cross-site"}, "", true},
		{"matching origin + Sec-Fetch-Site same-site", "https://auth.example.com", []string{"same-site"}, "", true},
		{"absent origin + Sec-Fetch-Site cross-site", "", []string{"cross-site"}, "", true},
		{"duplicate Sec-Fetch-Site headers", "null", []string{"same-origin", "cross-site"}, "", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newWebEnv(t)
			req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/login", strings.NewReader("email=a@b.c&password=x"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			for _, sfs := range tc.secFetchSite {
				req.Header.Add("Sec-Fetch-Site", sfs)
			}
			if tc.host != "" {
				req.Host = tc.host
			}
			resp, err := env.client.Do(req)
			if err != nil {
				t.Fatalf("post: %v", err)
			}
			_ = resp.Body.Close()
			if tc.wantReject && resp.StatusCode != http.StatusForbidden {
				t.Fatalf("origin=%q secFetch=%v: status %d, want 403", tc.origin, tc.secFetchSite, resp.StatusCode)
			}
			if !tc.wantReject && resp.StatusCode == http.StatusForbidden {
				t.Fatalf("origin=%q secFetch=%v: got 403, want allowed", tc.origin, tc.secFetchSite)
			}
		})
	}
}

func TestChromePostFormsWithReferrerPolicyNoReferrer(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)

	// Referrer-Policy: no-referrer must remain intact, and GET ignores cross-site Sec-Fetch-Site.
	getReq, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/login", nil)
	getReq.Header.Set("Sec-Fetch-Site", "cross-site")
	getResp, err := env.client.Do(getReq)
	if err != nil {
		t.Fatalf("get login: %v", err)
	}
	_ = getResp.Body.Close()
	mustStatus(t, getResp, http.StatusOK, "get login cross-site")
	if rp := getResp.Header.Get("Referrer-Policy"); rp != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", rp)
	}

	// Chrome form POST sends Origin: null + Sec-Fetch-Site: same-origin under Referrer-Policy: no-referrer.
	form := url.Values{"email": {wEmail}, "password": {wPassword}}.Encode()
	postReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/login", strings.NewReader(form))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Origin", "null")
	postReq.Header.Set("Sec-Fetch-Site", "same-origin")
	postResp, err := env.client.Do(postReq)
	if err != nil {
		t.Fatalf("chrome post login: %v", err)
	}
	_ = postResp.Body.Close()
	mustStatus(t, postResp, http.StatusSeeOther, "chrome post login")
	if loc := postResp.Header.Get("Location"); loc != "/profile" {
		t.Fatalf("chrome post login Location = %q, want /profile", loc)
	}
	if rp := postResp.Header.Get("Referrer-Policy"); rp != "no-referrer" {
		t.Fatalf("post Referrer-Policy = %q, want no-referrer", rp)
	}
}

func TestPublicPagesAndAssets(t *testing.T) {
	env := newWebEnv(t)

	resp := env.get(t, "/register")
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "registerPage")
	if !strings.Contains(body, "Регистрация") {
		t.Fatalf("registerPage missing title")
	}

	resp = env.get(t, "/password-reset")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "resetRequestPage")
	if !strings.Contains(body, "Восстановление пароля") {
		t.Fatalf("resetRequestPage missing title")
	}

	resp = env.get(t, "/healthz")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "health")
	if body != "ok" {
		t.Fatalf("health body = %q, want ok", body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("health Content-Type = %q", ct)
	}

	resp = env.get(t, "/assets/style.css")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "assetStylesheet")
	if body == "" {
		t.Fatalf("assetStylesheet empty")
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Fatalf("style.css Content-Type = %q", ct)
	}

	// notFound handler directly (also covers non-root path in homeRedirect).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/missing-page", nil)
	env.server.homeRedirect(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("notFound status = %d, want 404", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Страница не найдена") {
		t.Fatalf("notFound body = %q", rec.Body.String())
	}
}

func TestHomeRedirect(t *testing.T) {
	env := newWebEnv(t)

	// Unauthenticated -> /login
	resp := env.get(t, "/")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "home unauthenticated")
	if loc := resp.Header.Get("Location"); loc != "/login" {
		t.Fatalf("home unauthenticated Location = %q, want /login", loc)
	}

	// Authenticated -> /profile
	env.registerAndConfirm(t)
	env.loginDirect(t)
	resp = env.get(t, "/")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "home authenticated")
	if loc := resp.Header.Get("Location"); loc != "/profile" {
		t.Fatalf("home authenticated Location = %q, want /profile", loc)
	}
}

func TestTOTPConfirmSubmit(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	user := env.userByEmail(t)
	enr, err := env.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}

	// Invalid code -> 400
	resp := env.postForm(t, "/profile/totp/confirm", url.Values{"code": {"000000"}})
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusBadRequest, "totp confirm invalid")
	if !strings.Contains(body, "Код неверен") {
		t.Fatalf("totp confirm invalid body = %q", body)
	}
	if env.userByEmail(t).TotpEnabled {
		t.Fatalf("TotpEnabled should remain false after invalid code")
	}

	// Valid code -> 200, no-store, backup codes, TotpEnabled=true
	code, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	resp = env.postForm(t, "/profile/totp/confirm", url.Values{"code": {code}})
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "totp confirm valid")
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("totp confirm Cache-Control = %q, want no-store", cc)
	}
	if !strings.Contains(body, "2FA включена") {
		t.Fatalf("totp confirm missing success title")
	}
	if !env.userByEmail(t).TotpEnabled {
		t.Fatalf("TotpEnabled should be true after valid confirm")
	}
}

func TestOldSessionCookieInvalidatedAfterRotation(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	u, _ := url.Parse(env.srv.URL)
	var oldCookie *http.Cookie
	for _, c := range env.client.Jar.Cookies(u) {
		if c.Name == SessionCookieName {
			oldCookie = &http.Cookie{Name: c.Name, Value: c.Value}
		}
	}
	if oldCookie == nil {
		t.Fatalf("session cookie not found after login")
	}

	newPass := "rotated password 12345"
	resp := env.postForm(t, "/profile/change-password", url.Values{
		"current": {wPassword}, "new": {newPass},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "change password")

	// New cookie works.
	resp = env.get(t, "/profile")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "profile with new cookie")

	// Old cookie is rejected.
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile", nil)
	req.AddCookie(oldCookie)
	noJarClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := noJarClient.Do(req)
	if err != nil {
		t.Fatalf("get profile with old cookie: %v", err)
	}
	_ = resp.Body.Close()
	mustStatus(t, resp, http.StatusSeeOther, "profile with old cookie")
	if loc := resp.Header.Get("Location"); loc != "/login" {
		t.Fatalf("old cookie redirect = %q, want /login", loc)
	}
}

type expiredEmailTokenStore struct {
	*fakeStore
}

func (s *expiredEmailTokenStore) Consume(_ context.Context, _ store.EmailTokenKind, _ string) (int64, error) {
	return 0, store.ErrTokenExpired
}

func TestConfirmEmailTokenEdgeCases(t *testing.T) {
	env := newWebEnv(t)

	// Missing token
	resp := env.get(t, "/confirm-email")
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm missing")
	if !strings.Contains(body, "Токен подтверждения отсутствует") {
		t.Fatalf("confirm missing body = %q", body)
	}

	// Wrong token
	resp = env.get(t, "/confirm-email?token=nonexistent-token")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm wrong")
	if !strings.Contains(body, "Токен недействителен или истёк") {
		t.Fatalf("confirm wrong body = %q", body)
	}

	// Expired token
	envExp := newWebEnvOpt(t, func(cfg *broker.Config) {
		cfg.EmailTokens = &expiredEmailTokenStore{fakeStore: cfg.EmailTokens.(*fakeStore)}
	})
	resp = envExp.get(t, "/confirm-email?token=expired-token-123")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm expired")
	if !strings.Contains(body, "Токен недействителен или истёк") {
		t.Fatalf("confirm expired body = %q", body)
	}
}

func TestResetConfirmEdgeCases(t *testing.T) {
	env := newWebEnv(t)

	// GET without token -> 400 + no-store
	resp := env.get(t, "/password-reset/confirm")
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusBadRequest, "reset confirm missing token")
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("reset confirm 400 Cache-Control = %q, want no-store", cc)
	}
	if !strings.Contains(body, "Ссылка недействительна") {
		t.Fatalf("reset confirm missing token body = %q", body)
	}

	// POST with mismatched passwords -> 400
	resp = env.postForm(t, "/password-reset/confirm", url.Values{
		"token": {"tok-1"}, "password": {"password-one-1"}, "password2": {"password-two-2"},
	})
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusBadRequest, "reset confirm mismatch")
	if !strings.Contains(body, "Пароли не совпадают") {
		t.Fatalf("reset confirm mismatch body = %q", body)
	}

	// POST with invalid/unknown token -> 400
	resp = env.postForm(t, "/password-reset/confirm", url.Values{
		"token": {"wrong-reset-token"}, "password": {"a valid new password 1"}, "password2": {"a valid new password 1"},
	})
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusBadRequest, "reset confirm bad token")
	if !strings.Contains(body, "Ссылка недействительна или истекла") {
		t.Fatalf("reset confirm bad token body = %q", body)
	}
}

func TestSessionAbsoluteExpiry(t *testing.T) {
	now := time.Now()
	env := newWebEnvWebOpt(t, nil, func(cfg *Config) {
		cfg.Now = func() time.Time { return now.Add(2 * time.Hour) }
	})
	env.registerAndConfirm(t)
	user := env.userByEmail(t)

	// Session not expired by wall clock in fakeStore, but expired relative to s.cfg.now() (now.Before(sess.ExpiresAt) == false).
	_, err := env.fake.CreateSession(context.Background(), store.NewSession{
		TokenHash: store.HashToken("abs-expired-token"), Sub: user.Sub,
		AuthTime: now, ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	absKey := hex.EncodeToString(store.HashToken("abs-expired-token"))
	env.fake.mu.Lock()
	s := env.fake.sessions[absKey]
	s.LastSeenAt = now.Add(2 * time.Hour) // recent relative to s.cfg.now(), so idle does not trigger first
	env.fake.sessions[absKey] = s
	env.fake.mu.Unlock()

	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile", nil)
	req.AddCookie(newSessionCookie("abs-expired-token", now.Add(time.Hour)))
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("get profile: %v", err)
	}
	_ = resp.Body.Close()
	mustStatus(t, resp, http.StatusSeeOther, "absolute expired session")
	if loc := resp.Header.Get("Location"); loc != "/login" {
		t.Fatalf("absolute expired redirect = %q, want /login", loc)
	}
	if !env.toucher.revoked[string(store.HashToken("abs-expired-token"))] {
		t.Fatalf("absolute expired session not revoked")
	}
}

func TestRateLimitBucketsSplit(t *testing.T) {
	env := newWebEnv(t)

	// 10 GET /login calls do not hit 429 (soft GET form bucket) and do not drain POST /login.
	for i := 0; i < 10; i++ {
		resp := env.get(t, "/login")
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("GET /login #%d hit 429 unexpectedly", i+1)
		}
	}

	// All 5 POST /login burst tokens remain available on the same IP; 6th hits 429.
	for i := 0; i < 5; i++ {
		resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {"wrong"}})
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("POST /login #%d hit 429 after GET /login", i+1)
		}
	}
	resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {"wrong"}})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th POST /login status = %d, want 429", resp.StatusCode)
	}

	// GET forms still enforce their own soft cap (>20 burst).
	hit429 := false
	for i := 0; i < 20; i++ {
		r2 := env.get(t, "/register")
		_ = r2.Body.Close()
		if r2.StatusCode == http.StatusTooManyRequests {
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Fatalf("GET form limiter never fired 429 after burst exhaustion")
	}
}

type totpLockSyncStore struct {
	*fakeStore
}

func (s *totpLockSyncStore) UserBySub(ctx context.Context, sub string) (store.User, error) {
	u, err := s.fakeStore.UserBySub(ctx, sub)
	if err != nil {
		return u, err
	}
	s.mu.Lock()
	u.TotpFailedAttempts = s.totpFail[u.ID]
	if until, ok := s.totpLock[u.ID]; ok {
		t := until
		u.TotpLockedUntil = &t
	}
	s.mu.Unlock()
	return u, nil
}

func TestTOTPDBLockoutBeforeIPRateLimit(t *testing.T) {
	env := newWebEnvOpt(t, func(cfg *broker.Config) {
		cfg.Users = &totpLockSyncStore{fakeStore: cfg.Users.(*fakeStore)}
	})
	env.registerAndConfirm(t)

	user := env.userByEmail(t)
	enr, err := env.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	code0, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	if _, err := env.broker.ConfirmTOTPEnrollment(context.Background(), user.Sub, code0); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}

	// Simulate normal browsing + one bad password before valid login on the same IP.
	for i := 0; i < 3; i++ {
		r := env.get(t, "/login")
		_ = r.Body.Close()
	}
	rBad := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {"wrong-pass"}})
	_ = rBad.Body.Close()
	mustStatus(t, rBad, http.StatusUnauthorized, "wrong password before 2fa")

	rChallenge := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	_ = bodyOf(t, rChallenge)
	mustStatus(t, rChallenge, http.StatusOK, "login totp challenge")

	// 5 wrong TOTP attempts from the SAME IP must all reach DB verification (401, no IP 429).
	for i := 1; i <= 5; i++ {
		resp := env.postForm(t, "/login/2fa", url.Values{"code": {"000000"}})
		_ = bodyOf(t, resp)
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("TOTP attempt %d hit 429 before DB lockout", i)
		}
		mustStatus(t, resp, http.StatusUnauthorized, fmt.Sprintf("wrong totp %d", i))
	}

	env.fake.mu.Lock()
	fails := env.fake.totpFail[user.ID]
	lockedUntil := env.fake.totpLock[user.ID]
	env.fake.mu.Unlock()
	if fails != 5 {
		t.Fatalf("totpFail = %d, want 5", fails)
	}
	if !lockedUntil.After(time.Now()) {
		t.Fatalf("expected totpLock to be active, got %v", lockedUntil)
	}

	// Even with a fresh challenge and valid TOTP code on the same IP, DB lockout rejects with 401 (not IP 429).
	rChallenge2 := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	_ = bodyOf(t, rChallenge2)
	mustStatus(t, rChallenge2, http.StatusOK, "second login totp challenge")
	validCode, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	rLocked := env.postForm(t, "/login/2fa", url.Values{"code": {validCode}})
	_ = bodyOf(t, rLocked)
	mustStatus(t, rLocked, http.StatusUnauthorized, "valid code rejected while DB locked")
}

func TestTOTPChallengeCookieSecure(t *testing.T) {
	assertChallengeSecure := func(t *testing.T, cookies []*http.Cookie, label string) {
		t.Helper()
		for _, c := range cookies {
			if c.Name == totpChallengeCookieName {
				if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/login" {
					t.Fatalf("%s challenge cookie attrs = {Secure:%v HttpOnly:%v SameSite:%v Path:%q}",
						label, c.Secure, c.HttpOnly, c.SameSite, c.Path)
				}
				return
			}
		}
		t.Fatalf("%s: challenge cookie missing", label)
	}

	t.Run("direct login", func(t *testing.T) {
		env := newWebEnv(t)
		env.registerAndConfirm(t)
		user := env.userByEmail(t)
		enr, err := env.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
		if err != nil {
			t.Fatalf("begin enrollment: %v", err)
		}
		code0, _ := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
		if _, err := env.broker.ConfirmTOTPEnrollment(context.Background(), user.Sub, code0); err != nil {
			t.Fatalf("confirm enrollment: %v", err)
		}
		resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
		_ = bodyOf(t, resp)
		mustStatus(t, resp, http.StatusOK, "direct totp")
		assertChallengeSecure(t, resp.Cookies(), "direct")
	})

	t.Run("oauth callback", func(t *testing.T) {
		up := newFakeUpstream(t)
		up.mu.Lock()
		up.email = wEmail
		up.mu.Unlock()
		env := newFedEnv(t, up)
		env.registerAndConfirm(t)
		user := env.userByEmail(t)
		enr, err := env.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
		if err != nil {
			t.Fatalf("begin enrollment: %v", err)
		}
		code0, _ := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
		if _, err := env.broker.ConfirmTOTPEnrollment(context.Background(), user.Sub, code0); err != nil {
			t.Fatalf("confirm enrollment: %v", err)
		}
		authURL := beginFed(t, env, "")
		up.setNonceFromAuthURL(t, authURL)
		resp := callbackFed(t, env, stateFromAuthURL(t, authURL))
		_ = bodyOf(t, resp)
		mustStatus(t, resp, http.StatusOK, "oauth totp")
		assertChallengeSecure(t, resp.Cookies(), "oauth")
	})
}

type stubOAuthCallbackBroker struct {
	BrokerService
	handleCallback func(ctx context.Context, providerID, code, stateParam, stateCookieValue string) (broker.LoginResult, error)
}

func (s *stubOAuthCallbackBroker) HandleOAuthCallback(ctx context.Context, providerID, code, stateParam, stateCookieValue string) (broker.LoginResult, error) {
	return s.handleCallback(ctx, providerID, code, stateParam, stateCookieValue)
}

func assertOAuthStateCookieCleared(t *testing.T, cookies []*http.Cookie, ctx string) {
	t.Helper()
	for _, c := range cookies {
		if c.Name == broker.OAuthStateCookieName {
			if c.Value != "" || c.MaxAge >= 0 || c.Path != "/" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("%s: state cookie not properly cleared: %+v", ctx, c)
			}
			return
		}
	}
	t.Fatalf("%s: Set-Cookie clearing %s missing", ctx, broker.OAuthStateCookieName)
}

func TestOAuthCallbackClearsStateCookieAndLogsSafeReason(t *testing.T) {
	captureLogs := func(t *testing.T) *bytes.Buffer {
		t.Helper()
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(prev) })
		return &buf
	}

	t.Run("state invalid error clears cookie and redacts secrets", func(t *testing.T) {
		logs := captureLogs(t)
		up := newFakeUpstream(t)
		env := newFedEnv(t, up)
		authURL := beginFed(t, env, "")
		up.setNonceFromAuthURL(t, authURL)

		const rawCode = "SECRET_OAUTH_CODE_VALUE"
		const badState = "SECRET_BAD_STATE_VALUE"
		resp := env.get(t, "/oauth/testprov/callback?code="+rawCode+"&state="+badState)
		_ = bodyOf(t, resp)
		mustStatus(t, resp, http.StatusForbidden, "bad state")
		assertOAuthStateCookieCleared(t, resp.Cookies(), "bad state")

		out := logs.String()
		if !strings.Contains(out, "reason=state_invalid") {
			t.Fatalf("log missing reason=state_invalid: %s", out)
		}
		for _, secret := range []string{rawCode, badState} {
			if strings.Contains(out, secret) {
				t.Fatalf("log leaked %q: %s", secret, out)
			}
		}
	})

	t.Run("upstream oauth failed clears cookie and logs category", func(t *testing.T) {
		logs := captureLogs(t)
		up := newFakeUpstream(t)
		env := newFedEnv(t, up)
		authURL := beginFed(t, env, "")
		up.setNonceFromAuthURL(t, authURL)
		validState := stateFromAuthURL(t, authURL)

		const rawCode = "SECRET_BAD_EXCHANGE_CODE"
		resp := env.get(t, "/oauth/testprov/callback?code="+rawCode+"&state="+url.QueryEscape(validState))
		_ = bodyOf(t, resp)
		mustStatus(t, resp, http.StatusForbidden, "bad exchange code")
		assertOAuthStateCookieCleared(t, resp.Cookies(), "oauth failed")

		out := logs.String()
		if !strings.Contains(out, "reason=oauth_failed") {
			t.Fatalf("log missing reason=oauth_failed: %s", out)
		}
		for _, secret := range []string{rawCode, validState} {
			if strings.Contains(out, secret) {
				t.Fatalf("log leaked %q: %s", secret, out)
			}
		}
	})

	t.Run("sentinel categories omit wrapped details", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			err    error
			reason string
		}{
			{"email_required", fmt.Errorf("wrap: %w: SECRET_RAW_TOKEN", broker.ErrOAuthEmailRequired), "email_required"},
			{"linking_denied", fmt.Errorf("wrap: %w: SECRET_RAW_TOKEN", broker.ErrOAuthLinkingDenied), "linking_denied"},
			{"upstream_timeout", fmt.Errorf("%w: %w: SECRET_RAW_TOKEN", broker.ErrOAuthFailed, context.DeadlineExceeded), "upstream_timeout"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				logs := captureLogs(t)
				sb := &stubOAuthCallbackBroker{
					handleCallback: func(context.Context, string, string, string, string) (broker.LoginResult, error) {
						return broker.LoginResult{}, tc.err
					},
				}
				env := newWebEnvWebOpt(t, nil, func(cfg *Config) { cfg.Broker = sb })
				req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/oauth/testprov/callback?code=SECRET_CODE&state=SECRET_STATE", nil)
				req.AddCookie(broker.NewOAuthStateCookie("SECRET_COOKIE_VAL", time.Minute))
				resp, err := env.client.Do(req)
				if err != nil {
					t.Fatalf("callback: %v", err)
				}
				_ = bodyOf(t, resp)
				mustStatus(t, resp, http.StatusForbidden, tc.name)
				assertOAuthStateCookieCleared(t, resp.Cookies(), tc.name)

				out := logs.String()
				if !strings.Contains(out, "reason="+tc.reason) {
					t.Fatalf("log missing reason=%s: %s", tc.reason, out)
				}
				for _, secret := range []string{"SECRET_RAW_TOKEN", "SECRET_CODE", "SECRET_STATE", "SECRET_COOKIE_VAL"} {
					if strings.Contains(out, secret) {
						t.Fatalf("log leaked %q: %s", secret, out)
					}
				}
			})
		}
	})

	t.Run("success clears state cookie", func(t *testing.T) {
		up := newFakeUpstream(t)
		env := newFedEnv(t, up)
		authURL := beginFed(t, env, "")
		up.setNonceFromAuthURL(t, authURL)
		resp := callbackFed(t, env, stateFromAuthURL(t, authURL))
		_ = bodyOf(t, resp)
		mustStatus(t, resp, http.StatusSeeOther, "oauth callback success")
		assertOAuthStateCookieCleared(t, resp.Cookies(), "success")
	})
}

func TestFaviconNoContent(t *testing.T) {
	env := newWebEnv(t)
	resp := env.get(t, "/favicon.ico")
	_ = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusNoContent, "favicon")
}

func sessionCookieValueFromJar(t *testing.T, env *webEnv) string {
	t.Helper()
	u, _ := url.Parse(env.srv.URL)
	for _, c := range env.client.Jar.Cookies(u) {
		if c.Name == SessionCookieName && c.MaxAge >= 0 {
			return c.Value
		}
	}
	t.Fatalf("session cookie not found in jar")
	return ""
}

func authorizeStartRequest(t *testing.T, env *webEnv, extra url.Values) (rid string, resp *http.Response) {
	t.Helper()
	q := url.Values{
		"client_id":             {testClientID},
		"redirect_uri":          {"https://app.example/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid email offline_access"},
		"state":                 {"st-1"},
		"nonce":                 {"n-1"},
		"code_challenge":        {fedChallenge},
		"code_challenge_method": {"S256"},
	}
	for k, vals := range extra {
		q[k] = vals
	}
	resp = env.get(t, "/authorize?"+q.Encode())
	loc := resp.Header.Get("Location")
	if u, err := url.Parse(loc); err == nil && strings.HasPrefix(u.Path, "/login") {
		rid = u.Query().Get("request_id")
	}
	return rid, resp
}

func exchangeWebCode(t *testing.T, env *webEnv, code string) (int, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://app.example/cb"},
		"client_id":     {testClientID},
		"code_verifier": {fedVerifier},
	}
	resp := env.postForm(t, "/oauth/token", form)
	body := bodyOf(t, resp)
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode token response (%d): %v: %s", resp.StatusCode, err, body)
	}
	return resp.StatusCode, out
}

func TestSSOReuseActiveSessionAndRotation(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)
	oldTok := sessionCookieValueFromJar(t, env)

	rid, authResp := authorizeStartRequest(t, env, nil)
	_ = bodyOf(t, authResp)
	if rid == "" {
		t.Fatalf("expected /login?request_id=..., got %d loc=%q", authResp.StatusCode, authResp.Header.Get("Location"))
	}

	// GET /login?request_id=... reuses session, rotates cookie, and redirects to OP callback.
	loginResp := env.get(t, "/login?request_id="+url.QueryEscape(rid))
	_ = bodyOf(t, loginResp)
	mustStatus(t, loginResp, http.StatusSeeOther, "sso login reuse")
	loc := loginResp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/authorize/callback?id="+rid) {
		t.Fatalf("sso reuse Location = %q, want /authorize/callback?id=%s", loc, rid)
	}
	newTok := sessionCookieValueFromJar(t, env)
	if newTok == "" || newTok == oldTok {
		t.Fatalf("session cookie not rotated: old=%q new=%q", oldTok, newTok)
	}
	if !env.toucher.revoked[string(store.HashToken(oldTok))] {
		t.Fatalf("old session hash not revoked after SSO rotation")
	}

	// Follow OP callback and exchange code.
	cbResp := env.get(t, loc)
	_ = bodyOf(t, cbResp)
	if cbResp.StatusCode != http.StatusFound {
		t.Fatalf("op callback status = %d", cbResp.StatusCode)
	}
	cbURL, err := url.Parse(cbResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse callback loc: %v", err)
	}
	code := cbURL.Query().Get("code")
	if code == "" {
		t.Fatalf("missing code in callback location %q", cbResp.Header.Get("Location"))
	}
	st, tok := exchangeWebCode(t, env, code)
	if st != http.StatusOK || tok["id_token"] == "" {
		t.Fatalf("token exchange: status=%d tok=%v", st, tok)
	}

	// Rotated session works on /profile; old cookie is rejected.
	profNew := env.get(t, "/profile")
	_ = bodyOf(t, profNew)
	mustStatus(t, profNew, http.StatusOK, "profile with rotated cookie")

	noJar := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	oldReq, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile", nil)
	oldReq.AddCookie(newSessionCookie(oldTok, time.Now().Add(time.Hour)))
	profOld, err := noJar.Do(oldReq)
	if err != nil {
		t.Fatalf("old cookie profile: %v", err)
	}
	_ = profOld.Body.Close()
	mustStatus(t, profOld, http.StatusSeeOther, "old cookie rejected after SSO rotation")
}

func TestSSOReusePromptLoginMaxAgeAndPromptNone(t *testing.T) {
	t.Run("prompt=login shows form", func(t *testing.T) {
		env := newWebEnv(t)
		env.registerAndConfirm(t)
		env.loginDirect(t)

		rid, resp := authorizeStartRequest(t, env, url.Values{"prompt": {"login"}})
		_ = bodyOf(t, resp)
		if rid == "" {
			t.Fatalf("expected request_id, got loc=%q", resp.Header.Get("Location"))
		}
		rLogin := env.get(t, "/login?request_id="+url.QueryEscape(rid))
		body := bodyOf(t, rLogin)
		mustStatus(t, rLogin, http.StatusOK, "prompt=login renders form")
		if !strings.Contains(body, `name="password"`) {
			t.Fatalf("prompt=login did not render login form")
		}
	})

	t.Run("max_age expired shows form, fresh reuses", func(t *testing.T) {
		now := time.Now()
		env := newWebEnvWebOpt(t, nil, func(cfg *Config) {
			cfg.Now = func() time.Time { return now }
		})
		env.registerAndConfirm(t)
		user := env.userByEmail(t)
		_, err := env.fake.CreateSession(context.Background(), store.NewSession{
			TokenHash: store.HashToken("aged-sess"), Sub: user.Sub,
			AuthTime: now.Add(-10 * time.Minute), ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		u, _ := url.Parse(env.srv.URL)
		env.client.Jar.SetCookies(u, []*http.Cookie{newSessionCookie("aged-sess", now.Add(time.Hour))})

		// max_age=60 -> AuthTime was 10m ago -> show form.
		ridOld, respOld := authorizeStartRequest(t, env, url.Values{"max_age": {"60"}})
		_ = bodyOf(t, respOld)
		rForm := env.get(t, "/login?request_id="+url.QueryEscape(ridOld))
		body := bodyOf(t, rForm)
		mustStatus(t, rForm, http.StatusOK, "max_age exceeded renders form")
		if !strings.Contains(body, `name="password"`) {
			t.Fatalf("expired max_age did not render login form")
		}

		// max_age=3600 -> AuthTime was 10m ago -> reuse session.
		ridFresh, respFresh := authorizeStartRequest(t, env, url.Values{"max_age": {"3600"}})
		_ = bodyOf(t, respFresh)
		rReuse := env.get(t, "/login?request_id="+url.QueryEscape(ridFresh))
		_ = bodyOf(t, rReuse)
		mustStatus(t, rReuse, http.StatusSeeOther, "fresh max_age reuses session")
		if !strings.HasPrefix(rReuse.Header.Get("Location"), "/authorize/callback?id="+ridFresh) {
			t.Fatalf("unexpected location: %q", rReuse.Header.Get("Location"))
		}
	})

	t.Run("silent SSO reuse preserves AuthTime and ExpiresAt and does not bypass subsequent max_age", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		origAuth := now.Add(-10 * time.Minute)
		origExp := now.Add(2 * time.Hour)
		env := newWebEnvWebOpt(t, func(bcfg *broker.Config) {
			bcfg.Now = func() time.Time { return now }
		}, func(cfg *Config) {
			cfg.Now = func() time.Time { return now }
		})
		env.registerAndConfirm(t)
		user := env.userByEmail(t)
		_, err := env.fake.CreateSession(context.Background(), store.NewSession{
			TokenHash: store.HashToken("aged-sso-sess"), Sub: user.Sub,
			AuthTime: origAuth, ExpiresAt: origExp,
		})
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		u, _ := url.Parse(env.srv.URL)
		env.client.Jar.SetCookies(u, []*http.Cookie{newSessionCookie("aged-sso-sess", origExp)})

		// 1) Silent SSO with max_age=3600 reuses session and rotates token.
		rid1, rAuth1 := authorizeStartRequest(t, env, url.Values{"max_age": {"3600"}})
		_ = bodyOf(t, rAuth1)
		rLogin1 := env.get(t, "/login?request_id="+url.QueryEscape(rid1))
		_ = bodyOf(t, rLogin1)
		mustStatus(t, rLogin1, http.StatusSeeOther, "sso reuse")
		cbLoc := rLogin1.Header.Get("Location")
		if !strings.HasPrefix(cbLoc, "/authorize/callback?id="+rid1) {
			t.Fatalf("unexpected callback loc: %q", cbLoc)
		}

		rotatedTok := sessionCookieValueFromJar(t, env)
		if rotatedTok == "" || rotatedTok == "aged-sso-sess" {
			t.Fatalf("session token not rotated: %q", rotatedTok)
		}
		if !env.toucher.revoked[string(store.HashToken("aged-sso-sess"))] {
			t.Fatalf("old session not revoked on SSO reuse")
		}
		rotSess, err := env.fake.SessionByTokenHash(context.Background(), store.HashToken(rotatedTok))
		if err != nil {
			t.Fatalf("rotated session lookup: %v", err)
		}
		if !rotSess.AuthTime.Equal(origAuth) {
			t.Fatalf("rotated session AuthTime = %v, want preserved %v", rotSess.AuthTime, origAuth)
		}
		if !rotSess.ExpiresAt.Equal(origExp) {
			t.Fatalf("rotated session ExpiresAt = %v, want preserved %v", rotSess.ExpiresAt, origExp)
		}

		// 2) Exchange code and assert id_token auth_time equals original AuthTime.
		cbResp := env.get(t, cbLoc)
		_ = bodyOf(t, cbResp)
		if cbResp.StatusCode != http.StatusFound {
			t.Fatalf("op callback status = %d", cbResp.StatusCode)
		}
		cbURL, err := url.Parse(cbResp.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse callback url: %v", err)
		}
		st, tok := exchangeWebCode(t, env, cbURL.Query().Get("code"))
		if st != http.StatusOK {
			t.Fatalf("token exchange: status=%d tok=%v", st, tok)
		}
		idTok, _ := tok["id_token"].(string)
		claims := jwtPayloadClaims(t, idTok)
		if gotAuth, ok := claims["auth_time"].(float64); !ok || int64(gotAuth) != origAuth.Unix() {
			t.Fatalf("id_token auth_time = %v (ok=%v), want %d", claims["auth_time"], ok, origAuth.Unix())
		}

		// 3) Subsequent request with smaller max_age=60 must NOT bypass max_age:
		// without prompt=none -> renders login form; with prompt=none -> login_required.
		rid2, rAuth2 := authorizeStartRequest(t, env, url.Values{"max_age": {"60"}})
		_ = bodyOf(t, rAuth2)
		rForm := env.get(t, "/login?request_id="+url.QueryEscape(rid2))
		bodyForm := bodyOf(t, rForm)
		mustStatus(t, rForm, http.StatusOK, "subsequent max_age=60 shows login form")
		if !strings.Contains(bodyForm, `name="password"`) {
			t.Fatalf("expected login form after silent SSO with smaller max_age")
		}

		rid3, rAuth3 := authorizeStartRequest(t, env, url.Values{"prompt": {"none"}, "max_age": {"60"}})
		_ = bodyOf(t, rAuth3)
		if rid3 == "" {
			t.Fatalf("expected rid for prompt=none+max_age=60")
		}
		rNone := env.get(t, "/login?request_id="+url.QueryEscape(rid3))
		_ = bodyOf(t, rNone)
		if rNone.StatusCode != http.StatusFound || !strings.Contains(rNone.Header.Get("Location"), "error=login_required") {
			t.Fatalf("subsequent prompt=none+max_age=60: status=%d loc=%q, want 302 error=login_required", rNone.StatusCode, rNone.Header.Get("Location"))
		}
	})

	t.Run("prompt=none with and without valid session", func(t *testing.T) {
		now := time.Now()
		env := newWebEnvWebOpt(t, nil, func(cfg *Config) {
			cfg.Now = func() time.Time { return now }
		})
		env.registerAndConfirm(t)
		user := env.userByEmail(t)

		// Without session: /authorize returns error=login_required.
		_, rNoSess := authorizeStartRequest(t, env, url.Values{"prompt": {"none"}})
		_ = bodyOf(t, rNoSess)
		if rNoSess.StatusCode != http.StatusFound || !strings.Contains(rNoSess.Header.Get("Location"), "error=login_required") {
			t.Fatalf("prompt=none no session: status=%d loc=%q", rNoSess.StatusCode, rNoSess.Header.Get("Location"))
		}

		// With fresh session: /authorize -> /login?request_id=... -> /authorize/callback.
		_, err := env.fake.CreateSession(context.Background(), store.NewSession{
			TokenHash: store.HashToken("none-sess"), Sub: user.Sub,
			AuthTime: now.Add(-10 * time.Minute), ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		u, _ := url.Parse(env.srv.URL)
		env.client.Jar.SetCookies(u, []*http.Cookie{newSessionCookie("none-sess", now.Add(time.Hour))})

		// prompt=none + max_age=60 (exceeded) -> login_required redirect, no login form.
		ridFail, rAuthFail := authorizeStartRequest(t, env, url.Values{"prompt": {"none"}, "max_age": {"60"}})
		_ = bodyOf(t, rAuthFail)
		if ridFail == "" {
			t.Fatalf("expected rid for prompt=none+max_age=60")
		}
		rLoginFail := env.get(t, "/login?request_id="+url.QueryEscape(ridFail))
		_ = bodyOf(t, rLoginFail)
		if rLoginFail.StatusCode != http.StatusFound || !strings.Contains(rLoginFail.Header.Get("Location"), "error=login_required") {
			t.Fatalf("prompt=none expired max_age: status=%d loc=%q", rLoginFail.StatusCode, rLoginFail.Header.Get("Location"))
		}

		// prompt=none with valid max_age=3600 -> silent SSO code.
		ridOK, rAuthOK := authorizeStartRequest(t, env, url.Values{"prompt": {"none"}, "max_age": {"3600"}})
		_ = bodyOf(t, rAuthOK)
		rLoginOK := env.get(t, "/login?request_id="+url.QueryEscape(ridOK))
		_ = bodyOf(t, rLoginOK)
		mustStatus(t, rLoginOK, http.StatusSeeOther, "prompt=none silent SSO")
	})

	t.Run("id_token_hint subject mismatch does not reuse", func(t *testing.T) {
		env := newWebEnv(t)
		env.registerAndConfirm(t)
		other := env.fake.addUserDirect(store.User{Sub: "other-sub-99", EmailVerified: true})
		// Issue id_token for other user via storage directly.
		_, _ = other, env

		// Log in as wEmail, then get id_token via SSO.
		env.loginDirect(t)
		rid1, r1 := authorizeStartRequest(t, env, nil)
		_ = bodyOf(t, r1)
		rL1 := env.get(t, "/login?request_id="+url.QueryEscape(rid1))
		_ = bodyOf(t, rL1)
		cb1 := env.get(t, rL1.Header.Get("Location"))
		_ = bodyOf(t, cb1)
		u1, _ := url.Parse(cb1.Header.Get("Location"))
		_, tok1 := exchangeWebCode(t, env, u1.Query().Get("code"))
		idTok := tok1["id_token"].(string)

		// Replace browser session with a DIFFERENT user's session.
		_, err := env.fake.CreateSession(context.Background(), store.NewSession{
			TokenHash: store.HashToken("other-sess"), Sub: other.Sub,
			AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		su, _ := url.Parse(env.srv.URL)
		env.client.Jar.SetCookies(su, []*http.Cookie{newSessionCookie("other-sess", time.Now().Add(time.Hour))})

		rid2, r2 := authorizeStartRequest(t, env, url.Values{"id_token_hint": {idTok}})
		_ = bodyOf(t, r2)
		rL2 := env.get(t, "/login?request_id="+url.QueryEscape(rid2))
		body2 := bodyOf(t, rL2)
		mustStatus(t, rL2, http.StatusOK, "subject mismatch shows login form")
		if !strings.Contains(body2, `name="password"`) {
			t.Fatalf("expected login form on subject mismatch")
		}
	})
}

func TestEndSessionClearsSessionCookie(t *testing.T) {
	setupClientLogout := func(t *testing.T) (*webEnv, string, string, string) {
		t.Helper()
		env := newWebEnv(t)
		env.fake.mu.Lock()
		env.fake.clients[testClientID] = store.Client{
			ClientID:               testClientID,
			RedirectURIs:           []string{"https://app.example/cb"},
			PostLogoutRedirectURIs: []string{"https://app.example/logged-out"},
		}
		env.fake.mu.Unlock()
		env.registerAndConfirm(t)
		env.loginDirect(t)
		sessTok := sessionCookieValueFromJar(t, env)

		rid, authResp := authorizeStartRequest(t, env, nil)
		_ = bodyOf(t, authResp)
		rLogin := env.get(t, "/login?request_id="+url.QueryEscape(rid))
		_ = bodyOf(t, rLogin)
		cbResp := env.get(t, rLogin.Header.Get("Location"))
		_ = bodyOf(t, cbResp)
		cbU, _ := url.Parse(cbResp.Header.Get("Location"))
		st, tok := exchangeWebCode(t, env, cbU.Query().Get("code"))
		if st != http.StatusOK {
			t.Fatalf("token exchange: %d", st)
		}
		sessTok = sessionCookieValueFromJar(t, env)
		idTok, _ := tok["id_token"].(string)
		refTok, _ := tok["refresh_token"].(string)
		return env, sessTok, idTok, refTok
	}

	assertSessionCookieCleared := func(t *testing.T, cookies []*http.Cookie, label string) {
		t.Helper()
		for _, c := range cookies {
			if c.Name == SessionCookieName {
				if c.Value != "" || c.MaxAge >= 0 || c.Path != "/" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
					t.Fatalf("%s: session cookie not properly cleared: %+v", label, c)
				}
				return
			}
		}
		t.Fatalf("%s: Set-Cookie clearing %s missing", label, SessionCookieName)
	}

	assertNoSessionCookieClear := func(t *testing.T, cookies []*http.Cookie, label string) {
		t.Helper()
		for _, c := range cookies {
			if c.Name == SessionCookieName {
				t.Fatalf("%s: unexpected Set-Cookie for %s: %+v", label, SessionCookieName, c)
			}
		}
	}

	t.Run("GET with valid id_token_hint revokes and clears cookie", func(t *testing.T) {
		env, sessTok, idTok, refTok := setupClientLogout(t)
		q := url.Values{
			"id_token_hint":            {idTok},
			"client_id":                {testClientID},
			"post_logout_redirect_uri": {"https://app.example/logged-out"},
			"state":                    {"bye-1"},
		}
		resp := env.get(t, "/end_session?"+q.Encode())
		_ = bodyOf(t, resp)
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("end_session status = %d, want 302", resp.StatusCode)
		}
		loc := resp.Header.Get("Location")
		if !strings.HasPrefix(loc, "https://app.example/logged-out") || !strings.Contains(loc, "state=bye-1") {
			t.Fatalf("end_session Location = %q", loc)
		}
		assertSessionCookieCleared(t, resp.Cookies(), "valid id_token_hint")
		if !env.toucher.revoked[string(store.HashToken(sessTok))] {
			t.Fatalf("session token not revoked in DB")
		}
		// Refresh token also revoked by TerminateSession.
		rRef := env.postForm(t, "/oauth/token", url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {refTok}, "client_id": {testClientID},
		})
		_ = bodyOf(t, rRef)
		if rRef.StatusCode == http.StatusOK {
			t.Fatalf("refresh token still valid after end_session")
		}
		rProf := env.get(t, "/profile")
		_ = bodyOf(t, rProf)
		mustStatus(t, rProf, http.StatusSeeOther, "profile after end_session")
	})

	t.Run("GET without id_token_hint does not clear session (logout DoS protection)", func(t *testing.T) {
		env, sessTok, _, _ := setupClientLogout(t)
		req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/end_session", nil)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.AddCookie(newSessionCookie(sessTok, time.Now().Add(time.Hour)))
		resp, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("end_session get: %v", err)
		}
		_ = bodyOf(t, resp)
		assertNoSessionCookieClear(t, resp.Cookies(), "anonymous GET")
		if env.toucher.revoked[string(store.HashToken(sessTok))] {
			t.Fatalf("session was revoked on anonymous GET without id_token_hint")
		}
		rProf := env.get(t, "/profile")
		_ = bodyOf(t, rProf)
		mustStatus(t, rProf, http.StatusOK, "profile still active after anonymous GET end_session")
	})

	t.Run("POST without id_token_hint cross-site does not clear; same-origin clears", func(t *testing.T) {
		env, sessTok, _, _ := setupClientLogout(t)

		crossReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/end_session", strings.NewReader(""))
		crossReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
		crossReq.Header.Set("Origin", "https://evil.example")
		crossReq.AddCookie(newSessionCookie(sessTok, time.Now().Add(time.Hour)))
		crossResp, err := env.client.Do(crossReq)
		if err != nil {
			t.Fatalf("cross-site post: %v", err)
		}
		_ = bodyOf(t, crossResp)
		assertNoSessionCookieClear(t, crossResp.Cookies(), "cross-site POST without hint")
		if env.toucher.revoked[string(store.HashToken(sessTok))] {
			t.Fatalf("session revoked on cross-site POST without hint")
		}

		sameReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/end_session", strings.NewReader(""))
		sameReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		sameReq.Header.Set("Sec-Fetch-Site", "same-origin")
		sameReq.Header.Set("Origin", "null")
		sameReq.AddCookie(newSessionCookie(sessTok, time.Now().Add(time.Hour)))
		sameResp, err := env.client.Do(sameReq)
		if err != nil {
			t.Fatalf("same-origin post: %v", err)
		}
		_ = bodyOf(t, sameResp)
		if sameResp.StatusCode != http.StatusFound {
			t.Fatalf("same-origin post status = %d, want 302", sameResp.StatusCode)
		}
		assertSessionCookieCleared(t, sameResp.Cookies(), "same-origin POST")
		if !env.toucher.revoked[string(store.HashToken(sessTok))] {
			t.Fatalf("session not revoked on same-origin POST")
		}
	})

	t.Run("GET with invalid id_token_hint fails 400 and keeps session", func(t *testing.T) {
		env, sessTok, _, _ := setupClientLogout(t)
		resp := env.get(t, "/end_session?id_token_hint=invalid.jwt.value")
		_ = bodyOf(t, resp)
		mustStatus(t, resp, http.StatusBadRequest, "invalid id_token_hint")
		assertNoSessionCookieClear(t, resp.Cookies(), "invalid id_token_hint")
		if env.toucher.revoked[string(store.HashToken(sessTok))] {
			t.Fatalf("session revoked on invalid id_token_hint")
		}
	})
}

func TestOIDCTOTPLoginAfterRestart(t *testing.T) {
	kr, err := icrypto.NewKeyring(map[string][]byte{"k1": []byte("01234567890123456789012345678901")}, "k1")
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	fake := newFakeStore()
	fake.clients[testClientID] = store.Client{
		ClientID: testClientID, RedirectURIs: []string{"https://app.example/cb"},
	}
	hasher, err := icrypto.NewPasswordHasher(icrypto.PasswordParams{
		Memory: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32,
	}, 2)
	if err != nil {
		t.Fatalf("hasher: %v", err)
	}
	tt := &touchTrackingStore{
		fakeStore: fake, lastSeen: map[string]time.Time{}, revoked: map[string]bool{},
	}
	mailer := &captureMailer{}

	startStack := func() *webEnv {
		bcfg := broker.DefaultConfig()
		bcfg.BaseURL = "https://auth.example.com"
		bcfg.Mailer = mailer
		bcfg.Users, bcfg.Sessions, bcfg.Refresh = fake, tt, fake
		bcfg.EmailTokens, bcfg.Totp, bcfg.BackupCodes, bcfg.Federated = fake, fake, fake, tt
		bcfg.Hasher = hasher
		bcfg.Keyring = testBrokerKeyring{kr: kr}
		svc, err := broker.NewAuthService(bcfg)
		if err != nil {
			t.Fatalf("broker: %v", err)
		}
		provider, storage, err := oidc.NewProvider(context.Background(), oidc.Config{
			Issuer: "https://auth.example.com", Audience: "https://api.example.com",
			Broker: svc, Users: fake, Clients: fake, Keys: fake, Ephemeral: fake,
			Sessions: tt, Refresh: fake, Runtime: fake, Keyring: testOIDCKeyring{kr: kr},
		})
		if err != nil {
			t.Fatalf("provider: %v", err)
		}
		srv, err := New(Config{
			Broker: svc, Provider: provider, Storage: storage,
			Sessions: tt, Users: fake, SessionToucher: tt,
			BaseURL: "https://auth.example.com",
		})
		if err != nil {
			t.Fatalf("web.New: %v", err)
		}
		mux := http.NewServeMux()
		srv.Mount(mux)
		hs := httptest.NewServer(mux)
		t.Cleanup(hs.Close)
		return &webEnv{
			fake: fake, broker: svc, server: srv, srv: hs, hasher: hasher, mailer: mailer, toucher: tt,
			client: &http.Client{
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
				Jar:           newTestJar(),
			},
		}
	}

	env1 := startStack()
	env1.registerAndConfirm(t)
	user := env1.userByEmail(t)
	enr, err := env1.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
	if err != nil {
		t.Fatalf("begin totp: %v", err)
	}
	code0, _ := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if _, err := env1.broker.ConfirmTOTPEnrollment(context.Background(), user.Sub, code0); err != nil {
		t.Fatalf("confirm totp: %v", err)
	}

	rid, authResp := authorizeStartRequest(t, env1, nil)
	_ = bodyOf(t, authResp)
	if rid == "" {
		t.Fatalf("expected rid")
	}
	rStep1 := env1.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}, "request_id": {rid}})
	_ = bodyOf(t, rStep1)
	mustStatus(t, rStep1, http.StatusOK, "password step totp")

	// Restart: new oidc.Storage and web.Server over the same persistent fakeStore.
	env2 := startStack()
	code2, _ := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	rStep2 := env2.postForm(t, "/login/2fa", url.Values{"request_id": {rid}, "code": {code2}})
	_ = bodyOf(t, rStep2)
	mustStatus(t, rStep2, http.StatusSeeOther, "2fa after restart")
	loc := rStep2.Header.Get("Location")
	if !strings.HasPrefix(loc, "/authorize/callback?id="+rid) {
		t.Fatalf("2fa after restart loc = %q", loc)
	}
	cbResp := env2.get(t, loc)
	_ = bodyOf(t, cbResp)
	if cbResp.StatusCode != http.StatusFound {
		t.Fatalf("op callback after restart: %d", cbResp.StatusCode)
	}
	cbU, _ := url.Parse(cbResp.Header.Get("Location"))
	st, tok := exchangeWebCode(t, env2, cbU.Query().Get("code"))
	if st != http.StatusOK || tok["id_token"] == "" {
		t.Fatalf("exchange after restart: status=%d tok=%v", st, tok)
	}
}

func newMultiProvFedEnv(t *testing.T, up *fakeUpstream, usersOverride store.UserStore) *webEnv {
	t.Helper()
	return newWebEnvWebOpt(t, func(cfg *broker.Config) {
		cfg.Providers = map[string]broker.OAuthProvider{
			"google": {
				ClientID: "upstream-client", ClientSecret: "upstream-secret",
				RedirectURL: "https://auth.example.com/oauth/google/callback",
				AuthURL:     up.srv.URL + "/authorize", TokenURL: up.srv.URL + "/token",
				Issuer: up.srv.URL, UserInfoURL: up.srv.URL + "/userinfo",
				JWKSURL: up.srv.URL + "/jwks", Scopes: []string{"openid", "email"},
				OIDC: true, TrustEmailForLinking: true,
			},
			"github": {
				ClientID: "upstream-client", ClientSecret: "upstream-secret",
				RedirectURL: "https://auth.example.com/oauth/github/callback",
				AuthURL:     up.srv.URL + "/authorize", TokenURL: up.srv.URL + "/token",
				UserInfoURL: up.srv.URL + "/userinfo",
				Scopes:      []string{"read:user", "user:email"}, TrustEmailForLinking: true,
			},
			"telegram": {
				ClientID: "upstream-client", ClientSecret: "upstream-secret",
				RedirectURL: "https://auth.example.com/oauth/telegram/callback",
				AuthURL:     up.srv.URL + "/authorize", TokenURL: up.srv.URL + "/token",
				Issuer: up.srv.URL, JWKSURL: up.srv.URL + "/jwks",
				Scopes: []string{"openid", "profile"}, OIDC: true,
			},
		}
		if usersOverride != nil {
			cfg.Users = usersOverride
		}
	}, func(cfg *Config) {
		cfg.OAuthProviders = []string{"google", "github", "telegram"}
		if usersOverride != nil {
			cfg.Users = usersOverride
		}
	})
}

func TestAuthorizeIDPHintDispatch(t *testing.T) {
	t.Run("valid idp_hint skips login form to provider begin", func(t *testing.T) {
		up := newFakeUpstream(t)
		env := newMultiProvFedEnv(t, up, nil)

		rid, authResp := authorizeStartRequest(t, env, url.Values{"idp_hint": {"google"}})
		_ = bodyOf(t, authResp)
		if rid == "" {
			t.Fatalf("expected request_id, got %d loc=%q", authResp.StatusCode, authResp.Header.Get("Location"))
		}
		loc := authResp.Header.Get("Location")
		if !strings.Contains(loc, "idp_hint=google") {
			t.Fatalf("authorize Location = %q, want idp_hint=google", loc)
		}

		// GET /login?request_id=...&idp_hint=google redirects directly to /oauth/google/begin?request_id=...
		rLogin := env.get(t, loc)
		_ = bodyOf(t, rLogin)
		mustStatus(t, rLogin, http.StatusSeeOther, "idp_hint direct dispatch")
		wantBegin := "/oauth/google/begin?request_id=" + url.QueryEscape(rid)
		if got := rLogin.Header.Get("Location"); got != wantBegin {
			t.Fatalf("login idp_hint redirect = %q, want %q", got, wantBegin)
		}
	})

	t.Run("prompt=login with idp_hint does not get stuck on form even with session", func(t *testing.T) {
		up := newFakeUpstream(t)
		env := newMultiProvFedEnv(t, up, nil)
		env.registerAndConfirm(t)
		env.loginDirect(t)

		rid, authResp := authorizeStartRequest(t, env, url.Values{"idp_hint": {"github"}, "prompt": {"login"}})
		_ = bodyOf(t, authResp)
		rLogin := env.get(t, authResp.Header.Get("Location"))
		_ = bodyOf(t, rLogin)
		mustStatus(t, rLogin, http.StatusSeeOther, "prompt=login with idp_hint")
		if got := rLogin.Header.Get("Location"); got != "/oauth/github/begin?request_id="+url.QueryEscape(rid) {
			t.Fatalf("got %q, want github begin", got)
		}
	})

	t.Run("active session without prompt=login reuses session before idp_hint", func(t *testing.T) {
		up := newFakeUpstream(t)
		env := newMultiProvFedEnv(t, up, nil)
		env.registerAndConfirm(t)
		env.loginDirect(t)

		rid, authResp := authorizeStartRequest(t, env, url.Values{"idp_hint": {"google"}})
		_ = bodyOf(t, authResp)
		rLogin := env.get(t, authResp.Header.Get("Location"))
		_ = bodyOf(t, rLogin)
		mustStatus(t, rLogin, http.StatusSeeOther, "session reuse precedes idp_hint")
		if got := rLogin.Header.Get("Location"); !strings.HasPrefix(got, "/authorize/callback?id="+rid) {
			t.Fatalf("got %q, want /authorize/callback", got)
		}
	})

	t.Run("unknown idp_hint is ignored", func(t *testing.T) {
		up := newFakeUpstream(t)
		env := newMultiProvFedEnv(t, up, nil)

		rid, authResp := authorizeStartRequest(t, env, url.Values{"idp_hint": {"evil-provider"}})
		_ = bodyOf(t, authResp)
		loc := authResp.Header.Get("Location")
		if strings.Contains(loc, "idp_hint") {
			t.Fatalf("unknown idp_hint leaked into Location %q", loc)
		}
		rLogin := env.get(t, "/login?request_id="+url.QueryEscape(rid)+"&idp_hint=evil-provider")
		body := bodyOf(t, rLogin)
		mustStatus(t, rLogin, http.StatusOK, "unknown idp_hint renders login form")
		if !strings.Contains(body, `name="password"`) {
			t.Fatalf("expected login form")
		}
	})

	t.Run("prompt=none never interactively redirects to provider", func(t *testing.T) {
		up := newFakeUpstream(t)
		env := newMultiProvFedEnv(t, up, nil)
		env.registerAndConfirm(t)
		user := env.userByEmail(t)
		_, err := env.fake.CreateSession(context.Background(), store.NewSession{
			TokenHash: store.HashToken("old-sess"), Sub: user.Sub,
			AuthTime: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("session: %v", err)
		}
		u, _ := url.Parse(env.srv.URL)
		env.client.Jar.SetCookies(u, []*http.Cookie{newSessionCookie("old-sess", time.Now().Add(time.Hour))})

		_, authResp := authorizeStartRequest(t, env, url.Values{"idp_hint": {"google"}, "prompt": {"none"}, "max_age": {"60"}})
		_ = bodyOf(t, authResp)
		rLogin := env.get(t, authResp.Header.Get("Location"))
		_ = bodyOf(t, rLogin)
		if rLogin.StatusCode != http.StatusFound || !strings.Contains(rLogin.Header.Get("Location"), "error=login_required") {
			t.Fatalf("prompt=none + idp_hint: status=%d loc=%q", rLogin.StatusCode, rLogin.Header.Get("Location"))
		}
	})
}

type federatedListingStore struct {
	*fakeStore
}

func (f *federatedListingStore) FederatedIdentitiesByUser(_ context.Context, userID int64) ([]store.FederatedIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.FederatedIdentity
	for k, uid := range f.fedLinks {
		if uid != userID {
			continue
		}
		prov, sub, ok := strings.Cut(k, ":")
		if !ok {
			continue
		}
		out = append(out, store.FederatedIdentity{Provider: prov, Subject: sub})
	}
	return out, nil
}

func TestProfileOAuthSelfServiceLink(t *testing.T) {
	t.Run("unverified user cannot link and profile hides link forms", func(t *testing.T) {
		up := newFakeUpstream(t)
		env := newMultiProvFedEnv(t, up, nil)
		env.server.cfg.cfg.Users = &federatedListingStore{fakeStore: env.fake}
		// Register without confirming email, then create session directly.
		rReg := env.postForm(t, "/register", url.Values{"email": {wEmail}, "password": {wPassword}, "password2": {wPassword}})
		_ = bodyOf(t, rReg)
		u := env.userByEmail(t)
		_, err := env.fake.CreateSession(context.Background(), store.NewSession{
			TokenHash: store.HashToken("unverified-sess"), Sub: u.Sub,
			AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("session: %v", err)
		}
		su, _ := url.Parse(env.srv.URL)
		env.client.Jar.SetCookies(su, []*http.Cookie{newSessionCookie("unverified-sess", time.Now().Add(time.Hour))})

		rProf := env.get(t, "/profile")
		bodyProf := bodyOf(t, rProf)
		mustStatus(t, rProf, http.StatusOK, "unverified profile")
		if strings.Contains(bodyProf, "/profile/oauth/") {
			t.Fatalf("unverified profile should not show link buttons")
		}
		if !strings.Contains(bodyProf, "Подтвердите email") {
			t.Fatalf("unverified profile missing email verification hint")
		}

		rLink := env.postForm(t, "/profile/oauth/telegram/link", url.Values{})
		bodyLink := bodyOf(t, rLink)
		mustStatus(t, rLink, http.StatusForbidden, "unverified link denied")
		if !strings.Contains(bodyLink, "подтверждения email") {
			t.Fatalf("unexpected link denied body: %s", bodyLink)
		}
	})

	t.Run("verified user links telegram without email and sees it on profile", func(t *testing.T) {
		up := newFakeUpstream(t)
		up.mu.Lock()
		up.subject = "tg-user-777"
		up.email = ""
		up.emailVerified = false
		up.mu.Unlock()

		var env *webEnv
		env = newWebEnvWebOpt(t, func(cfg *broker.Config) {
			cfg.Providers = map[string]broker.OAuthProvider{
				"google": {
					ClientID: "upstream-client", ClientSecret: "upstream-secret",
					RedirectURL: "https://auth.example.com/oauth/google/callback",
					AuthURL:     up.srv.URL + "/authorize", TokenURL: up.srv.URL + "/token",
					Issuer: up.srv.URL, UserInfoURL: up.srv.URL + "/userinfo",
					JWKSURL: up.srv.URL + "/jwks", Scopes: []string{"openid", "email"},
					OIDC: true, TrustEmailForLinking: true,
				},
				"telegram": {
					ClientID: "upstream-client", ClientSecret: "upstream-secret",
					RedirectURL: "https://auth.example.com/oauth/telegram/callback",
					AuthURL:     up.srv.URL + "/authorize", TokenURL: up.srv.URL + "/token",
					Issuer: up.srv.URL, JWKSURL: up.srv.URL + "/jwks",
					Scopes: []string{"openid", "profile"}, OIDC: true,
				},
			}
		}, func(cfg *Config) {
			cfg.OAuthProviders = []string{"google", "telegram"}
		})
		// Wrap Users with FederatedIdentityLister sharing the exact same fakeStore.
		env.server.cfg.cfg.Users = &federatedListingStore{fakeStore: env.fake}

		// Unlinked Telegram login fails with helpful message.
		authLogin := beginFedProvider(t, env, "telegram")
		up.setNonceFromAuthURL(t, authLogin)
		rUnlinked := env.get(t, "/oauth/telegram/callback?code=good-code&state="+url.QueryEscape(stateFromAuthURL(t, authLogin)))
		bodyUnlinked := bodyOf(t, rUnlinked)
		mustStatus(t, rUnlinked, http.StatusForbidden, "unlinked telegram login")
		if !strings.Contains(bodyUnlinked, "Аккаунт Telegram не привязан") {
			t.Fatalf("missing helpful telegram message: %s", bodyUnlinked)
		}

		// Register, confirm email, log in, and link Telegram via POST /profile/oauth/telegram/link.
		env.registerAndConfirm(t)
		env.loginDirect(t)

		rBegin := env.postForm(t, "/profile/oauth/telegram/link", url.Values{})
		_ = bodyOf(t, rBegin)
		mustStatus(t, rBegin, http.StatusSeeOther, "profile link begin")
		authURL := rBegin.Header.Get("Location")
		up.setNonceFromAuthURL(t, authURL)

		hasMarker := false
		for _, c := range rBegin.Cookies() {
			if c.Name == oauthLinkMarkerCookieName && c.Value == "1" && c.Path == "/oauth" && c.Secure && c.HttpOnly {
				hasMarker = true
			}
		}
		if !hasMarker {
			t.Fatalf("missing %s marker cookie on link begin", oauthLinkMarkerCookieName)
		}

		rCB := env.get(t, "/oauth/telegram/callback?code=good-code&state="+url.QueryEscape(stateFromAuthURL(t, authURL)))
		_ = bodyOf(t, rCB)
		mustStatus(t, rCB, http.StatusSeeOther, "profile link callback")
		if loc := rCB.Header.Get("Location"); loc != "/profile?linked=telegram" {
			t.Fatalf("link callback loc = %q, want /profile?linked=telegram", loc)
		}
		assertOAuthStateCookieCleared(t, rCB.Cookies(), "link callback")
		markerCleared := false
		for _, c := range rCB.Cookies() {
			if c.Name == oauthLinkMarkerCookieName && c.MaxAge < 0 && c.Path == "/oauth" && c.Secure && c.HttpOnly {
				markerCleared = true
			}
		}
		if !markerCleared {
			t.Fatalf("link marker cookie not cleared on callback")
		}

		rProf := env.get(t, "/profile?linked=telegram")
		bodyProf := bodyOf(t, rProf)
		mustStatus(t, rProf, http.StatusOK, "profile after telegram link")
		if !strings.Contains(bodyProf, "Способ входа Telegram привязан.") {
			t.Fatalf("profile missing linked flash: %s", bodyProf)
		}
		if !strings.Contains(bodyProf, "Привязан") || !strings.Contains(bodyProf, "Telegram") {
			t.Fatalf("profile missing linked Telegram item: %s", bodyProf)
		}
		if strings.Contains(bodyProf, "/profile/oauth/telegram/link") {
			t.Fatalf("already-linked telegram should not still offer link button")
		}
		if !strings.Contains(bodyProf, "/profile/oauth/google/link") {
			t.Fatalf("unlinked google should still offer link button")
		}

		// Conflict: another user cannot link the same Telegram account (409).
		other := env.fake.addUserDirect(store.User{Sub: "other-verified-sub", EmailVerified: true})
		_, err := env.fake.CreateSession(context.Background(), store.NewSession{
			TokenHash: store.HashToken("other-verified-sess"), Sub: other.Sub,
			AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("other session: %v", err)
		}
		su, _ := url.Parse(env.srv.URL)
		env.client.Jar.SetCookies(su, []*http.Cookie{newSessionCookie("other-verified-sess", time.Now().Add(time.Hour))})

		rBegin2 := env.postForm(t, "/profile/oauth/telegram/link", url.Values{})
		_ = bodyOf(t, rBegin2)
		mustStatus(t, rBegin2, http.StatusSeeOther, "other link begin")
		up.setNonceFromAuthURL(t, rBegin2.Header.Get("Location"))
		rConflict := env.get(t, "/oauth/telegram/callback?code=good-code&state="+url.QueryEscape(stateFromAuthURL(t, rBegin2.Header.Get("Location"))))
		bodyConflict := bodyOf(t, rConflict)
		mustStatus(t, rConflict, http.StatusConflict, "link conflict")
		if !strings.Contains(bodyConflict, "уже привязан к другому пользователю") {
			t.Fatalf("missing conflict message: %s", bodyConflict)
		}
	})

	t.Run("link callback without session fails 403 and clears cookies", func(t *testing.T) {
		up := newFakeUpstream(t)
		env := newMultiProvFedEnv(t, up, nil)
		req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/oauth/telegram/callback?code=c&state=s", nil)
		req.AddCookie(broker.NewOAuthStateCookie("val", time.Minute))
		req.AddCookie(&http.Cookie{Name: oauthLinkMarkerCookieName, Value: "1"})
		resp, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("callback: %v", err)
		}
		_ = bodyOf(t, resp)
		mustStatus(t, resp, http.StatusForbidden, "link without session")
		assertOAuthStateCookieCleared(t, resp.Cookies(), "link without session")
	})
}

func beginFedProvider(t *testing.T, e *webEnv, provider string) string {
	t.Helper()
	resp := e.get(t, "/oauth/"+provider+"/begin")
	_ = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "begin "+provider)
	return resp.Header.Get("Location")
}

func TestLoginUIProvidersAndStrictCSP(t *testing.T) {
	up := newFakeUpstream(t)
	env := newMultiProvFedEnv(t, up, nil)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	// Logout to check login page cleanly, then re-login for profile.
	rOut := env.postForm(t, "/logout", url.Values{})
	_ = bodyOf(t, rOut)

	rLogin := env.get(t, "/login")
	loginBody := bodyOf(t, rLogin)
	mustStatus(t, rLogin, http.StatusOK, "login ui")
	if csp := rLogin.Header.Get("Content-Security-Policy"); csp != contentSecurityPolicy {
		t.Fatalf("login CSP = %q, want %q", csp, contentSecurityPolicy)
	}
	for _, want := range []string{
		`class="btn google"`, `Войти через Google`, `/oauth/google/begin`,
		`class="btn github"`, `Войти через GitHub`, `/oauth/github/begin`,
		`class="btn telegram"`, `Войти через Telegram`, `/oauth/telegram/begin`,
		`<div class="sep"><span>или</span></div>`, `<svg `,
	} {
		if !strings.Contains(loginBody, want) {
			t.Fatalf("login HTML missing %q", want)
		}
	}
	for _, forbidden := range []string{"<script", "style=", "http://", "https://"} {
		if strings.Contains(strings.ToLower(loginBody), forbidden) {
			t.Fatalf("login HTML contains forbidden %q", forbidden)
		}
	}

	env.loginDirect(t)
	rProf := env.get(t, "/profile")
	profBody := bodyOf(t, rProf)
	mustStatus(t, rProf, http.StatusOK, "profile ui")
	if csp := rProf.Header.Get("Content-Security-Policy"); csp != contentSecurityPolicy {
		t.Fatalf("profile CSP = %q, want %q", csp, contentSecurityPolicy)
	}
	if cc := rProf.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("profile Cache-Control = %q, want no-store", cc)
	}
	for _, forbidden := range []string{"<script", "style="} {
		if strings.Contains(strings.ToLower(profBody), forbidden) {
			t.Fatalf("profile HTML contains forbidden %q", forbidden)
		}
	}

	rCSS := env.get(t, "/assets/style.css")
	css := bodyOf(t, rCSS)
	mustStatus(t, rCSS, http.StatusOK, "style.css")
	for _, want := range []string{".btn.google", ".btn.github", ".btn.telegram", "prefers-color-scheme: dark", ".linked-list", ".sep"} {
		if !strings.Contains(css, want) {
			t.Fatalf("style.css missing %q", want)
		}
	}
	if strings.Contains(css, "http://") || strings.Contains(css, "https://") {
		t.Fatalf("style.css must not reference external URLs")
	}
}

func TestCSPAllowsCrossOriginRedirectsAfterFormPost(t *testing.T) {
	assertCSPNoFormAction := func(t *testing.T, resp *http.Response, label string) {
		t.Helper()
		csp := resp.Header.Get("Content-Security-Policy")
		if csp != contentSecurityPolicy {
			t.Fatalf("%s CSP = %q, want %q", label, csp, contentSecurityPolicy)
		}
		if strings.Contains(csp, "form-action") {
			t.Fatalf("%s CSP %q must not emit form-action", label, csp)
		}
	}

	t.Run("OIDC POST /login redirect chain to cross-origin RP", func(t *testing.T) {
		env := newWebEnv(t)
		env.registerAndConfirm(t)
		rid, authResp := authorizeStartRequest(t, env, nil)
		_ = bodyOf(t, authResp)

		rLoginForm := env.get(t, "/login?request_id="+url.QueryEscape(rid))
		_ = bodyOf(t, rLoginForm)
		mustStatus(t, rLoginForm, http.StatusOK, "GET /login?request_id=...")
		assertCSPNoFormAction(t, rLoginForm, "GET /login?request_id=...")

		rLogin := env.postForm(t, "/login", url.Values{
			"email":      {wEmail},
			"password":   {wPassword},
			"request_id": {rid},
		})
		_ = bodyOf(t, rLogin)
		mustStatus(t, rLogin, http.StatusSeeOther, "POST /login")
		assertCSPNoFormAction(t, rLogin, "POST /login")

		cbLoc := rLogin.Header.Get("Location")
		if !strings.HasPrefix(cbLoc, "/authorize/callback") {
			t.Fatalf("login redirect = %q, want /authorize/callback...", cbLoc)
		}
		rCB := env.get(t, cbLoc)
		_ = bodyOf(t, rCB)
		if rCB.StatusCode != http.StatusFound && rCB.StatusCode != http.StatusSeeOther {
			t.Fatalf("/authorize/callback status = %d, want 302/303", rCB.StatusCode)
		}
		if cbCSP := rCB.Header.Get("Content-Security-Policy"); strings.Contains(cbCSP, "form-action") {
			t.Fatalf("/authorize/callback CSP %q must not emit form-action", cbCSP)
		}
		if !strings.HasPrefix(rCB.Header.Get("Location"), "https://app.example/cb") {
			t.Fatalf("/authorize/callback location = %q, want cross-origin RP redirect", rCB.Header.Get("Location"))
		}

		// Cross-site POST still rejected by http.CrossOriginProtection even without CSP form-action.
		req, err := http.NewRequest(http.MethodPost, env.srv.URL+"/login", strings.NewReader("email=a&password=b"))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		csrfResp, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("cross-site POST: %v", err)
		}
		_ = bodyOf(t, csrfResp)
		mustStatus(t, csrfResp, http.StatusForbidden, "cross-site POST rejected")
	})

	t.Run("profile OAuth link POST redirects cross-origin to IdP", func(t *testing.T) {
		up := newFakeUpstream(t)
		env := newMultiProvFedEnv(t, up, nil)
		env.registerAndConfirm(t)
		env.loginDirect(t)

		rProf := env.get(t, "/profile")
		_ = bodyOf(t, rProf)
		mustStatus(t, rProf, http.StatusOK, "GET /profile")
		assertCSPNoFormAction(t, rProf, "GET /profile")

		rLink := env.postForm(t, "/profile/oauth/telegram/link", url.Values{})
		_ = bodyOf(t, rLink)
		mustStatus(t, rLink, http.StatusSeeOther, "POST /profile/oauth/telegram/link")
		assertCSPNoFormAction(t, rLink, "POST /profile/oauth/telegram/link")
		if !strings.HasPrefix(rLink.Header.Get("Location"), up.srv.URL) {
			t.Fatalf("link redirect = %q, want cross-origin upstream %s", rLink.Header.Get("Location"), up.srv.URL)
		}
	})
}

func jwtPayloadClaims(t *testing.T, jwt string) map[string]any {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid jwt parts=%d", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode jwt payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("unmarshal jwt payload: %v", err)
	}
	return claims
}

func TestStaleTOTPChallengeCookieDoesNotBreakOrHijackOIDC2FA(t *testing.T) {
	enrollUserTOTP := func(t *testing.T, env *webEnv) string {
		t.Helper()
		env.registerAndConfirm(t)
		user := env.userByEmail(t)
		enr, err := env.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
		if err != nil {
			t.Fatalf("begin totp: %v", err)
		}
		code0, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
		if err != nil {
			t.Fatalf("code0: %v", err)
		}
		if _, err := env.broker.ConfirmTOTPEnrollment(context.Background(), user.Sub, code0); err != nil {
			t.Fatalf("confirm totp: %v", err)
		}
		return enr.Secret
	}

	t.Run("stale federated challenge from REQ0 does not break password OIDC 2FA for REQ1", func(t *testing.T) {
		up := newFakeUpstream(t)
		up.mu.Lock()
		up.email = wEmail
		up.mu.Unlock()
		env := newFedEnv(t, up)
		secret := enrollUserTOTP(t, env)

		// 1) Abandoned federated OIDC flow for REQ0 leaves goauth-totp-challenge in browser jar.
		req0 := pendingRequestID(t, env)
		authURL := beginFed(t, env, req0)
		up.setNonceFromAuthURL(t, authURL)
		rFed := callbackFed(t, env, stateFromAuthURL(t, authURL))
		_ = bodyOf(t, rFed)
		mustStatus(t, rFed, http.StatusOK, "federated REQ0 totp challenge")

		// 2) Start new password OIDC flow for REQ1 -> POST /login must clear stale challenge cookie.
		req1 := pendingRequestID(t, env)
		rPass := env.postForm(t, "/login", url.Values{
			"request_id": {req1}, "email": {wEmail}, "password": {wPassword},
		})
		_ = bodyOf(t, rPass)
		mustStatus(t, rPass, http.StatusOK, "password REQ1 totp challenge")

		cleared := false
		for _, c := range rPass.Cookies() {
			if c.Name == totpChallengeCookieName && c.Value == "" && c.MaxAge < 0 && c.Path == "/login" && c.Secure && c.HttpOnly {
				cleared = true
			}
		}
		if !cleared {
			t.Fatalf("POST /login password-OIDC TOTP did not clear stale %s cookie: %v", totpChallengeCookieName, rPass.Cookies())
		}

		// 3) Submit 2FA for REQ1 -> completes via Storage.TOTPLogin (not hijacked/broken by REQ0 cookie).
		code1, err := totp.CodeAt(secret, totp.Timestep(time.Now())+1)
		if err != nil {
			t.Fatalf("code1: %v", err)
		}
		r2FA := env.postForm(t, "/login/2fa", url.Values{"request_id": {req1}, "code": {code1}})
		_ = bodyOf(t, r2FA)
		mustStatus(t, r2FA, http.StatusSeeOther, "password OIDC 2FA for REQ1")
		loc := r2FA.Header.Get("Location")
		if !strings.HasPrefix(loc, "/authorize/callback?id="+req1) {
			t.Fatalf("Location = %q, want /authorize/callback?id=%s", loc, req1)
		}
	})

	t.Run("stale direct-login challenge cannot complete OIDC 2FA for REQ1", func(t *testing.T) {
		env := newWebEnv(t)
		secret := enrollUserTOTP(t, env)

		// 1) Direct login starts 2FA challenge (p.requestID == "") and sets goauth-totp-challenge.
		rDirect := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
		_ = bodyOf(t, rDirect)
		mustStatus(t, rDirect, http.StatusOK, "direct login totp challenge")

		// 2) Create pending OIDC REQ1 and try to complete it directly using the stale direct-login cookie.
		req1 := pendingRequestID(t, env)
		code1, err := totp.CodeAt(secret, totp.Timestep(time.Now())+1)
		if err != nil {
			t.Fatalf("code1: %v", err)
		}
		rHijack := env.postForm(t, "/login/2fa", url.Values{"request_id": {req1}, "code": {code1}})
		_ = bodyOf(t, rHijack)
		mustStatus(t, rHijack, http.StatusUnauthorized, "direct challenge rejected for OIDC REQ1")
		if env.fake.sessionCount() != 0 {
			t.Fatalf("rejected direct challenge must not create session, got %d", env.fake.sessionCount())
		}

		// 3) Direct-login challenge was not burned and still completes direct /login/2fa (no request_id).
		rCompleteDirect := env.postForm(t, "/login/2fa", url.Values{"code": {code1}})
		_ = bodyOf(t, rCompleteDirect)
		mustStatus(t, rCompleteDirect, http.StatusSeeOther, "direct 2fa still succeeds")
		if loc := rCompleteDirect.Header.Get("Location"); loc != "/profile" {
			t.Fatalf("direct 2fa loc = %q, want /profile", loc)
		}
	})
}

func TestOAuthEmailRequiredFlashByProvider(t *testing.T) {
	for _, tc := range []struct {
		provider   string
		wantSubstr string
		forbid     string
	}{
		{
			provider:   "telegram",
			wantSubstr: "Аккаунт Telegram не привязан. Войдите по email или через Google/GitHub и привяжите Telegram в профиле.",
		},
		{
			provider:   "github",
			wantSubstr: "Аккаунт GitHub не вернул подтверждённый email и не привязан. Войдите по email или через другого провайдера и привяжите GitHub в профиле.",
			forbid:     "Telegram",
		},
		{
			provider:   "yandex",
			wantSubstr: "Аккаунт yandex не вернул подтверждённый email и не привязан. Войдите по email или через другого провайдера и привяжите yandex в профиле.",
			forbid:     "Telegram",
		},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			sb := &stubOAuthCallbackBroker{
				handleCallback: func(context.Context, string, string, string, string) (broker.LoginResult, error) {
					return broker.LoginResult{}, broker.ErrOAuthEmailRequired
				},
			}
			env := newWebEnvWebOpt(t, nil, func(cfg *Config) { cfg.Broker = sb })
			resp := env.get(t, "/oauth/"+tc.provider+"/callback?code=c&state=s")
			body := bodyOf(t, resp)
			mustStatus(t, resp, http.StatusForbidden, tc.provider+" email required")
			if !strings.Contains(body, tc.wantSubstr) {
				t.Fatalf("body missing %q:\n%s", tc.wantSubstr, body)
			}
			if tc.forbid != "" && strings.Contains(body, tc.forbid) {
				t.Fatalf("body unexpectedly contains %q:\n%s", tc.forbid, body)
			}
		})
	}
}

func TestDataDeletionPage(t *testing.T) {
	env := newWebEnv(t)

	resp := env.get(t, "/data-deletion")
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "dataDeletionPage")
	for _, want := range []string{"Удаление данных пользователей", "privacy&#64;auth.example.com", "Facebook", "https://dieza.net/privacy-policy/"} {
		if !strings.Contains(body, want) {
			t.Fatalf("dataDeletionPage missing %q", want)
		}
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("dataDeletionPage CSP = %q", csp)
	}
	if xfo := resp.Header.Get("X-Frame-Options"); xfo != "DENY" {
		t.Fatalf("dataDeletionPage X-Frame-Options = %q", xfo)
	}
}

// Один провайдер: /login?request_id=... редиректит сразу на его begin
// (страницы выбора нет); прямой /login без request_id остаётся страницей,
// а с двумя провайдерами страница выбора сохраняется.
func TestLoginSingleProviderAutoRedirects(t *testing.T) {
	up := newFakeUpstream(t)
	env := newMultiProvFedEnv(t, up, nil)
	env.server.cfg.cfg.OAuthProviders = []string{"google"}

	rid, resp := authorizeStartRequest(t, env, nil)
	_ = bodyOf(t, resp)
	if rid == "" {
		t.Fatalf("expected request_id, got loc=%q", resp.Header.Get("Location"))
	}
	rLogin := env.get(t, "/login?request_id="+url.QueryEscape(rid))
	_ = bodyOf(t, rLogin)
	mustStatus(t, rLogin, http.StatusSeeOther, "single provider auto redirect")
	if got, want := rLogin.Header.Get("Location"), "/oauth/google/begin?request_id="+url.QueryEscape(rid); got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}

	// Прямой заход на /login (без request_id) по-прежнему рисует страницу.
	rDirect := env.get(t, "/login")
	_ = bodyOf(t, rDirect)
	mustStatus(t, rDirect, http.StatusOK, "direct /login renders")

	// С двумя провайдерами страница выбора сохраняется.
	env.server.cfg.cfg.OAuthProviders = []string{"google", "github"}
	rid2, resp2 := authorizeStartRequest(t, env, nil)
	_ = bodyOf(t, resp2)
	rLogin2 := env.get(t, "/login?request_id="+url.QueryEscape(rid2))
	_ = bodyOf(t, rLogin2)
	mustStatus(t, rLogin2, http.StatusOK, "two providers render choice page")
}

// PASSWORD_AUTH_DISABLED: регистрация/сброс/смена пароля закрыты (404),
// парольный вход остаётся только у email из allowlist.
func TestPasswordAuthDisabledAllowlist(t *testing.T) {
	env := newWebEnvWebOpt(t, nil, func(c *Config) {
		c.PasswordAuthDisabled = true
		c.PasswordLoginEmails = map[string]bool{wEmail: true}
	})
	// Аккаунт создаём напрямую через брокер (регистрация по HTTP закрыта).
	if err := env.broker.Register(context.Background(), wEmail, wPassword); err != nil {
		t.Fatalf("register via broker: %v", err)
	}
	if err := env.fake.SetEmailVerified(context.Background(), env.userByEmail(t).ID); err != nil {
		t.Fatalf("verify: %v", err)
	}

	for _, path := range []string{"/register", "/password-reset", "/password-reset/confirm?token=x", "/confirm-email?token=x"} {
		resp := env.get(t, path)
		bodyOf(t, resp)
		mustStatus(t, resp, http.StatusNotFound, "GET "+path)
	}
	for _, path := range []string{"/register", "/password-reset", "/password-reset/confirm"} {
		resp := env.postForm(t, path, url.Values{"email": {"new@example.com"}, "password": {wPassword}})
		bodyOf(t, resp)
		mustStatus(t, resp, http.StatusNotFound, "POST "+path)
	}

	// Не из allowlist: пароль верный, но вход закрыт тем же ответом, что и неверный пароль.
	other := "other@example.com"
	resp := env.postForm(t, "/login", url.Values{"email": {other}, "password": {wPassword}})
	body := bodyOf(t, resp)
	if resp.StatusCode == http.StatusSeeOther || !strings.Contains(body, "Неверный email или пароль") {
		t.Fatalf("non-allowlisted login: status=%d", resp.StatusCode)
	}

	// Из allowlist (с разным регистром): вход работает.
	resp = env.postForm(t, "/login", url.Values{"email": {strings.ToUpper(wEmail)}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "allowlisted login")

	// Страница входа: форма есть, ссылок на регистрацию/сброс нет.
	resp = env.get(t, "/login")
	body = bodyOf(t, resp)
	if !strings.Contains(body, `name="password"`) || strings.Contains(body, "/register") || strings.Contains(body, "/password-reset") {
		t.Fatalf("login page must keep password form and hide register/reset links")
	}
}
func TestSignupPageOAuthOnlyGoogle(t *testing.T) {
	env := newWebEnvWebOpt(t, nil, func(c *Config) {
		c.PasswordAuthDisabled = true
		c.OAuthProviders = []string{"google", "github", "telegram", "facebook"}
	})

	// Регистрация — только Google, без парольной формы.
	resp := env.get(t, "/register")
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "register oauth page")
	if !strings.Contains(body, "Зарегистрироваться через Google") || !strings.Contains(body, `href="/oauth/google/begin"`) {
		t.Fatalf("register page must offer Google signup only")
	}
	for _, unwanted := range []string{"через GitHub", "через Telegram", "через Facebook", `name="password"`} {
		if strings.Contains(body, unwanted) {
			t.Fatalf("register page must not contain %q", unwanted)
		}
	}
	if !strings.Contains(body, `href="/login"`) {
		t.Fatalf("register page must link back to /login")
	}

	// Вход — все провайдеры и ссылка на регистрацию.
	resp = env.get(t, "/login")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "login page")
	for _, want := range []string{"Войти через Google", "Войти через GitHub", "Войти через Telegram", "Войти через Facebook", `href="/register"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("login page missing %q", want)
		}
	}
}
func TestPasswordAuthDisabledNoAllowlistHidesForm(t *testing.T) {
	env := newWebEnvWebOpt(t, nil, func(c *Config) { c.PasswordAuthDisabled = true })
	resp := env.get(t, "/login")
	body := bodyOf(t, resp)
	if strings.Contains(body, `name="password"`) {
		t.Fatal("password form must be hidden when nobody is allowlisted")
	}
}
func TestAppleCallbackPostAllowedCrossSite(t *testing.T) {
	env := newWebEnv(t)
	post := func(path, origin, sfs string) (*http.Response, string) {
		req, err := http.NewRequest(http.MethodPost, env.srv.URL+path, strings.NewReader("state=x&code=y"))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if sfs != "" {
			req.Header.Set("Sec-Fetch-Site", sfs)
		}
		resp, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("post %s: %v", path, err)
		}
		return resp, bodyOf(t, resp)
	}

	// Apple form_post: кросс-сайтовый POST с Origin appleid.apple.com не должен
	// резаться cross-origin middleware (защита — state-cookie в oauthCallback).
	_, body := post("/oauth/apple/callback", "https://appleid.apple.com", "cross-site")
	if strings.Contains(body, "cross-origin request rejected") {
		t.Fatalf("apple form_post callback rejected by cross-origin protection")
	}

	// Остальные кросс-сайтовые POST по-прежнему отклоняются.
	_, body = post("/oauth/google/callback", "https://evil.example", "cross-site")
	if !strings.Contains(body, "cross-origin request rejected") {
		t.Fatalf("cross-site POST to non-apple callback must be rejected, got: %.200s", body)
	}
	_, body = post("/login", "https://evil.example", "cross-site")
	if !strings.Contains(body, "cross-origin request rejected") {
		t.Fatalf("cross-site POST to /login must be rejected, got: %.200s", body)
	}
}
