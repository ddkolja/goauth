// E2E-тест: реальный стек (postgres store + broker + zitadel OP + web
// handlers) на одноразовой БД goauth_test_web через HTTP: регистрация +
// подтверждение email -> логин -> /authorize с PKCE S256 -> код ->
// /oauth/token -> refresh -> userinfo -> logout.
// Запуск: GOAUTH_E2E_DATABASE_URL=... go test -tags e2e -count=1 ./cmd/...
// Без переменной при теге — обязательное падение (t.Fatal, не skip).
//go:build e2e

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/mastererik/goauth/broker"
	icrypto "github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/oidc"
	"github.com/mastererik/goauth/store/postgres"
	"github.com/mastererik/goauth/web"
)

const (
	e2eClientID   = "e2e-client"
	e2eRedirect   = "https://app.example/cb"
	e2ePostLogout = "https://app.example/signed-out"
	e2eScopes     = "openid profile email offline_access"
	e2ePassword   = "e2e-Passw0rd!x"
	schemaPath    = "../../db/schema.sql"
)

// captureMailer — Mailer без SMTP: письма складываются в слайс.
type captureMailer struct{ mu chan string }

func newCaptureMailer() *captureMailer { return &captureMailer{mu: make(chan string, 16)} }

func (m *captureMailer) SendEmailConfirmation(_ context.Context, _ string, link string) error {
	m.mu <- link
	return nil
}

func (m *captureMailer) SendPasswordReset(_ context.Context, _ string, _ string) error { return nil }

var db *postgres.DB
var setupPool *pgxpool.Pool

func TestMain(m *testing.M) {
	dsn := os.Getenv("GOAUTH_E2E_DATABASE_URL")
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "GOAUTH_E2E_DATABASE_URL обязателен для -tags e2e")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var err error
	db, err = postgres.Open(ctx, dsn, postgres.PoolConfig{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "open: %v\n", err)
		os.Exit(1)
	}
	if err := setupSchema(dsn); err != nil {
		fmt.Fprintf(os.Stderr, "schema: %v\n", err)
		_ = db.Close()
		os.Exit(1)
	}
	code := m.Run()
	_ = db.Close()
	setupPool.Close()
	os.Exit(code)
}

// setupSchema: одноразовая тестовая БД — схема auth пересоздаётся с нуля,
// регистрируется OIDC-клиент (вставка клиентов в store-интерфейсе нет).
func setupSchema(dsn string) error {
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		return fmt.Errorf("setup pool: %w", err)
	}
	setupPool = pool
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := pool.Exec(ctx, `DROP SCHEMA IF EXISTS auth CASCADE`); err != nil {
		return fmt.Errorf("drop schema: %w", err)
	}
	sqlBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	if _, err := pool.Exec(ctx, string(sqlBytes)); err != nil {
		return fmt.Errorf("exec schema: %w", err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO auth.clients (client_id, redirect_uris, post_logout_redirect_uris)
		VALUES ($1, $2, $3)`,
		e2eClientID, []string{e2eRedirect}, []string{e2ePostLogout})
	if err != nil {
		return fmt.Errorf("insert client: %w", err)
	}
	return nil
}

// e2eEnv — окружение: реальный web-сервер (web.New + Mount) поверх
// реального postgres-store на эфемерном порту.
type e2eEnv struct {
	srvURL   string
	srv      *http.Server // для рестарт-сценария: shutdown первого стека
	client   *http.Client
	mailer   *captureMailer
	cookies  map[string]string
	issuer   string
	verifier string
	code     string
	endp     map[string]string
}

func newE2EEnv(t *testing.T, providerFactory ...func(baseURL string) map[string]broker.OAuthProvider) *e2eEnv {
	t.Helper()
	var factory func(baseURL string) map[string]broker.OAuthProvider
	if len(providerFactory) > 0 {
		factory = providerFactory[0]
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", e2eTLSConfig(t))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return buildE2EEnv(t, ln, "https://"+ln.Addr().String(), factory)
}

// buildE2EEnv — стек broker+oidc+web на готовом TLS-listener. Рестарт-
// сценарий (T-B8) вызывает её повторно на ТОМ ЖЕ listener и той же БД:
// issuer/эндпоинты совпадают, состояние — только в БД (эквивалент
// рестарта процесса для персистентного pending auth-request).
func buildE2EEnv(t *testing.T, ln net.Listener, baseURL string, providerFactory func(baseURL string) map[string]broker.OAuthProvider) *e2eEnv {
	t.Helper()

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

	mailer := newCaptureMailer()
	bcfg := broker.DefaultConfig()

	bcfg.BaseURL = baseURL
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
	// Провайдеры федеративного входа (передаются из SSO-теста; redirect_uri
	// строится от фактического baseURL тестового стенда).
	if providerFactory != nil {
		bcfg.Providers = providerFactory(baseURL)
	}
	svc, err := broker.NewAuthService(bcfg)
	if err != nil {
		t.Fatalf("broker: %v", err)
	}
	provider, storage, err := oidc.NewProvider(context.Background(), oidc.Config{
		Issuer:    baseURL,
		LoginURL:  "/login",
		Broker:    svc,
		Users:     db,
		Clients:   db,
		Keys:      db,
		Ephemeral: db,
		Sessions:  db,
		Refresh:   db,
		Runtime:   db,
		Keyring:   oidcKeyringAdapter{kr: kr},
	})
	if err != nil {
		t.Fatalf("oidc provider: %v", err)
	}
	server, err := web.New(web.Config{
		Broker: svc, Provider: provider, Storage: storage,
		Sessions: db, Users: db, SessionToucher: db,
		BaseURL:            baseURL,
		LoginRatePerMinute: 120,
		LoginRateBurst:     100,
	})
	if err != nil {
		t.Fatalf("web server: %v", err)
	}
	mux := http.NewServeMux()
	server.Mount(mux)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shCancel()
		_ = srv.Shutdown(shCtx)
	})

	env := &e2eEnv{
		srvURL: baseURL,
		srv:    srv,
		client: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // самоподписанный серт тестового стенда
			},
			// Не следуем редиректам: каждый hop проверяем вручную.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		mailer:  mailer,
		cookies: map[string]string{},
		issuer:  baseURL,
	}

	// Discovery: фактические пути OP-эндпоинтов.
	body, err := env.fetchBody(t, "/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("discovery decode: %v", err)
	}
	env.endp = map[string]string{}
	for key, field := range map[string]string{
		"authorize": "authorization_endpoint",
		"token":     "token_endpoint",
		"userinfo":  "userinfo_endpoint",
		"jwks":      "jwks_uri",
	} {
		v, _ := doc[field].(string)
		u, err := url.Parse(v)
		if err != nil || u.Path == "" {
			t.Fatalf("discovery %s = %q", field, v)
		}
		env.endp[key] = u.Path
	}
	return env
}

// fetchBody: GET с cookies env, возвращает тело (без обработки redirects).
func (e *e2eEnv) fetchBody(t *testing.T, path string) (string, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.srvURL+path, nil)
	if err != nil {
		return "", err
	}
	for name, val := range e.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: val})
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: status %d", path, resp.StatusCode)
	}
	return string(raw), nil
}

// e2eTLSConfig: self-signed сертификат на 127.0.0.1 для https-стенда.
func e2eTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("tls key: %v", err)
	}
	tpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("tls cert: %v", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}}}
}

// do выполняет HTTP-запрос, подставляя накопленные cookies и запоминая
// новые Set-Cookie (на http-стенде cookies Secure браузерный jar не
// отправит, поэтому ведём свою карту).
func (e *e2eEnv) do(t *testing.T, method, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, e.srvURL+path, body)
	if err != nil {
		t.Fatalf("new request %s: %v", path, err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, val := range e.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: val})
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	for _, c := range resp.Cookies() {
		if c.Value == "" {
			delete(e.cookies, c.Name)
		} else {
			e.cookies[c.Name] = c.Value
		}
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s: %v", path, err)
	}
	_ = resp.Body.Close()
	return resp, string(raw)
}

func (e *e2eEnv) registerAndConfirm(t *testing.T) string {
	t.Helper()
	email := fmt.Sprintf("e2e-%d@example.com", time.Now().UnixNano())
	resp, body := e.do(t, http.MethodPost, "/register", url.Values{
		"email": {email}, "password": {e2ePassword}, "password2": {e2ePassword},
	})
	if resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusOK {
		t.Fatalf("register: status %d body %s", resp.StatusCode, body)
	}
	select {
	case link := <-e.mailer.mu:
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("confirm link parse: %v", err)
		}
		token := u.Query().Get("token")
		if token == "" {
			t.Fatalf("no token in confirm link %q", link)
		}
		resp, body := e.do(t, http.MethodGet, "/confirm-email?token="+url.QueryEscape(token), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("confirm: status %d body %s", resp.StatusCode, body)
		}
		return email
	case <-time.After(5 * time.Second):
		t.Fatalf("no confirmation mail captured")
		return ""
	}
}

// authorizeStart: GET /authorize с PKCE S256 -> редирект на /login?request_id.
func (e *e2eEnv) authorizeStart(t *testing.T) string {
	t.Helper()
	verifier := make([]byte, 32)
	if _, err := rand.Read(verifier); err != nil {
		t.Fatalf("verifier: %v", err)
	}
	vStr := base64.RawURLEncoding.EncodeToString(verifier)
	sum := sha256.Sum256([]byte(vStr))
	q := url.Values{}
	q.Set("client_id", e2eClientID)
	q.Set("redirect_uri", e2eRedirect)
	q.Set("response_type", "code")
	q.Set("scope", e2eScopes)
	q.Set("state", "e2e-state")
	q.Set("nonce", "e2e-nonce")
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	resp, body := e.do(t, http.MethodGet, e.endp["authorize"]+"?"+q.Encode(), nil)
	loc := resp.Header.Get("Location")
	if (resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound) ||
		!strings.Contains(loc, "/login") {
		t.Fatalf("authorize: status %d location %q body %s", resp.StatusCode, loc, body)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("login location parse: %v", err)
	}
	rid := u.Query().Get("request_id")
	if rid == "" {
		t.Fatalf("no request_id in %q", loc)
	}
	e.verifier = vStr
	return rid
}

func (e *e2eEnv) loginOIDC(t *testing.T, rid, email string) {
	t.Helper()
	resp, body := e.do(t, http.MethodPost, "/login", url.Values{
		"email": {email}, "password": {e2ePassword}, "request_id": {rid},
	})
	// После логина: 303 на authorization callback (?id=...), затем OP
	// выдаёт 303 на redirect_uri с code. Возвращаем последний Location.
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound {
		t.Fatalf("login oidc: status %d body %s", resp.StatusCode, body)
	}
	resp, body = e.do(t, http.MethodGet, loc, nil)
	loc2 := resp.Header.Get("Location")
	if (resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound) ||
		!strings.HasPrefix(loc2, e2eRedirect) {
		t.Fatalf("auth callback: status %d location %q body %s", resp.StatusCode, loc2, body)
	}
	u, err := url.Parse(loc2)
	if err != nil {
		t.Fatalf("callback location parse: %v", err)
	}
	if u.Query().Get("state") != "e2e-state" {
		t.Fatalf("state mismatch in callback %q", loc2)
	}
	e.code = u.Query().Get("code")
	if e.code == "" {
		t.Fatalf("no code in callback %q", loc2)
	}
}

func (e *e2eEnv) postToken(t *testing.T, form url.Values) (int, map[string]any, http.Header) {
	t.Helper()
	resp, body := e.do(t, http.MethodPost, e.endp["token"], form)
	var tr map[string]any
	if err := json.Unmarshal([]byte(body), &tr); err != nil {
		t.Fatalf("token decode (%d): %v: %s", resp.StatusCode, err, body)
	}
	return resp.StatusCode, tr, resp.Header
}

// --- Тест полного потока ------------------------------------------------------

func TestE2EFullFlow(t *testing.T) {
	e := newE2EEnv(t)
	email := e.registerAndConfirm(t)

	// Логин внутри OIDC-флоу: /authorize -> /login (request_id) -> code.
	rid := e.authorizeStart(t)
	e.loginOIDC(t, rid, email)

	// /oauth/token: обмен кода.
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {e.code},
		"redirect_uri":  {e2eRedirect},
		"client_id":     {e2eClientID},
		"code_verifier": {e.verifier},
	}
	status, tr, hdr := e.postToken(t, form)
	if status != http.StatusOK {
		t.Fatalf("token exchange: %d %v", status, tr)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("token cache-control = %q", hdr.Get("Cache-Control"))
	}
	access, _ := tr["access_token"].(string)
	refresh, _ := tr["refresh_token"].(string)
	if access == "" || refresh == "" {
		t.Fatalf("token response missing tokens: %v", tr)
	}

	// typ=JWT — документированное отклонение zitadel (RFC 9068 at+jwt).
	h := jwtHeader(t, access)
	if h["typ"] != "JWT" {
		t.Fatalf("access token typ = %v, want JWT", h["typ"])
	}

	// iss/aud из конфига; sub — непрозрачный, не числовой users.id.
	claims := jwtClaims(t, access)
	if claims["iss"] != e.issuer {
		t.Fatalf("iss = %v, want %v", claims["iss"], e.issuer)
	}
	// aud из конфига; в e2e oidc.Config.Audience не задан => issuer.
	assertAudIsIssuer(t, claims, e.issuer)
	sub, _ := claims["sub"].(string)
	if sub == "" {
		t.Fatalf("sub missing in access token")
	}
	var userID int64
	err := setupPool.QueryRow(context.Background(),
		`SELECT id FROM auth.users WHERE email_normalized = $1`, email).Scan(&userID)
	if err != nil {
		t.Fatalf("query user id: %v", err)
	}
	if sub == fmt.Sprintf("%d", userID) {
		t.Fatalf("sub must be opaque, got numeric users.id %d", userID)
	}

	// userinfo поверх access-токена.
	req, _ := http.NewRequest(http.MethodGet, e.srvURL+e.endp["userinfo"], nil)
	req.Header.Set("Authorization", "Bearer "+access)
	for name, val := range e.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: val})
	}
	uiResp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	uiBody, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		t.Fatalf("userinfo: status %d body %s", uiResp.StatusCode, uiBody)
	}
	var ui map[string]any
	if err := json.Unmarshal(uiBody, &ui); err != nil {
		t.Fatalf("userinfo decode: %v", err)
	}
	if ui["sub"] != sub {
		t.Fatalf("userinfo sub = %v, want %v", ui["sub"], sub)
	}

	// refresh-грант.
	rform := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refresh},
		"client_id":     {e2eClientID},
	}
	status, tr2, _ := e.postToken(t, rform)
	if status != http.StatusOK {
		t.Fatalf("refresh: %d %v", status, tr2)
	}
	if tr2["access_token"] == "" || tr2["refresh_token"] == tr["refresh_token"] {
		t.Fatalf("refresh not rotated: %v", tr2)
	}

	// logout: POST /logout отзывает сессию; повторный GET /profile -> /login.
	resp, body := e.do(t, http.MethodPost, "/logout", url.Values{})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout: status %d body %s", resp.StatusCode, body)
	}
	resp, _ = e.do(t, http.MethodGet, "/profile", nil)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || loc != "/login" {
		t.Fatalf("profile after logout: status %d location %q", resp.StatusCode, loc)
	}
}

func jwtHeader(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("jwt header decode: %v", err)
	}
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatalf("jwt header json: %v", err)
	}
	return h
}

func jwtClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("jwt claims decode: %v", err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("jwt claims json: %v", err)
	}
	return c
}

// assertAudIsIssuer: aud — ровно одна аудитория, строго равная issuer.
// JSON кодирует aud либо строкой, либо массивом строк — обрабатываем оба.
func assertAudIsIssuer(t *testing.T, claims map[string]any, issuer string) {
	t.Helper()
	var auds []string
	switch a := claims["aud"].(type) {
	case string:
		auds = []string{a}
	case []any:
		for _, v := range a {
			s, _ := v.(string)
			auds = append(auds, s)
		}
	default:
		t.Fatalf("aud = %v (type %T), want string or array", claims["aud"], claims["aud"])
	}
	if len(auds) != 1 || auds[0] != issuer {
		t.Fatalf("aud = %v, want exactly [%s]", claims["aud"], issuer)
	}
}

// --- SSO: федеративный вход через внешний провайдер --------------------------

// fakeSSOUpstream — фейковый внешний провайдер. Режимы (T-B8):
//   - базовый OIDC: /authorize выдаёт код, /token подписывает id_token
//     RS256 активным ключом, /jwks отдаёт публику активного ключа;
//   - /userinfo: Bearer-токен -> sub/email/email_verified (email может
//     жить ТОЛЬКО здесь — emailInIDToken=false);
//   - plain-OAuth2 (omitIDToken): /token без id_token, идентичность
//     берётся брокером из /userinfo;
//   - ротация JWKS: два ключа kid_A/kid_B; после rotateAfter-й выдачи
//     токена подпись уходит на kid_B (проверяет kid-miss refetch кэша);
//   - accessDenied: /authorize редиректит на callback с error=access_denied;
//   - tamperSig: испорченная подпись id_token (негативный сценарий).
type fakeSSOUpstream struct {
	srv      *httptest.Server
	keyA     *rsa.PrivateKey
	keyB     *rsa.PrivateKey
	kidA     string
	kidB     string
	clientID string
	redirect string // redirect_uri зарегистрированный у брокера

	mu      sync.Mutex
	subject string
	email   string            // пусто => email нигде не отдаётся
	byCode  map[string]string // code -> nonce (captured на /authorize)

	// emailInIDToken: false => email только из /userinfo (не в id_token).
	emailInIDToken bool
	// omitIDToken: plain-OAuth2 — /token без id_token.
	omitIDToken bool
	// rotateAfter > 0: выдачи с № rotateAfter+1 подписываются kid_B.
	rotateAfter  int
	tokensIssued int
	jwksFetches  int
	// servedKID — kid, подписавший последний id_token (/jwks отдаёт его:
	// брокер фетчит JWKS после token-обмена, ротация между ними не должна
	// прятать ключ валидного токена).
	servedKID string
	// accessDenied: /authorize отвечает error=access_denied.
	accessDenied bool

	// tamperSig: инвертировать байты третьего сегмента id_token (подпись),
	// чтобы callback брокера получил подписанный кем-то другим токен.
	tamperSig bool
}

const ssoUpstreamSub = "upstream-sub-42"

func newFakeSSOUpstream(t *testing.T) *fakeSSOUpstream {
	t.Helper()
	keyA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	keyB, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	p := &fakeSSOUpstream{
		keyA: keyA, keyB: keyB,
		kidA: "sso-test-kid", kidB: "sso-test-kid-b",
		clientID: "sso-upstream-client",
		subject:  ssoUpstreamSub, email: "sso-user@example.com",
		emailInIDToken: true,
		byCode:         map[string]string{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", p.handleAuthorize)
	mux.HandleFunc("/token", p.handleToken)
	mux.HandleFunc("/jwks", p.handleJWKS)
	mux.HandleFunc("/userinfo", p.handleUserinfo)
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

// handleAuthorize: код выдаётся сразу (согласие не моделируем), nonce
// запоминается по code (token-обмен не передаёт state), браузер уходит
// на redirect_uri брокера. accessDenied => отказ вместо кода.
func (p *fakeSSOUpstream) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	if state == "" {
		http.Error(w, "no state", http.StatusBadRequest)
		return
	}
	u, _ := url.Parse(p.redirect)
	uq := u.Query()
	uq.Set("state", state)
	p.mu.Lock()
	denied := p.accessDenied
	if !denied {
		code := "good-upstream-code"
		p.byCode[code] = q.Get("nonce")
		uq.Set("code", code)
	} else {
		uq.Set("error", "access_denied")
		uq.Set("error_description", "user denied")
	}
	p.mu.Unlock()
	u.RawQuery = uq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// activeKey — ключ подписи текущей выдачи (ротация после rotateAfter).
func (p *fakeSSOUpstream) activeKey() (*rsa.PrivateKey, string) {
	if p.rotateAfter > 0 && p.tokensIssued >= p.rotateAfter {
		return p.keyB, p.kidB
	}
	return p.keyA, p.kidA
}

func (p *fakeSSOUpstream) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "good-upstream-code" {
		http.Error(w, "bad grant", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	nonce := p.byCode[r.Form.Get("code")]
	subject, email := p.subject, p.email
	emailInIDToken, omitIDToken := p.emailInIDToken, p.omitIDToken
	tamper := p.tamperSig
	key, kid := p.activeKey()
	p.tokensIssued++
	if !omitIDToken {
		// JWKS обязан отдавать ключ, подписавший ПОСЛЕДНИЙ id_token:
		// брокер фетчит JWKS уже после token-обмена.
		p.servedKID = kid
	}
	p.mu.Unlock()
	now := time.Now()
	resp := map[string]any{
		"access_token": "upstream-access", "token_type": "Bearer",
		"expires_in": 3600,
	}
	if !omitIDToken {
		header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid}
		claims := map[string]any{
			"iss": p.srv.URL, "aud": p.clientID, "sub": subject,
			"nonce": nonce, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		}
		if email != "" && emailInIDToken {
			claims["email"] = email
			claims["email_verified"] = true
		}
		idToken, err := signRS256(key, header, claims)
		if err != nil {
			http.Error(w, "sign failed", http.StatusInternalServerError)
			return
		}
		if tamper {
			// Портим подпись: переворачиваем байты третьего сегмента (base64
			// остаётся валидным, но подпись больше не сходится с JWKS).
			parts := strings.Split(idToken, ".")
			sig := []byte(parts[2])
			for i := range sig {
				sig[i] ^= 0xFF
			}
			idToken = parts[0] + "." + parts[1] + "." + string(sig)
		}
		resp["id_token"] = idToken
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// handleUserinfo: идентичность по Bearer-токену (режим /userinfo и
// plain-OAuth2); sub сверяется брокером с id_token, email дозаполняется.
func (p *fakeSSOUpstream) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") || strings.TrimPrefix(auth, "Bearer ") == "" {
		http.Error(w, "no bearer", http.StatusUnauthorized)
		return
	}
	p.mu.Lock()
	subject, email := p.subject, p.email
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"sub": subject, "email": email, "email_verified": email != "",
	})
}

func (p *fakeSSOUpstream) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	kid := p.servedKID
	p.jwksFetches++
	p.mu.Unlock()
	if kid == "" {
		kid = p.kidA
	}
	var pub *rsa.PublicKey
	if kid == p.kidB {
		pub = p.keyB.Public().(*rsa.PublicKey)
	} else {
		pub = p.keyA.Public().(*rsa.PublicKey)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
			"n": b64u(pub.N.Bytes()), "e": b64u(big.NewInt(int64(pub.E)).Bytes()),
		}},
	})
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signRS256(key *rsa.PrivateKey, header, claims map[string]any) (string, error) {
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	signing := b64u(hb) + "." + b64u(cb)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64u(sig), nil
}

// setNoEmail: второй проход — тот же subject, email в id_token отсутствует.
func (p *fakeSSOUpstream) setNoEmail() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.email = ""
}

// doAbs — как do, но с абсолютным URL (upstream живёт на своём порту).
func (e *e2eEnv) doAbs(t *testing.T, method, rawURL string, form url.Values) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		t.Fatalf("new request %s: %v", rawURL, err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, val := range e.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: val})
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	for _, c := range resp.Cookies() {
		if c.Value == "" {
			delete(e.cookies, c.Name)
		} else {
			e.cookies[c.Name] = c.Value
		}
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s: %v", rawURL, err)
	}
	_ = resp.Body.Close()
	return resp, string(raw)
}

// federatedHop: begin (с request_id или без) -> upstream authorize -> callback.
// Возвращает Location последнего hop'а на стороне goauth (OP-callback или /profile).
func federatedHop(t *testing.T, e *e2eEnv, up *fakeSSOUpstream, providerID, requestID string) string {
	t.Helper()
	begin := "/oauth/" + providerID + "/begin"
	if requestID != "" {
		begin += "?request_id=" + url.QueryEscape(requestID)
	}
	resp, body := e.do(t, http.MethodGet, begin, nil)
	authURL := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || authURL == "" || !strings.HasPrefix(authURL, up.srv.URL) {
		t.Fatalf("begin: status %d location %q body %s", resp.StatusCode, authURL, body)
	}
	// upstream: authorize -> 303 на callback брокера (code+state).
	resp, body = e.doAbs(t, http.MethodGet, authURL, nil)
	cbURL := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(cbURL, e.srvURL+"/oauth/"+providerID+"/callback") {
		t.Fatalf("upstream authorize: status %d location %q body %s", resp.StatusCode, cbURL, body)
	}
	// callback брокера: CompleteLoginWithResult -> OP authorization callback.
	resp, body = e.do(t, http.MethodGet, strings.TrimPrefix(cbURL, e.srvURL), nil)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || loc == "" {
		t.Fatalf("federated callback: status %d location %q body %s", resp.StatusCode, loc, body)
	}
	return loc
}

// verifyWithOPJWKS: подпись access-токена по ключам goauth OP через реальный
// HTTP-запрос к jwks_uri (никаких подмен логики под тестом).
func verifyWithOPJWKS(t *testing.T, e *e2eEnv, token string) {
	t.Helper()
	jwksBody, err := e.fetchBody(t, e.endp["jwks"])
	if err != nil {
		t.Fatalf("jwks: %v", err)
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal([]byte(jwksBody), &jwks); err != nil {
		t.Fatalf("jwks decode: %v", err)
	}
	if len(jwks.Keys) == 0 {
		t.Fatalf("empty JWKS")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT")
	}
	var hdr map[string]any
	raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if err := json.Unmarshal(raw, &hdr); err != nil {
		t.Fatalf("jwt header: %v", err)
	}
	kid, _ := hdr["kid"].(string)
	var key *rsa.PublicKey
	for _, k := range jwks.Keys {
		if k.Kid == kid {
			nBytes, _ := base64.RawURLEncoding.DecodeString(k.N)
			eBytes, _ := base64.RawURLEncoding.DecodeString(k.E)
			key = &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(new(big.Int).SetBytes(eBytes).Int64())}
		}
	}
	if key == nil {
		t.Fatalf("kid %q not in OP JWKS", kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("sig decode: %v", err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("OP signature verify: %v", err)
	}
}

// TestE2ESSOBrokerFlow: публичный клиент с PKCE S256 идёт через OP authorize,
// логин-страницу с request_id, федеративный begin/upstream/callback, возврат
// в OP-callback, обмен кода на /token без client_secret; sub равен upstream
// subject (SubjectAsLocalSub); повторный вход без email в id_token проходит
// по биндингу; прямой федеративный вход без request_id ведёт на /profile.
func TestE2ESSOBrokerFlow(t *testing.T) {
	up := newFakeSSOUpstream(t)
	up.redirect = "/oauth/sso-upstream/callback"
	e := newE2EEnv(t, func(baseURL string) map[string]broker.OAuthProvider {
		up.mu.Lock()
		up.redirect = baseURL + "/oauth/sso-upstream/callback"
		up.mu.Unlock()
		return map[string]broker.OAuthProvider{
			"sso-upstream": {
				ClientID: up.clientID, ClientSecret: "sso-upstream-secret",
				RedirectURL: up.redirect,
				AuthURL:     up.srv.URL + "/authorize", TokenURL: up.srv.URL + "/token",
				Issuer: up.srv.URL, JWKSURL: up.srv.URL + "/jwks",
				Scopes: []string{"openid", "email"}, OIDC: true,
				TrustEmailForLinking: true, SubjectAsLocalSub: true,
			},
		}
	})

	runSSOPass := func(withEmail bool) string {
		t.Helper()
		if !withEmail {
			up.setNoEmail()
		}
		e.cookies = map[string]string{} // новая «браузерная» сессия на проход
		rid := e.authorizeStart(t)
		loc := federatedHop(t, e, up, "sso-upstream", rid)
		if !strings.HasPrefix(loc, "/") {
			t.Fatalf("OP callback redirect not relative: %q", loc)
		}
		resp, body := e.do(t, http.MethodGet, loc, nil)
		loc2 := resp.Header.Get("Location")
		if (resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound) ||
			!strings.HasPrefix(loc2, e2eRedirect) {
			t.Fatalf("OP finalize: status %d location %q body %s", resp.StatusCode, loc2, body)
		}
		u, err := url.Parse(loc2)
		if err != nil {
			t.Fatalf("finalize location parse: %v", err)
		}
		if u.Query().Get("state") != "e2e-state" {
			t.Fatalf("state mismatch: %q", loc2)
		}
		code := u.Query().Get("code")
		if code == "" {
			t.Fatalf("no code in %q", loc2)
		}
		// Обмен кода: только client_id + code_verifier, без секрета.
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {e2eRedirect},
			"client_id":     {e2eClientID},
			"code_verifier": {e.verifier},
		}
		if form.Get("client_secret") != "" {
			t.Fatalf("client_secret must not be sent by public client")
		}
		status, tr, hdr := e.postToken(t, form)
		if status != http.StatusOK {
			t.Fatalf("token exchange: %d %v", status, tr)
		}
		if hdr.Get("Cache-Control") != "no-store" {
			t.Fatalf("token cache-control = %q", hdr.Get("Cache-Control"))
		}
		access, _ := tr["access_token"].(string)
		idToken, _ := tr["id_token"].(string)
		if access == "" || idToken == "" {
			t.Fatalf("token response missing access/id_token: %v", tr)
		}
		verifyWithOPJWKS(t, e, access)
		claims := jwtClaims(t, access)
		if claims["iss"] != e.issuer {
			t.Fatalf("iss = %v, want %v", claims["iss"], e.issuer)
		}
		// aud is taken from the config (oidc.Config.Audience); in the e2e environment it is not
		// set => issuer, as in TestE2EFullFlow (oidc.go: "empty => Issuer").
		assertAudIsIssuer(t, claims, e.issuer)
		if expf, _ := claims["exp"].(float64); expf <= float64(time.Now().Unix()) {
			t.Fatalf("exp = %v in the past", claims["exp"])
		}
		tokenSub, _ := claims["sub"].(string)
		if tokenSub != ssoUpstreamSub {
			t.Fatalf("access sub = %q, want upstream subject %q", tokenSub, ssoUpstreamSub)
		}
		idc := jwtClaims(t, idToken)
		if idc["nonce"] != "e2e-nonce" {
			t.Fatalf("id_token nonce = %v, want e2e-nonce", idc["nonce"])
		}
		if withEmail {
			if idc["email"] != "sso-user@example.com" {
				t.Fatalf("id_token email = %v, want sso-user@example.com", idc["email"])
			}
			if idc["email_verified"] != true {
				t.Fatalf("id_token email_verified = %v, want true", idc["email_verified"])
			}
		}
		// Также проверяем /userinfo поверх access-токена.
		uiReq, _ := http.NewRequest(http.MethodGet, e.srvURL+e.endp["userinfo"], nil)
		uiReq.Header.Set("Authorization", "Bearer "+access)
		for name, val := range e.cookies {
			uiReq.AddCookie(&http.Cookie{Name: name, Value: val})
		}
		uiResp, err := e.client.Do(uiReq)
		if err != nil {
			t.Fatalf("userinfo: %v", err)
		}
		uiBody, _ := io.ReadAll(uiResp.Body)
		_ = uiResp.Body.Close()
		if uiResp.StatusCode != http.StatusOK {
			t.Fatalf("userinfo: status %d body %s", uiResp.StatusCode, uiBody)
		}
		var ui map[string]any
		if err := json.Unmarshal(uiBody, &ui); err != nil {
			t.Fatalf("userinfo decode: %v", err)
		}
		if ui["sub"] != tokenSub {
			t.Fatalf("userinfo sub = %v, want %v", ui["sub"], tokenSub)
		}
		if withEmail && ui["email"] != "sso-user@example.com" {
			t.Fatalf("userinfo email = %v, want sso-user@example.com", ui["email"])
		}
		return tokenSub
	}

	sub := runSSOPass(true)
	// В БД пользователь создан с sub = upstream subject. Пароль — рандомный
	// placeholder (broker/oauth2.go: хэш случайного секрета, выбрасывается):
	// password_hash IS NOT NULL, но парольный логин невозможен — проверяем
	// отказом /login (секрет не знает никто).
	var hasPassword bool
	var nUsers int
	err := setupPool.QueryRow(context.Background(),
		`SELECT COUNT(*), BOOL_OR(password_hash IS NOT NULL) FROM auth.users WHERE sub = $1`,
		ssoUpstreamSub).Scan(&nUsers, &hasPassword)
	if err != nil {
		t.Fatalf("query user: %v", err)
	}
	if nUsers != 1 || !hasPassword {
		t.Fatalf("users with sub %q: n=%d has_password=%v (placeholder expected)", ssoUpstreamSub, nUsers, hasPassword)
	}
	if resp, body := e.do(t, http.MethodPost, "/login", url.Values{
		"email": {"sso-user@example.com"}, "password": {"any-guess"},
	}); resp.StatusCode == http.StatusSeeOther && strings.HasPrefix(resp.Header.Get("Location"), "/profile") {
		t.Fatalf("password login must not succeed for oauth-created user: %d %s", resp.StatusCode, body)
	}

	// Повторный вход тем же upstream-пользователем, email в id_token нет:
	// вход по биндингу из первого прохода, тот же sub.
	if sub2 := runSSOPass(false); sub2 != sub {
		t.Fatalf("second pass sub = %q, want %q", sub2, sub)
	}

	// Прямой федеративный вход без request_id: callback ведёт на /profile.
	e.cookies = map[string]string{}
	loc := federatedHop(t, e, up, "sso-upstream", "")
	if loc != "/profile" {
		t.Fatalf("direct federated login redirect = %q, want /profile", loc)
	}
	resp, body := e.do(t, http.MethodGet, "/profile", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "sso-user@example.com") {
		t.Fatalf("profile: status %d body %s", resp.StatusCode, body)
	}
}

// TestE2ESSOBrokerTamperedIDToken: негативный сценарий — upstream /token
// возвращает id_token с испорченной подписью (байты третьего сегмента
// перевёрнуты), всё остальное валидно. Брокер обязан отклонить федеративный
// callback: без редиректа на OP-callback (статус 4xx, страница ошибки), без
// сессии (/profile -> /login) и без созданного пользователя в БД. Тест
// независим от happy-path: свежий upstream и свежее окружение.
func TestE2ESSOBrokerTamperedIDToken(t *testing.T) {
	const tamperedSub = "tampered-upstream-sub"
	up := newFakeSSOUpstream(t)
	up.mu.Lock()
	up.subject = tamperedSub
	up.tamperSig = true
	up.mu.Unlock()
	e := newE2EEnv(t, func(baseURL string) map[string]broker.OAuthProvider {
		up.mu.Lock()
		up.redirect = baseURL + "/oauth/sso-upstream/callback"
		up.mu.Unlock()
		return map[string]broker.OAuthProvider{
			"sso-upstream": {
				ClientID: up.clientID, ClientSecret: "sso-upstream-secret",
				RedirectURL: up.redirect,
				AuthURL:     up.srv.URL + "/authorize", TokenURL: up.srv.URL + "/token",
				Issuer: up.srv.URL, JWKSURL: up.srv.URL + "/jwks",
				Scopes: []string{"openid", "email"}, OIDC: true,
				TrustEmailForLinking: true, SubjectAsLocalSub: true,
			},
		}
	})

	e.cookies = map[string]string{}
	rid := e.authorizeStart(t)

	// begin -> upstream authorize (оба шага честные).
	begin := "/oauth/sso-upstream/begin?request_id=" + url.QueryEscape(rid)
	resp, body := e.do(t, http.MethodGet, begin, nil)
	authURL := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(authURL, up.srv.URL) {
		t.Fatalf("begin: status %d location %q body %s", resp.StatusCode, authURL, body)
	}
	resp, body = e.doAbs(t, http.MethodGet, authURL, nil)
	cbURL := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(cbURL, e.srvURL+"/oauth/sso-upstream/callback") {
		t.Fatalf("upstream authorize: status %d location %q body %s", resp.StatusCode, cbURL, body)
	}

	// Callback брокера с испорченным id_token: не редирект (OP-callback не
	// достигнут), а страница ошибки 4xx.
	resp, body = e.do(t, http.MethodGet, strings.TrimPrefix(cbURL, e.srvURL), nil)
	loc := resp.Header.Get("Location")
	if resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound {
		t.Fatalf("tampered id_token must not complete: status %d location %q", resp.StatusCode, loc)
	}
	if resp.StatusCode < 400 || resp.StatusCode > 499 {
		t.Fatalf("federated callback status = %d, want 4xx error page", resp.StatusCode)
	}

	// Сессия не выдана: /profile уводит на /login.
	resp, body = e.do(t, http.MethodGet, "/profile", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("profile after tampered federation: status %d location %q body %s",
			resp.StatusCode, resp.Header.Get("Location"), body)
	}

	// Пользователь/байндинг не созданы — access-токен выдать не из чего.
	var n int
	if err := setupPool.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM auth.users WHERE sub = $1`, tamperedSub).Scan(&n); err != nil {
		t.Fatalf("query user: %v", err)
	}
	if n != 0 {
		t.Fatalf("tampered id_token created %d users with sub %q", n, tamperedSub)
	}
}
