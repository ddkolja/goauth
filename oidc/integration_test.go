// Интеграционные тесты oidc на реальном PostgreSQL: персистентность
// runtime-состояния OP (поправка этапа 6): refresh-грант и обмен кода
// работают после «рестарта» (новый Storage поверх той же БД), reuse кода
// после рестарта отзывает выданную семью.
// Запуск: GOAUTH_TEST_DATABASE_URL=... go test -tags integration ./oidc/...
//go:build integration

package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/mastererik/goauth/broker"
	icrypto "github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/store"
	"github.com/mastererik/goauth/store/postgres"
)

var testDB *postgres.DB

const schemaPath = "../db/schema.sql"

func TestMain(m *testing.M) {
	dsn := os.Getenv("GOAUTH_TEST_DATABASE_URL")
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "GOAUTH_TEST_DATABASE_URL обязателен для -tags integration")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := postgres.Open(ctx, dsn, postgres.PoolConfig{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "open: %v\n", err)
		os.Exit(1)
	}
	testDB = db
	if err := setupSchema(dsn); err != nil {
		fmt.Fprintf(os.Stderr, "schema: %v\n", err)
		_ = db.Close()
		os.Exit(1)
	}
	code := m.Run()
	if err := db.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "close: %v\n", err)
	}
	os.Exit(code)
}

// setupSchema пересоздаёт схему auth и вставляет тестового клиента
// (через отдельный пул, т.к. вставки клиентов в store-интерфейсе нет).
func setupSchema(dsn string) error {
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		return fmt.Errorf("setup pool: %w", err)
	}
	defer pool.Close()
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
		testClientID, []string{testRedirect}, []string{testPostOut})
	if err != nil {
		return fmt.Errorf("insert client: %w", err)
	}
	return nil
}

// pgEnv — окружение поверх реального PostgreSQL.
type pgEnv struct {
	db      *postgres.DB
	storage *Storage
	svc     *broker.AuthService
	hasher  *icrypto.PasswordHasher
	cfg     Config
	srv     *httptest.Server
	client  *http.Client
	endp    map[string]string
	userSub string
}

func pgKeyring(t *testing.T) *icrypto.Keyring {
	t.Helper()
	kr, err := icrypto.NewKeyring(map[string][]byte{"k1": []byte("01234567890123456789012345678901")}, "k1")
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	return kr
}

func newPgEnv(t *testing.T, grace time.Duration) *pgEnv {
	t.Helper()
	ctx := context.Background()
	kr := pgKeyring(t)
	hasher, err := icrypto.NewPasswordHasher(icrypto.PasswordParams{
		Memory: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32,
	}, 2)
	if err != nil {
		t.Fatalf("hasher: %v", err)
	}
	phc, err := hasher.Hash(ctx, testPassword)
	if err != nil {
		t.Fatalf("hash pw: %v", err)
	}
	email := uniquePgEmail()
	user, err := testDB.CreateUser(ctx, store.NewUser{EmailNormalized: email, PasswordHash: phc})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := testDB.SetEmailVerified(ctx, user.ID); err != nil {
		t.Fatalf("verify email: %v", err)
	}

	bcfg := broker.DefaultConfig()
	bcfg.BaseURL = testIssuer
	bcfg.Mailer = fakeMailer{}
	bcfg.Users = testDB
	bcfg.Sessions = testDB
	bcfg.Refresh = testDB
	bcfg.EmailTokens = testDB
	bcfg.Totp = testDB
	bcfg.BackupCodes = testDB
	bcfg.Federated = testDB
	bcfg.Hasher = hasher
	bcfg.Keyring = testBrokerKeyring{kr: kr}
	if grace > 0 {
		bcfg.RefreshGrace = grace
	}
	svc, err := broker.NewAuthService(bcfg)
	if err != nil {
		t.Fatalf("broker: %v", err)
	}
	cfg := Config{
		Issuer:       testIssuer,
		Audience:     testAudience,
		LoginURL:     "/login",
		Broker:       svc,
		Users:        testDB,
		Clients:      testDB,
		Keys:         testDB,
		Ephemeral:    testDB,
		Sessions:     testDB,
		Refresh:      testDB,
		Runtime:      testDB,
		Keyring:      testOIDCKeyring{kr: kr},
		RefreshGrace: bcfg.RefreshGrace,
	}
	env := &pgEnv{db: testDB, svc: svc, hasher: hasher, cfg: cfg, userSub: user.Sub}
	env.start(t)
	return env
}

func (e *pgEnv) start(t *testing.T) {
	t.Helper()
	provider, storage, err := NewProvider(context.Background(), e.cfg)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	e.storage = storage
	e.srv = httptest.NewServer(provider)
	t.Cleanup(e.srv.Close)
	e.client = &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	e.endp = e.discovery(t)
}

// restart — новый инстанс Storage/провайдера поверх той же БД.
func (e *pgEnv) restart(t *testing.T) *pgEnv {
	t.Helper()
	env := &pgEnv{db: e.db, storage: e.storage, svc: e.svc, hasher: e.hasher, cfg: e.cfg, userSub: e.userSub}
	// storage ПОЧТИ общий: pending-запрос персистится в БД, но сырой
	// refresh живёт в памяти инстанса, выполнившего логин.
	env.start(t)
	return env
}

func uniquePgEmail() string {
	return fmt.Sprintf("pg-%d@example.com", time.Now().UnixNano())
}

func (e *pgEnv) discovery(t *testing.T) map[string]string {
	t.Helper()
	resp, err := e.client.Get(e.srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("discovery decode: %v", err)
	}
	out := map[string]string{}
	for _, k := range []string{"authorization_endpoint", "token_endpoint"} {
		v, _ := doc[k].(string)
		u, err := url.Parse(v)
		if err != nil || u.Path == "" {
			t.Fatalf("bad endpoint %q", v)
		}
		out[k] = u.Path
	}
	return out
}

func (e *pgEnv) authorize(t *testing.T) string {
	t.Helper()
	sum := sha256.Sum256([]byte(testVerifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{}
	q.Set("client_id", testClientID)
	q.Set("redirect_uri", testRedirect)
	q.Set("response_type", "code")
	q.Set("scope", defaultScopes)
	q.Set("state", testState)
	q.Set("nonce", testNonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	resp, err := e.client.Get(e.srv.URL + e.endp["authorization_endpoint"] + "?" + q.Encode())
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("login url parse: %v", err)
	}
	return u.Query().Get("request_id")
}

func (e *pgEnv) callbackCode(t *testing.T, requestID string) string {
	t.Helper()
	cbPath := e.endp["authorization_endpoint"] + "/callback"
	resp, err := e.client.Get(e.srv.URL + cbPath + "?id=" + url.QueryEscape(requestID))
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("callback location: %v", err)
	}
	code := u.Query().Get("code")
	if code == "" {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("callback without code: %s (status %d, body %s)", loc, resp.StatusCode, body)
	}
	return code
}

func (e *pgEnv) postToken(t *testing.T, form url.Values) (int, tokenResponse) {
	t.Helper()
	resp, err := e.client.PostForm(e.srv.URL+e.endp["token_endpoint"], form)
	if err != nil {
		t.Fatalf("token post: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var tr tokenResponse
	body, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(body, &tr); err != nil {
		t.Fatalf("token decode (%d): %v: %s", resp.StatusCode, err, body)
	}
	return resp.StatusCode, tr
}

func (e *pgEnv) exchangeCode(t *testing.T, code string) (int, tokenResponse) {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", testRedirect)
	form.Set("client_id", testClientID)
	form.Set("code_verifier", testVerifier)
	return e.postToken(t, form)
}

func (e *pgEnv) refreshGrant(t *testing.T, refresh string) (int, tokenResponse) {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refresh)
	form.Set("client_id", testClientID)
	return e.postToken(t, form)
}

// TestPGRestartRefreshGrant: refresh-грант после рестарта на реальной БД.
func TestPGRestartRefreshGrant(t *testing.T) {
	env := newPgEnv(t, 120*time.Millisecond)

	rid := env.authorize(t)
	out, err := env.storage.PasswordLogin(context.Background(), rid, pgEmailOf(t, env), testPassword)
	if err != nil || !out.Done {
		t.Fatalf("login: done=%v err=%v", out.Done, err)
	}
	code := env.callbackCode(t, rid)
	status, tr := env.exchangeCode(t, code)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d: %+v", status, tr)
	}

	env2 := env.restart(t)
	status, tr2 := env2.refreshGrant(t, tr.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("refresh after restart: %d: %+v", status, tr2)
	}
	if tr2.RefreshToken == "" || tr2.RefreshToken == tr.RefreshToken {
		t.Fatalf("refresh after restart not rotated")
	}
	if !strings.HasPrefix(tr2.AccessToken, "eyJ") {
		t.Fatalf("no access token after restart")
	}
}

// TestPGRestartCodeReuseRevokesFamily: обмен кода после рестарта работает,
// повторное предъявление кода отзывает выданную семью (реальная БД).
func TestPGRestartCodeReuseRevokesFamily(t *testing.T) {
	env := newPgEnv(t, 0)

	rid := env.authorize(t)
	out, err := env.storage.PasswordLogin(context.Background(), rid, pgEmailOf(t, env), testPassword)
	if err != nil || !out.Done {
		t.Fatalf("login: done=%v err=%v", out.Done, err)
	}
	code := env.callbackCode(t, rid)

	env.cfg.AuthCodeGrace = time.Nanosecond
	env2 := env.restart(t)
	status, tr := env2.exchangeCode(t, code)
	if status != http.StatusOK {
		t.Fatalf("exchange after restart: %d: %+v", status, tr)
	}
	if status2, _ := env2.exchangeCode(t, code); status2 == http.StatusOK {
		t.Fatalf("code reuse after restart accepted")
	}
	if status3, _ := env2.refreshGrant(t, tr.RefreshToken); status3 == http.StatusOK {
		t.Fatalf("family issued for reused code still valid after restart")
	}
}

// TestPGRestartPendingAuthRequest: pending auth-request персистится в БД —
// authorize делает provider #1, дальнейший флоу (PasswordLogin → callback →
// обмен кода) выполняет НОВЫЙ Provider+Storage поверх той же БД.
func TestPGRestartPendingAuthRequest(t *testing.T) {
	env := newPgEnv(t, 0)

	rid := env.authorize(t)
	if rid == "" {
		t.Fatal("authorize must produce request_id")
	}

	env2 := env.restart(t)
	out, err := env2.storage.PasswordLogin(context.Background(), rid, pgEmailOf(t, env), testPassword)
	if err != nil || !out.Done {
		t.Fatalf("login after restart: done=%v err=%v", out.Done, err)
	}
	code := env2.callbackCode(t, rid)
	status, tr := env2.exchangeCode(t, code)
	if status != http.StatusOK {
		t.Fatalf("exchange after restart: %d: %+v", status, tr)
	}
	if tr.IDToken == "" {
		t.Fatal("id_token must be issued")
	}
}

func TestPGNativeClientCustomSchemeAndClaims(t *testing.T) {
	const nativeID = "ios-app-test"
	const customRedir = "myapp://auth/callback"
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, os.Getenv("GOAUTH_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx,
		`INSERT INTO auth.clients (client_id, redirect_uris, application_type)
		 VALUES ($1, $2, 'native') ON CONFLICT (client_id) DO NOTHING`,
		nativeID, []string{customRedir}); err != nil {
		t.Fatalf("insert native client: %v", err)
	}

	env := newPgEnv(t, 0)
	sum := sha256.Sum256([]byte(testVerifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{}
	q.Set("client_id", nativeID)
	q.Set("redirect_uri", customRedir)
	q.Set("response_type", "code")
	q.Set("scope", "openid profile email")
	q.Set("state", testState)
	q.Set("nonce", testNonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	resp, err := env.client.Get(env.srv.URL + env.endp["authorization_endpoint"] + "?" + q.Encode())
	if err != nil {
		t.Fatalf("native authorize: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, "/login?request_id=") {
		t.Fatalf("native authorize status=%d loc=%q, want 302 to /login", resp.StatusCode, loc)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse login url: %v", err)
	}
	rid := u.Query().Get("request_id")

	email := pgEmailOf(t, env)
	out, err := env.storage.PasswordLogin(ctx, rid, email, testPassword)
	if err != nil || !out.Done {
		t.Fatalf("login: done=%v err=%v", out.Done, err)
	}
	cbPath := env.endp["authorization_endpoint"] + "/callback"
	cbResp, err := env.client.Get(env.srv.URL + cbPath + "?id=" + url.QueryEscape(rid))
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer func() { _ = cbResp.Body.Close() }()
	cbLoc := cbResp.Header.Get("Location")
	if cbResp.StatusCode != http.StatusFound || !strings.HasPrefix(cbLoc, customRedir+"?") {
		t.Fatalf("callback status=%d loc=%q, want 302 to %s", cbResp.StatusCode, cbLoc, customRedir)
	}
	cbURL, err := url.Parse(cbLoc)
	if err != nil {
		t.Fatalf("parse callback loc: %v", err)
	}
	code := cbURL.Query().Get("code")
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {customRedir},
		"client_id":     {nativeID},
		"code_verifier": {testVerifier},
	}
	status, tr := env.postToken(t, form)
	if status != http.StatusOK {
		t.Fatalf("token exchange: %d %+v", status, tr)
	}
	at := parseJWT(t, tr.AccessToken)
	if claimStr(at.Claims, "scope") != "openid profile email" {
		t.Errorf("access scope=%q, want %q", claimStr(at.Claims, "scope"), "openid profile email")
	}
	idt := parseJWT(t, tr.IDToken)
	if claimStr(idt.Claims, "email") != email {
		t.Errorf("id_token email=%q, want %q", claimStr(idt.Claims, "email"), email)
	}
	if ev, ok := idt.Claims["email_verified"].(bool); !ok || !ev {
		t.Errorf("id_token email_verified=%v, want true", idt.Claims["email_verified"])
	}
}

func pgEmailOf(t *testing.T, e *pgEnv) string {
	t.Helper()
	u, err := testDB.UserBySub(context.Background(), e.userSub)
	if err != nil {
		t.Fatalf("user by sub: %v", err)
	}
	if u.EmailNormalized == nil {
		t.Fatalf("user without email")
	}
	return *u.EmailNormalized
}
