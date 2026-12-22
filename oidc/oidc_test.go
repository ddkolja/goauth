// Тесты oidc: discovery/JWKS, полный authorize→token флоу через
// fake/stub login (Storage.PasswordLogin), reuse кода, refresh
// rotation+grace, PKCE, TOTP-шаг, end_session, параллельный первый
// старт ключа. Провайдер — настоящий zitadel OP поверх адаптера.
package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/mastererik/goauth/broker"
	icrypto "github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/store"
)

const (
	testIssuer    = "https://auth.example.com"
	testAudience  = "https://api.example.com"
	testClientID  = "test-client"
	testRedirect  = "https://app.example/cb"
	testPostOut   = "https://app.example/logged-out"
	testEmail     = "user@example.com"
	testPassword  = "correct horse battery staple"
	testState     = "state-123"
	testNonce     = "nonce-abc"
	testVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	defaultScopes = "openid email offline_access"
)

type testEnv struct {
	fake      *fakeStore
	storage   *Storage
	brokerSvc *broker.AuthService
	keyring   *icrypto.Keyring
	hasher    *icrypto.PasswordHasher
	srv       *httptest.Server
	client    *http.Client
	user      store.User
	endpoints map[string]string
	cfg       Config
}

type testBrokerKeyring struct{ kr *icrypto.Keyring }

func (a testBrokerKeyring) Encrypt(purpose string, aad broker.AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, icrypto.AAD(aad), plaintext)
}

func (a testBrokerKeyring) Decrypt(purpose string, aad broker.AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, icrypto.AAD(aad), envelope)
}

type testOIDCKeyring struct{ kr *icrypto.Keyring }

func (a testOIDCKeyring) Encrypt(purpose string, aad AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, icrypto.AAD(aad), plaintext)
}

func (a testOIDCKeyring) Decrypt(purpose string, aad AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, icrypto.AAD(aad), envelope)
}

func (a testOIDCKeyring) DeriveKey(purpose, keyID string) ([]byte, error) {
	return a.kr.DeriveKey(purpose, keyID)
}

func (a testOIDCKeyring) ActiveKeyID() string {
	return a.kr.ActiveKeyID()
}

func testKeyring(t *testing.T) *icrypto.Keyring {
	t.Helper()
	kr, err := icrypto.NewKeyring(map[string][]byte{"k1": []byte("01234567890123456789012345678901")}, "k1")
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	return kr
}

func testHasher(t *testing.T) *icrypto.PasswordHasher {
	t.Helper()
	h, err := icrypto.NewPasswordHasher(icrypto.PasswordParams{
		Memory: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32,
	}, 2)
	if err != nil {
		t.Fatalf("hasher: %v", err)
	}
	return h
}

func setupEnv(t *testing.T, refreshGrace time.Duration) *testEnv {
	t.Helper()
	fake := newFakeStore()
	fake.clients[testClientID] = store.Client{
		ClientID:               testClientID,
		RedirectURIs:           []string{testRedirect},
		PostLogoutRedirectURIs: []string{testPostOut},
	}

	kr := testKeyring(t)
	hasher := testHasher(t)
	phc, err := hasher.Hash(context.Background(), testPassword)
	if err != nil {
		t.Fatalf("hash pw: %v", err)
	}
	email := testEmail
	user := fake.addUserDirect(store.User{
		EmailNormalized: &email, EmailVerified: true, PasswordHash: &phc,
	})

	bcfg := broker.DefaultConfig()
	bcfg.BaseURL = testIssuer
	bcfg.Mailer = fakeMailer{}
	bcfg.Users = fake
	bcfg.Sessions = fake
	bcfg.Refresh = fake
	bcfg.EmailTokens = fake
	bcfg.Totp = fake
	bcfg.BackupCodes = fake
	bcfg.Hasher = hasher
	bcfg.Keyring = testBrokerKeyring{kr: kr}
	if refreshGrace > 0 {
		bcfg.RefreshGrace = refreshGrace
	}
	svc, err := broker.NewAuthService(bcfg)
	if err != nil {
		t.Fatalf("broker: %v", err)
	}

	oidcKR := testOIDCKeyring{kr: kr}
	provider, storage, err := NewProvider(context.Background(), Config{
		Issuer:       testIssuer,
		Audience:     testAudience,
		LoginURL:     "/login",
		Broker:       svc,
		Users:        fake,
		Clients:      fake,
		Keys:         fake,
		Ephemeral:    fake,
		Sessions:     fake,
		Refresh:      fake,
		Runtime:      fake,
		Keyring:      oidcKR,
		RefreshGrace: bcfg.RefreshGrace,
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	srv := httptest.NewServer(provider)
	t.Cleanup(srv.Close)

	env := &testEnv{
		fake: fake, storage: storage, brokerSvc: svc, keyring: kr,
		hasher: hasher, srv: srv, user: user,
		cfg: Config{ // для «рестарта»: новый провайдер поверх тех же store'ов
			Issuer:       testIssuer,
			Audience:     testAudience,
			LoginURL:     "/login",
			Broker:       svc,
			Users:        fake,
			Clients:      fake,
			Keys:         fake,
			Ephemeral:    fake,
			Sessions:     fake,
			Refresh:      fake,
			Runtime:      fake,
			Keyring:      oidcKR,
			RefreshGrace: bcfg.RefreshGrace,
		},
		client: &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	env.endpoints = env.discovery(t)
	return env
}

// restart имитирует рестарт процесса: новый Storage и новый HTTP-сервер
// поверх тех же fake-store'ов (runtime-состояние и строки БД общие).
func (e *testEnv) restart(t *testing.T) *testEnv {
	t.Helper()
	provider, storage, err := NewProvider(context.Background(), e.cfg)
	if err != nil {
		t.Fatalf("provider after restart: %v", err)
	}
	srv := httptest.NewServer(provider)
	t.Cleanup(srv.Close)
	env := &testEnv{
		fake: e.fake, storage: storage, brokerSvc: e.brokerSvc, keyring: e.keyring,
		hasher: e.hasher, srv: srv, user: e.user, cfg: e.cfg,
		client: &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	env.endpoints = env.discovery(t)
	return env
}

func (e *testEnv) discovery(t *testing.T) map[string]string {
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
	for _, k := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "revocation_endpoint", "end_session_endpoint", "jwks_uri", "introspection_endpoint"} {
		v, _ := doc[k].(string)
		out[k] = pathOf(t, v)
	}
	return out
}

func pathOf(t *testing.T, abs string) string {
	t.Helper()
	u, err := url.Parse(abs)
	if err != nil || u.Path == "" {
		t.Fatalf("bad endpoint %q: %v", abs, err)
	}
	return u.Path
}

func (e *testEnv) authorize(t *testing.T, scopes, challenge, method string) (requestID string, resp *http.Response) {
	t.Helper()
	q := url.Values{}
	q.Set("client_id", testClientID)
	q.Set("redirect_uri", testRedirect)
	q.Set("response_type", "code")
	q.Set("scope", scopes)
	q.Set("state", testState)
	q.Set("nonce", testNonce)
	if challenge != "" {
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", method)
	}
	resp, err := e.client.Get(e.srv.URL + e.endpoints["authorization_endpoint"] + "?" + q.Encode())
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/login?request_id=") {
		return "", resp
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("login url parse: %v", err)
	}
	return u.Query().Get("request_id"), resp
}

func (e *testEnv) login(t *testing.T, requestID string) LoginOutcome {
	t.Helper()
	out, err := e.storage.PasswordLogin(context.Background(), requestID, testEmail, testPassword)
	if err != nil {
		t.Fatalf("password login: %v", err)
	}
	if !out.Done || out.Result.SessionToken == "" {
		t.Fatalf("login not done: %+v", out)
	}
	return out
}

// callbackCode проходит /authorize/callback и возвращает code из редиректа.
func (e *testEnv) callbackCode(t *testing.T, requestID string) string {
	t.Helper()
	cbPath := e.endpoints["authorization_endpoint"] + "/callback"
	resp, err := e.client.Get(e.srv.URL + cbPath + "?id=" + url.QueryEscape(requestID))
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("callback status %d: %s", resp.StatusCode, body)
	}
	loc := resp.Header.Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("callback location: %v", err)
	}
	if u.Query().Get("state") != testState {
		t.Fatalf("callback state = %q, want %q (loc %s)", u.Query().Get("state"), testState, loc)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatalf("callback without code: %s", loc)
	}
	return code
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	Description  string `json:"error_description"`
}

func (e *testEnv) postToken(t *testing.T, form url.Values) (int, tokenResponse) {
	t.Helper()
	resp, err := e.client.PostForm(e.srv.URL+e.endpoints["token_endpoint"], form)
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

func (e *testEnv) exchangeCode(t *testing.T, code, verifier string) (int, tokenResponse) {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", testRedirect)
	form.Set("client_id", testClientID)
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	return e.postToken(t, form)
}

func (e *testEnv) refreshGrant(t *testing.T, refresh string) (int, tokenResponse) {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refresh)
	form.Set("client_id", testClientID)
	return e.postToken(t, form)
}

// fullFlow: authorize → stub login → callback → code exchange.
func (e *testEnv) fullFlow(t *testing.T, scopes string) tokenResponse {
	t.Helper()
	rid, resp := e.authorize(t, scopes, s256(testVerifier), "S256")
	if resp.StatusCode != http.StatusFound || rid == "" {
		t.Fatalf("authorize status %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	e.login(t, rid)
	code := e.callbackCode(t, rid)
	status, tr := e.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK {
		t.Fatalf("exchange status %d: %+v", status, tr)
	}
	if tr.AccessToken == "" || tr.IDToken == "" {
		t.Fatalf("tokens missing: %+v", tr)
	}
	return tr
}

func s256(verifier string) string {
	// Эквивалент oidc.NewSHACodeChallenge: base64url(sha256(verifier)).
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type jwtParts struct {
	Header  map[string]any
	Claims  map[string]any
	signing string
	sig     []byte
}

func parseJWT(t *testing.T, raw string) jwtParts {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt parts=%d", len(parts))
	}
	decode := func(s string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("jwt decode: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("jwt json: %v", err)
		}
		return m
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("jwt sig decode: %v", err)
	}
	return jwtParts{Header: decode(parts[0]), Claims: decode(parts[1]), signing: parts[0] + "." + parts[1], sig: sig}
}

func (e *testEnv) jwks(t *testing.T) []map[string]any {
	t.Helper()
	resp, err := e.client.Get(e.srv.URL + e.endpoints["jwks_uri"])
	if err != nil {
		t.Fatalf("jwks: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("jwks decode: %v", err)
	}
	return doc.Keys
}

func verifyJWTSignature(t *testing.T, jwt jwtParts, keys []map[string]any) {
	t.Helper()
	kid, _ := jwt.Header["kid"].(string)
	for _, k := range keys {
		if k["kid"] != kid {
			continue
		}
		if k["alg"] != "RS256" || k["kty"] != "RSA" || k["use"] != "sig" {
			t.Fatalf("jwks key alg/kty/use: %v", k)
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k["n"].(string))
		if err != nil {
			t.Fatalf("jwks n: %v", err)
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k["e"].(string))
		if err != nil {
			t.Fatalf("jwks e: %v", err)
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 | int(b)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}
		sum := sha256.Sum256([]byte(jwt.signing))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], jwt.sig); err != nil {
			t.Fatalf("signature verify: %v", err)
		}
		return
	}
	t.Fatalf("kid %q not in JWKS", kid)
}

func claimStr(c map[string]any, k string) string {
	v, _ := c[k].(string)
	return v
}
func claimFloat(c map[string]any, k string) float64 {
	v, _ := c[k].(float64)
	return v
}
func claimList(c map[string]any, k string) []string {
	switch v := c[k].(type) {
	case string:
		return []string{v}
	case []any:
		out := []string{}
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// --- discovery / JWKS / issuer ---

func TestDiscoveryContentAndIssuerNotFromHost(t *testing.T) {
	env := setupEnv(t, 0)
	req, err := http.NewRequest(http.MethodGet, env.srv.URL+"/.well-known/openid-configuration", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "evil.example.com"
	req.Header.Set("Forwarded", "host=evil2.example.com")
	req.Header.Set("X-Forwarded-Host", "evil3.example.com")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("discovery spoofed host: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if doc["issuer"] != testIssuer {
		t.Errorf("issuer = %v, want config %q (Host игнорируется)", doc["issuer"], testIssuer)
	}
	for _, k := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "end_session_endpoint"} {
		v, _ := doc[k].(string)
		if !strings.HasPrefix(v, testIssuer) {
			t.Errorf("%s = %q, want prefix %q", k, v, testIssuer)
		}
	}
	algs := claimList(doc, "id_token_signing_alg_values_supported")
	if len(algs) != 1 || algs[0] != "RS256" {
		t.Errorf("id_token_signing_alg_values_supported = %v, want [RS256]", algs)
	}
	methods := claimList(doc, "code_challenge_methods_supported")
	found := false
	for _, m := range methods {
		if m == "S256" {
			found = true
		}
	}
	if !found {
		t.Errorf("code_challenge_methods_supported = %v, want S256", methods)
	}
}

// --- основной флоу ---

func TestAuthorizeTokenFlow(t *testing.T) {
	env := setupEnv(t, 0)
	tr := env.fullFlow(t, defaultScopes)
	if tr.RefreshToken == "" {
		t.Fatal("refresh_token missing with offline_access")
	}
	if tr.ExpiresIn < 880 || tr.ExpiresIn > 900 {
		t.Errorf("expires_in = %d, want ~900 (15m)", tr.ExpiresIn)
	}

	keys := env.jwks(t)
	if len(keys) != 1 {
		t.Fatalf("jwks keys=%d, want 1", len(keys))
	}
	for _, priv := range []string{"d", "p", "q", "dp", "dq", "qi"} {
		if _, ok := keys[0][priv]; ok {
			t.Errorf("JWKS leaks private component %q", priv)
		}
	}
	if keys[0]["kid"] == nil || keys[0]["kid"] == "" {
		t.Error("JWKS kid empty")
	}

	at := parseJWT(t, tr.AccessToken)
	verifyJWTSignature(t, at, keys)
	if at.Header["alg"] != "RS256" {
		t.Errorf("access alg=%v, want RS256", at.Header["alg"])
	}
	// Отступление zitadel: typ=JWT (SignerFromKey хардкодит), не at+jwt.
	if at.Header["typ"] != "JWT" {
		t.Errorf("access typ=%v (ожидается документированный JWT zitadel)", at.Header["typ"])
	}
	if claimStr(at.Claims, "iss") != testIssuer {
		t.Errorf("access iss=%q", claimStr(at.Claims, "iss"))
	}
	if got := claimList(at.Claims, "aud"); len(got) != 1 || got[0] != testAudience {
		t.Errorf("access aud=%v, want [%s]", got, testAudience)
	}
	if claimStr(at.Claims, "sub") != env.user.Sub {
		t.Errorf("access sub=%q, want %q", claimStr(at.Claims, "sub"), env.user.Sub)
	}
	ttl := claimFloat(at.Claims, "exp") - claimFloat(at.Claims, "iat")
	if ttl < 880 || ttl > 900 {
		t.Errorf("access exp-iat=%v, want ~900s (15m)", ttl)
	}
	if claimStr(at.Claims, "client_id") != testClientID {
		t.Errorf("access client_id=%q", claimStr(at.Claims, "client_id"))
	}
	if claimStr(at.Claims, "scope") != defaultScopes {
		t.Errorf("access scope=%q, want %q", claimStr(at.Claims, "scope"), defaultScopes)
	}

	idt := parseJWT(t, tr.IDToken)
	verifyJWTSignature(t, idt, keys)
	if claimStr(idt.Claims, "iss") != testIssuer {
		t.Errorf("id iss=%q", claimStr(idt.Claims, "iss"))
	}
	if claimStr(idt.Claims, "nonce") != testNonce {
		t.Errorf("id nonce=%q, want %q", claimStr(idt.Claims, "nonce"), testNonce)
	}
	if claimStr(idt.Claims, "email") != testEmail {
		t.Errorf("id email=%q, want %q", claimStr(idt.Claims, "email"), testEmail)
	}
	if ev, ok := idt.Claims["email_verified"].(bool); !ok || !ev {
		t.Errorf("id email_verified=%v, want true", idt.Claims["email_verified"])
	}
	if _, hasScope := idt.Claims["scope"]; hasScope {
		t.Errorf("id_token unexpectedly has scope claim: %v", idt.Claims["scope"])
	}
	amr := claimList(idt.Claims, "amr")
	if len(amr) != 1 || amr[0] != "pwd" {
		t.Errorf("id amr=%v, want [pwd]", amr)
	}

	// userinfo: email только из-за scope email.
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+env.endpoints["userinfo_endpoint"], nil)
	req.Header.Set("Authorization", "Bearer "+tr.AccessToken)
	uresp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	defer func() { _ = uresp.Body.Close() }()
	var ui map[string]any
	if err := json.NewDecoder(uresp.Body).Decode(&ui); err != nil {
		t.Fatalf("userinfo decode: %v", err)
	}
	if ui["sub"] != env.user.Sub || ui["email"] != testEmail || ui["email_verified"] != true {
		t.Errorf("userinfo = %v", ui)
	}

	// introspection с basic auth публичного клиента.
	form := url.Values{"token": {tr.AccessToken}}
	ireq, _ := http.NewRequest(http.MethodPost, env.srv.URL+env.endpoints["introspection_endpoint"], strings.NewReader(form.Encode()))
	ireq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ireq.SetBasicAuth(testClientID, "ignored-public-secret")
	iresp, err := env.client.Do(ireq)
	if err != nil {
		t.Fatalf("introspect: %v", err)
	}
	defer func() { _ = iresp.Body.Close() }()
	var intro map[string]any
	_ = json.NewDecoder(iresp.Body).Decode(&intro)
	if intro["active"] != true {
		t.Errorf("introspection = %v (status %d)", intro, iresp.StatusCode)
	}
}

// --- reuse кода ---

func TestCodeReuseRevokesFamily(t *testing.T) {
	env := setupEnv(t, 0)
	env.cfg.AuthCodeGrace = time.Nanosecond
	env = env.restart(t)
	rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if rid == "" {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	out := env.login(t, rid)
	_ = out
	code := env.callbackCode(t, rid)
	status, tr := env.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK || tr.RefreshToken == "" {
		t.Fatalf("first exchange: %d %+v", status, tr)
	}
	family := env.fake.familyOf(tr.RefreshToken)
	if family == "" {
		t.Fatal("issued refresh token not in fake store")
	}
	// Повторное предъявление использованного кода.
	status, tr2 := env.exchangeCode(t, code, testVerifier)
	if status == http.StatusOK {
		t.Fatalf("code reuse unexpectedly succeeded: %+v", tr2)
	}
	if tr2.Error != "invalid_grant" {
		t.Errorf("reuse error=%q, want invalid_grant (%+v)", tr2.Error, tr2)
	}
	if !env.fake.familyAllRevoked(family) {
		t.Errorf("family %q not fully revoked after code reuse", family)
	}
	// Выданный refresh мёртв.
	status, _ = env.refreshGrant(t, tr.RefreshToken)
	if status == http.StatusOK {
		t.Error("refresh after code-reuse family revoke unexpectedly succeeded")
	}
}

// --- PKCE ---

func TestPKCEEnforced(t *testing.T) {
	env := setupEnv(t, 0)
	for name, tc := range map[string][2]string{
		"missing":   {"", ""},
		"plain":     {testVerifier, "plain"},
		"wrongcase": {s256(testVerifier), "s256"},
	} {
		rid, resp := env.authorize(t, "openid", tc[0], tc[1])
		if rid != "" {
			t.Errorf("%s: unexpectedly redirected to login (rid=%q)", name, rid)
		}
		if resp.StatusCode == http.StatusFound && strings.Contains(resp.Header.Get("Location"), "/login") {
			t.Errorf("%s: redirected to login despite bad PKCE", name)
		}
	}

	// Неверный verifier на /token.
	rid, _ := env.authorize(t, "openid offline_access", s256(testVerifier), "S256")
	if rid == "" {
		t.Fatal("valid authorize failed")
	}
	env.login(t, rid)
	code := env.callbackCode(t, rid)
	status, tr := env.exchangeCode(t, code, "wrong-verifier-wrong-verifier-wrong")
	if status == http.StatusOK {
		t.Errorf("wrong verifier unexpectedly succeeded: %+v", tr)
	}
	if tr.Error != "invalid_grant" {
		t.Errorf("wrong verifier error=%q, want invalid_grant", tr.Error)
	}
}

// --- refresh rotation / grace / reuse ---

func TestRefreshRotationAndGrace(t *testing.T) {
	env := setupEnv(t, 0) // grace 10s (дефолт)
	tr := env.fullFlow(t, defaultScopes)
	status, tr2 := env.refreshGrant(t, tr.RefreshToken)
	if status != http.StatusOK || tr2.RefreshToken == "" || tr2.RefreshToken == tr.RefreshToken {
		t.Fatalf("refresh: %d %+v", status, tr2)
	}
	// Reuse старого в пределах grace — store разрешает ещё одну ротацию.
	status, tr3 := env.refreshGrant(t, tr.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("grace reuse: %d %+v", status, tr3)
	}
	if tr3.RefreshToken == "" || tr3.RefreshToken == tr2.RefreshToken {
		t.Errorf("grace rotation token bad: %q", tr3.RefreshToken)
	}
}

func TestRefreshReuseAfterGraceRevokesFamily(t *testing.T) {
	env := setupEnv(t, 120*time.Millisecond)
	tr := env.fullFlow(t, defaultScopes)
	status, tr2 := env.refreshGrant(t, tr.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("refresh: %d %+v", status, tr2)
	}
	family := env.fake.familyOf(tr2.RefreshToken)
	time.Sleep(250 * time.Millisecond) // grace вышел
	status, tr3 := env.refreshGrant(t, tr.RefreshToken)
	if status == http.StatusOK {
		t.Fatalf("reuse after grace unexpectedly succeeded: %+v", tr3)
	}
	if !env.fake.familyAllRevoked(family) {
		t.Errorf("family not revoked after reuse-after-grace")
	}
	status, _ = env.refreshGrant(t, tr2.RefreshToken)
	if status == http.StatusOK {
		t.Error("newest token alive after family revoke")
	}
}

// --- без offline_access refresh не выдаётся и не осиротевает ---

func TestNoOfflineAccessNoOrphanRefresh(t *testing.T) {
	env := setupEnv(t, 0)
	tr := env.fullFlow(t, "openid email")
	if tr.RefreshToken != "" {
		t.Fatalf("refresh issued without offline_access: %q", tr.RefreshToken)
	}
	if env.fake.refreshTokenCount() != 1 {
		t.Fatalf("refresh tokens=%d, want 1 (login family, отозванная)", env.fake.refreshTokenCount())
	}
	for _, rt := range env.fake.refresh {
		if !rt.revoked {
			t.Error("orphan refresh token not revoked")
		}
	}
}

// --- TOTP-шаг ---

func TestTOTPLoginFlow(t *testing.T) {
	env := setupEnv(t, 0)
	ctx := context.Background()
	enr, err := env.brokerSvc.BeginTOTPEnrollment(ctx, env.user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	code1, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.brokerSvc.ConfirmTOTPEnrollment(ctx, env.user.Sub, code1); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}

	rid, _ := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if rid == "" {
		t.Fatal("authorize failed")
	}
	out, err := env.storage.PasswordLogin(ctx, rid, testEmail, testPassword)
	if err != nil {
		t.Fatalf("password login: %v", err)
	}
	if !out.TOTPRequired || out.Done {
		t.Fatalf("want TOTPRequired, got %+v", out)
	}
	if env.fake.sessionCount() != 0 {
		t.Fatal("session created before TOTP")
	}
	if _, err := env.storage.TOTPLogin(ctx, rid, "000000"); err == nil {
		t.Fatal("wrong TOTP code accepted")
	}
	if env.fake.sessionCount() != 0 {
		t.Fatal("session created after wrong TOTP")
	}
	// Следующий шаг: confirm уже потребил текущий timestep.
	code2, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	if err != nil {
		t.Fatal(err)
	}
	out2, err := env.storage.TOTPLogin(ctx, rid, code2)
	if err != nil {
		t.Fatalf("totp login: %v", err)
	}
	if !out2.Done {
		t.Fatalf("totp login not done: %+v", out2)
	}
	code := env.callbackCode(t, rid)
	status, tr := env.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d %+v", status, tr)
	}
	idt := parseJWT(t, tr.IDToken)
	amr := claimList(idt.Claims, "amr")
	hasOTP := false
	for _, v := range amr {
		if v == "otp" {
			hasOTP = true
		}
	}
	if !hasOTP {
		t.Errorf("id_token amr=%v, want otp (2FA учтён)", amr)
	}
}

// --- end_session ---

func TestEndSessionRevokes(t *testing.T) {
	env := setupEnv(t, 0)
	tr := env.fullFlow(t, defaultScopes)
	if env.fake.sessionCount() == 0 {
		t.Fatal("expected a login session")
	}
	q := url.Values{}
	q.Set("id_token_hint", tr.IDToken)
	q.Set("client_id", testClientID)
	q.Set("post_logout_redirect_uri", testPostOut)
	q.Set("state", "logout-state")
	resp, err := env.client.Get(env.srv.URL + env.endpoints["end_session_endpoint"] + "?" + q.Encode())
	if err != nil {
		t.Fatalf("end_session: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, testPostOut) || !strings.Contains(loc, "state=logout-state") {
		t.Fatalf("end_session status=%d loc=%q", resp.StatusCode, loc)
	}
	if env.fake.sessionCount() != 0 {
		t.Error("user sessions not revoked by end_session")
	}
	status, _ := env.refreshGrant(t, tr.RefreshToken)
	if status == http.StatusOK {
		t.Error("refresh token alive after end_session")
	}
	// Незарегистрированный post_logout_redirect_uri отклоняется.
	q2 := url.Values{}
	q2.Set("client_id", testClientID)
	q2.Set("post_logout_redirect_uri", "https://evil.example/out")
	resp2, err := env.client.Get(env.srv.URL + env.endpoints["end_session_endpoint"] + "?" + q2.Encode())
	if err != nil {
		t.Fatalf("end_session evil: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()
	if loc2 := resp2.Header.Get("Location"); strings.Contains(loc2, "evil.example") {
		t.Errorf("redirect to unregistered post_logout uri: %q", loc2)
	}
}

// --- параллельный первый старт ключа ---

func TestParallelFirstStartSingleActiveKey(t *testing.T) {
	fake := newFakeStore()
	kr := testKeyring(t)
	storage, err := NewStorage(Config{
		Issuer: testIssuer, Users: fake, Clients: fake, Keys: fake,
		Ephemeral: fake, Refresh: fake, Keyring: testOIDCKeyring{kr: kr},
	})
	if err != nil {
		t.Fatalf("storage: %v", err)
	}
	const n = 16
	kids := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := storage.EnsureSigningKey(context.Background()); err != nil {
				errs[i] = err
				return
			}
			k, err := storage.SigningKey(context.Background())
			if err != nil {
				errs[i] = err
				return
			}
			kids[i] = k.ID()
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d: %v", i, errs[i])
		}
		if kids[i] == "" || kids[i] != kids[0] {
			t.Fatalf("divergent kids: %v", kids)
		}
	}
	if got := fake.keyCreateCount(); got != 1 {
		t.Errorf("keys created=%d, want exactly 1", got)
	}
	keys, err := fake.SigningKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Status != "active" {
		t.Errorf("keys=%+v, want one active", keys)
	}
}

// --- валидация конфига ---

func TestConfigValidation(t *testing.T) {
	fake := newFakeStore()
	base := func() Config {
		return Config{Issuer: testIssuer, Users: fake, Clients: fake, Keys: fake,
			Ephemeral: fake, Refresh: fake, Keyring: testOIDCKeyring{kr: testKeyring(t)}}
	}
	if _, err := NewStorage(base()); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := map[string]func(*Config){
		"empty issuer":      func(c *Config) { c.Issuer = "" },
		"http issuer":       func(c *Config) { c.Issuer = "http://auth.example.com" },
		"code ttl too long": func(c *Config) { c.CodeTTL = 61 * time.Second },
		"code ttl negative": func(c *Config) { c.CodeTTL = -time.Second },
		"nil users":         func(c *Config) { c.Users = nil },
		"nil keyring":       func(c *Config) { c.Keyring = nil },
		"weak key":          func(c *Config) { c.SigningKeyBits = 1024 },
		"auth code grace":   func(c *Config) { c.AuthCodeGrace = -time.Second },
	}
	for name, mutate := range cases {
		cfg := base()
		mutate(&cfg)
		if _, err := NewStorage(cfg); err == nil {
			t.Errorf("%s: unexpectedly accepted", name)
		}
	}
	cfg := base()
	cfg.Issuer = "http://auth.example.com"
	cfg.AllowInsecure = true
	if _, err := NewStorage(cfg); err != nil {
		t.Errorf("http issuer with AllowInsecure rejected: %v", err)
	}
}

// --- незарегистрированный redirect_uri не получает редирект ---

func TestAuthorizeBadRedirectURI(t *testing.T) {
	env := setupEnv(t, 0)
	q := url.Values{}
	q.Set("client_id", testClientID)
	q.Set("redirect_uri", "https://evil.example/cb")
	q.Set("response_type", "code")
	q.Set("scope", "openid")
	q.Set("code_challenge", s256(testVerifier))
	q.Set("code_challenge_method", "S256")
	resp, err := env.client.Get(env.srv.URL + env.endpoints["authorization_endpoint"] + "?" + q.Encode())
	if err != nil {
		t.Fatalf("authorize evil redirect: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	if strings.Contains(loc, "evil.example") {
		t.Errorf("redirected to unregistered uri: %q (status %d)", loc, resp.StatusCode)
	}
}

// --- рестарт-персистентность (этап 6, поправка A) ------------------------------

// TestRestartRefreshGrantSurvives: refresh-токен, выданный до «рестарта»,
// проходит refresh_grant на новом инстансе Storage поверх тех же store'ов.
func TestRestartRefreshGrantSurvives(t *testing.T) {
	env := setupEnv(t, 120*time.Millisecond)
	tr := env.fullFlow(t, defaultScopes)
	if tr.RefreshToken == "" {
		t.Fatalf("no refresh token in code flow")
	}

	env2 := env.restart(t)
	status, tr2 := env2.refreshGrant(t, tr.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("refresh after restart: status %d: %+v", status, tr2)
	}
	if tr2.AccessToken == "" {
		t.Fatalf("refresh after restart: no access token")
	}
	if tr2.RefreshToken == "" || tr2.RefreshToken == tr.RefreshToken {
		t.Fatalf("refresh after restart: refresh not rotated: %q", tr2.RefreshToken)
	}

	// И новый refresh тоже ротируется (мета новой строки персистится).
	status, tr3 := env2.refreshGrant(t, tr2.RefreshToken)
	if status != http.StatusOK || tr3.RefreshToken == "" || tr3.RefreshToken == tr2.RefreshToken {
		t.Fatalf("second refresh after restart: status %d rotated=%v", status, tr3.RefreshToken != "" && tr3.RefreshToken != tr2.RefreshToken)
	}

	// Старый (уже ротированный) refresh после grace-окна = reuse =>
	// invalid_grant (grace короткий, 120мс).
	time.Sleep(250 * time.Millisecond)
	env3 := env2.restart(t)
	status, tr4 := env3.refreshGrant(t, tr.RefreshToken)
	if status == http.StatusOK {
		t.Fatalf("reused pre-restart refresh accepted after restart: %+v", tr4)
	}
}

// TestRestartCodeExchangeAndReuseRevokesFamily: код, выданный до рестарта,
// обменивается после рестарта (реконструкция из строки oauth_codes),
// повторное предъявление кода отзывает выданную семью.
func TestRestartCodeExchangeAndReuseRevokesFamily(t *testing.T) {
	env := setupEnv(t, 0)
	env.cfg.AuthCodeGrace = time.Nanosecond
	env = env.restart(t)
	rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if resp.StatusCode != http.StatusFound || rid == "" {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	env.login(t, rid)
	code := env.callbackCode(t, rid)

	// Рестарт: обмен кода на новом инстансе.
	env2 := env.restart(t)
	status, tr := env2.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK {
		t.Fatalf("exchange after restart: status %d: %+v", status, tr)
	}
	if tr.RefreshToken == "" {
		t.Fatalf("exchange after restart: no refresh token")
	}

	// Reuse того же кода — invalid_grant и отзыв только что выданной семьи.
	status2, tr2 := env2.exchangeCode(t, code, testVerifier)
	if status2 == http.StatusOK {
		t.Fatalf("code reuse after restart accepted: %+v", tr2)
	}
	status3, tr3 := env2.refreshGrant(t, tr.RefreshToken)
	if status3 == http.StatusOK {
		t.Fatalf("refresh of family issued for reused code still valid: %+v", tr3)
	}
}

// TestUserinfoEmailOnlyWithScope (поправка F): без scope email userinfo
// отдаёт только sub, email/email_verified отсутствуют.
func TestUserinfoEmailOnlyWithScope(t *testing.T) {
	env := setupEnv(t, 0)
	tr := env.fullFlow(t, "openid") // без email и offline_access

	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+env.endpoints["userinfo_endpoint"], nil)
	req.Header.Set("Authorization", "Bearer "+tr.AccessToken)
	uresp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	defer func() { _ = uresp.Body.Close() }()
	if uresp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(uresp.Body)
		t.Fatalf("userinfo status %d: %s", uresp.StatusCode, body)
	}
	var ui map[string]any
	if err := json.NewDecoder(uresp.Body).Decode(&ui); err != nil {
		t.Fatalf("userinfo decode: %v", err)
	}
	if ui["sub"] != env.user.Sub {
		t.Errorf("userinfo sub = %v, want %q", ui["sub"], env.user.Sub)
	}
	if _, ok := ui["email"]; ok {
		t.Errorf("userinfo email present without email scope: %v", ui["email"])
	}
	if _, ok := ui["email_verified"]; ok {
		t.Errorf("userinfo email_verified present without email scope: %v", ui["email_verified"])
	}
}

func TestAuthCodeGraceWindowAndConcurrentSubmit(t *testing.T) {
	t.Run("within-grace-no-revoke-after-grace-revokes", func(t *testing.T) {
		env := setupEnv(t, 0)
		var mu sync.Mutex
		now := time.Now()
		env.cfg.Now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		env.cfg.AuthCodeGrace = 10 * time.Second
		env = env.restart(t)

		rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
		if rid == "" {
			t.Fatalf("authorize status %d", resp.StatusCode)
		}
		env.login(t, rid)
		code := env.callbackCode(t, rid)

		status, tr := env.exchangeCode(t, code, testVerifier)
		if status != http.StatusOK || tr.RefreshToken == "" {
			t.Fatalf("first exchange: %d %+v", status, tr)
		}
		family := env.fake.familyOf(tr.RefreshToken)

		// Повторный submit в пределах grace-окна (5s < 10s): ошибка invalid_grant,
		// но семья НЕ отзывается.
		mu.Lock()
		now = now.Add(5 * time.Second)
		mu.Unlock()
		status2, tr2 := env.exchangeCode(t, code, testVerifier)
		if status2 == http.StatusOK || tr2.Error != "invalid_grant" {
			t.Fatalf("second exchange within grace: status=%d err=%q, want invalid_grant", status2, tr2.Error)
		}
		if env.fake.familyAllRevoked(family) {
			t.Fatalf("family %q was revoked within auth code grace window", family)
		}

		// Повторный submit ПОСЛЕ grace-окна (11s >= 10s): ошибка invalid_grant
		// И семья отзывается.
		mu.Lock()
		now = now.Add(6 * time.Second)
		mu.Unlock()
		status3, tr3 := env.exchangeCode(t, code, testVerifier)
		if status3 == http.StatusOK || tr3.Error != "invalid_grant" {
			t.Fatalf("third exchange after grace: status=%d err=%q, want invalid_grant", status3, tr3.Error)
		}
		if !env.fake.familyAllRevoked(family) {
			t.Fatalf("family %q was NOT revoked after auth code grace window", family)
		}
	})

	t.Run("concurrent-submit-within-grace", func(t *testing.T) {
		env := setupEnv(t, 0)
		rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
		if rid == "" {
			t.Fatalf("authorize status %d", resp.StatusCode)
		}
		env.login(t, rid)
		code := env.callbackCode(t, rid)

		const n = 8
		statuses := make([]int, n)
		tokens := make([]tokenResponse, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				statuses[i], tokens[i] = env.exchangeCode(t, code, testVerifier)
			}(i)
		}
		wg.Wait()

		okCount := 0
		var winnerRefresh string
		for i := 0; i < n; i++ {
			if statuses[i] == http.StatusOK {
				okCount++
				winnerRefresh = tokens[i].RefreshToken
			} else if tokens[i].Error != "invalid_grant" {
				t.Errorf("loser %d error=%q, want invalid_grant", i, tokens[i].Error)
			}
		}
		if okCount != 1 {
			t.Fatalf("concurrent exchange winners=%d, want 1", okCount)
		}
		status, tr := env.refreshGrant(t, winnerRefresh)
		if status != http.StatusOK || tr.RefreshToken == "" {
			t.Fatalf("winner refresh after concurrent double-submit failed: %d %+v", status, tr)
		}
	})
}

func TestSigningKeyRotationAndOverlap(t *testing.T) {
	fake := newFakeStore()
	kr := testKeyring(t)
	now := time.Now().Add(-65 * time.Minute)
	storage, err := NewStorage(Config{
		Issuer:         testIssuer,
		Users:          fake,
		Clients:        fake,
		Keys:           fake,
		Ephemeral:      fake,
		Refresh:        fake,
		Keyring:        testOIDCKeyring{kr: kr},
		SigningKeyTTL:  2 * time.Hour,
		AccessTokenTTL: 15 * time.Minute,
		IDTokenTTL:     15 * time.Minute,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	ctx := context.Background()
	if err := storage.EnsureSigningKey(ctx); err != nil {
		t.Fatalf("EnsureSigningKey: %v", err)
	}
	k1, err := storage.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey 1: %v", err)
	}
	// Через 30 минут (остаётся 1h30m > overlap 1h) — ротации нет.
	now = now.Add(30 * time.Minute)
	k1Again, err := storage.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey 1 again: %v", err)
	}
	if k1Again.ID() != k1.ID() {
		t.Fatalf("rotated too early: got %q, want %q", k1Again.ID(), k1.ID())
	}

	// Через ещё 31 минуту (остаётся 59m <= overlap 1h) — ротация active -> retired.
	now = now.Add(31 * time.Minute)
	k2, err := storage.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey 2: %v", err)
	}
	if k2.ID() == k1.ID() {
		t.Fatal("expected new signing key after entering overlap window")
	}
	if got := fake.keyCreateCount(); got != 2 {
		t.Fatalf("keyCreateCount=%d, want 2", got)
	}

	// KeySet (JWKS) должен содержать оба ключа: retired k1 и active k2.
	keySet, err := storage.KeySet(ctx)
	if err != nil {
		t.Fatalf("KeySet: %v", err)
	}
	if len(keySet) != 2 {
		t.Fatalf("KeySet len=%d, want 2 (retired + active)", len(keySet))
	}
}

func TestRevokeTokenRawRefreshClientCheck(t *testing.T) {
	env := setupEnv(t, 0)
	env.fake.mu.Lock()
	env.fake.clients["other-client"] = store.Client{
		ClientID:     "other-client",
		RedirectURIs: []string{testRedirect},
	}
	env.fake.mu.Unlock()

	tr := env.fullFlow(t, defaultScopes)
	ctx := context.Background()

	// Попытка отзыва чужим clientID — ErrInvalidClient, токен остаётся живым.
	if err := env.storage.RevokeToken(ctx, tr.RefreshToken, "", "other-client"); err == nil {
		t.Fatal("expected error revoking token with wrong clientID")
	}
	status, _ := env.refreshGrant(t, tr.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("refresh after rejected revoke failed: status %d", status)
	}
}

func (e *testEnv) postRevoke(t *testing.T, token, tokenTypeHint, clientID string) int {
	t.Helper()
	form := url.Values{}
	form.Set("token", token)
	if tokenTypeHint != "" {
		form.Set("token_type_hint", tokenTypeHint)
	}
	if clientID != "" {
		form.Set("client_id", clientID)
	}
	resp, err := e.client.PostForm(e.srv.URL+e.endpoints["revocation_endpoint"], form)
	if err != nil {
		t.Fatalf("revoke post: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode
}

func TestRevokeEndpointAndStorage(t *testing.T) {
	t.Run("http-revoke-raw-refresh-token", func(t *testing.T) {
		env := setupEnv(t, 0)
		tr := env.fullFlow(t, defaultScopes)

		if status := env.postRevoke(t, tr.RefreshToken, "refresh_token", testClientID); status != http.StatusOK {
			t.Fatalf("POST /oauth/revoke status = %d, want 200", status)
		}
		if status, _ := env.refreshGrant(t, tr.RefreshToken); status == http.StatusOK {
			t.Fatalf("refresh succeeded after /oauth/revoke")
		}
	})

	t.Run("http-revoke-wrong-client-rejected", func(t *testing.T) {
		env := setupEnv(t, 0)
		env.fake.mu.Lock()
		env.fake.clients["other-client"] = store.Client{
			ClientID:     "other-client",
			RedirectURIs: []string{testRedirect},
		}
		env.fake.mu.Unlock()

		tr := env.fullFlow(t, defaultScopes)
		if status := env.postRevoke(t, tr.RefreshToken, "refresh_token", "other-client"); status == http.StatusOK {
			t.Fatalf("POST /oauth/revoke with wrong client_id returned 200")
		}
		if status, _ := env.refreshGrant(t, tr.RefreshToken); status != http.StatusOK {
			t.Fatalf("refresh after rejected revoke failed: status %d", status)
		}
	})

	t.Run("storage-revoke-refresh-id-and-wrong-client", func(t *testing.T) {
		env := setupEnv(t, 0)
		env.fake.mu.Lock()
		env.fake.clients["other-client"] = store.Client{
			ClientID:     "other-client",
			RedirectURIs: []string{testRedirect},
		}
		env.fake.mu.Unlock()

		tr := env.fullFlow(t, defaultScopes)
		ctx := context.Background()
		tokenID := "refresh:" + tokenHashHex(tr.RefreshToken)

		if err := env.storage.RevokeToken(ctx, tokenID, "", "other-client"); err == nil {
			t.Fatal("expected error revoking refresh:<hex> with wrong clientID")
		}
		if err := env.storage.RevokeToken(ctx, tokenID, "", testClientID); err != nil {
			t.Fatalf("RevokeToken(refresh:<hex>): %v", err)
		}
		if status, _ := env.refreshGrant(t, tr.RefreshToken); status == http.StatusOK {
			t.Fatalf("refresh succeeded after RevokeToken(refresh:<hex>)")
		}
	})

	t.Run("storage-revoke-access-jti-and-unknown-token", func(t *testing.T) {
		env := setupEnv(t, 0)
		tr := env.fullFlow(t, defaultScopes)
		ctx := context.Background()

		at := parseJWT(t, tr.AccessToken)
		jti := claimStr(at.Claims, "jti")
		if jti == "" {
			t.Fatal("access token missing jti")
		}
		if env.storage.getAccessMeta(ctx, jti) == nil {
			t.Fatal("expected access meta before revoke")
		}
		if err := env.storage.RevokeToken(ctx, jti, "", testClientID); err != nil {
			t.Fatalf("RevokeToken(jti): %v", err)
		}
		if env.storage.getAccessMeta(ctx, jti) != nil {
			t.Fatal("expected access meta deleted after revoke")
		}
		// Отзыв access jti не отзывает refresh-семью.
		if status, _ := env.refreshGrant(t, tr.RefreshToken); status != http.StatusOK {
			t.Fatalf("refresh failed after access jti revoke: status %d", status)
		}

		// RFC 7009: неизвестный токен возвращает 200 OK / nil.
		if status := env.postRevoke(t, "unknown-opaque-token", "", testClientID); status != http.StatusOK {
			t.Fatalf("POST /oauth/revoke unknown token = %d, want 200", status)
		}
		if err := env.storage.RevokeToken(ctx, "unknown-opaque-token", "", testClientID); err != nil {
			t.Fatalf("RevokeToken(unknown): %v", err)
		}
	})
}

func TestSigningKeyRotationJWKSAndNewKeySigns(t *testing.T) {
	fake := newFakeStore()
	fake.clients[testClientID] = store.Client{
		ClientID:     testClientID,
		RedirectURIs: []string{testRedirect},
	}
	kr := testKeyring(t)
	hasher := testHasher(t)
	phc, err := hasher.Hash(context.Background(), testPassword)
	if err != nil {
		t.Fatalf("hash pw: %v", err)
	}
	email := testEmail
	user := fake.addUserDirect(store.User{
		EmailNormalized: &email, EmailVerified: true, PasswordHash: &phc,
	})

	bcfg := broker.DefaultConfig()
	bcfg.BaseURL = testIssuer
	bcfg.Mailer = fakeMailer{}
	bcfg.Users = fake
	bcfg.Sessions = fake
	bcfg.Refresh = fake
	bcfg.EmailTokens = fake
	bcfg.Totp = fake
	bcfg.BackupCodes = fake
	bcfg.Hasher = hasher
	bcfg.Keyring = testBrokerKeyring{kr: kr}
	svc, err := broker.NewAuthService(bcfg)
	if err != nil {
		t.Fatalf("broker: %v", err)
	}

	var mu sync.Mutex
	// Стартуем на -65m от wall-clock: NewProvider создаст k1 с ExpiresAt = +55m.
	// После сдвига к time.Now() (остаётся 55m <= 1h overlap) k1 ротируется в k2,
	// оба ключа валидны по wall-clock в fakeStore.SigningKeys, и fullFlow работает.
	now := time.Now().Add(-65 * time.Minute)
	cfg := Config{
		Issuer:         testIssuer,
		Audience:       testAudience,
		LoginURL:       "/login",
		Broker:         svc,
		Users:          fake,
		Clients:        fake,
		Keys:           fake,
		Ephemeral:      fake,
		Sessions:       fake,
		Refresh:        fake,
		Runtime:        fake,
		Keyring:        testOIDCKeyring{kr: kr},
		SigningKeyTTL:  2 * time.Hour,
		AccessTokenTTL: 15 * time.Minute,
		IDTokenTTL:     15 * time.Minute,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	}
	provider, storage, err := NewProvider(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	srv := httptest.NewServer(provider)
	t.Cleanup(srv.Close)
	env := &testEnv{
		fake: fake, storage: storage, brokerSvc: svc, keyring: kr,
		hasher: hasher, srv: srv, user: user, cfg: cfg,
		client: &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	env.endpoints = env.discovery(t)

	k1, err := storage.SigningKey(context.Background())
	if err != nil {
		t.Fatalf("SigningKey 1: %v", err)
	}
	kid1 := k1.ID()
	keys1 := env.jwks(t)
	if len(keys1) != 1 || keys1[0]["kid"] != kid1 {
		t.Fatalf("initial JWKS = %v, want single key %q", keys1, kid1)
	}

	// Сдвиг в окно overlap (остаётся 55m <= 1h): следующий токен подписывается новым ключом,
	// а старый (retired) остаётся в JWKS.
	mu.Lock()
	now = now.Add(65 * time.Minute)
	mu.Unlock()

	tr2 := env.fullFlow(t, defaultScopes)
	idt2 := parseJWT(t, tr2.IDToken)
	kid2, _ := idt2.Header["kid"].(string)
	if kid2 == "" || kid2 == kid1 {
		t.Fatalf("expected rotated signing kid != %q, got %q", kid1, kid2)
	}
	keys2 := env.jwks(t)
	if len(keys2) != 2 {
		t.Fatalf("rotated JWKS len=%d, want 2 (retired + active)", len(keys2))
	}
	verifyJWTSignature(t, idt2, keys2)
}

func TestAuthReqAndCodeTTLExpirationViaNow(t *testing.T) {
	t.Run("authReqTTL-expired", func(t *testing.T) {
		env := setupEnv(t, 0)
		var mu sync.Mutex
		now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
		env.cfg.Now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		env.cfg.AuthRequestTTL = 5 * time.Minute
		env = env.restart(t)

		rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
		if rid == "" {
			t.Fatalf("authorize status %d", resp.StatusCode)
		}
		ctx := context.Background()
		if _, err := env.storage.AuthRequestByID(ctx, rid); err != nil {
			t.Fatalf("AuthRequestByID before expiry: %v", err)
		}

		mu.Lock()
		now = now.Add(6 * time.Minute)
		mu.Unlock()
		if _, err := env.storage.AuthRequestByID(ctx, rid); err == nil {
			t.Fatal("expected AuthRequestByID to fail after authReqTTL")
		}
	})

	t.Run("codeTTL-expired", func(t *testing.T) {
		env := setupEnv(t, 0)
		var mu sync.Mutex
		// SaveAuthCode вычисляет ExpiresAt = Config.Now() + CodeTTL.
		// Ставим Config.Now() на 60s в прошлое при CodeTTL=30s — код истекает
		// по виртуальным часам до обмена на /token.
		now := time.Now().Add(-60 * time.Second)
		env.cfg.Now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		env.cfg.CodeTTL = 30 * time.Second
		env = env.restart(t)

		rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
		if rid == "" {
			t.Fatalf("authorize status %d", resp.StatusCode)
		}
		env.login(t, rid)
		code := env.callbackCode(t, rid)

		status, tr := env.exchangeCode(t, code, testVerifier)
		if status == http.StatusOK || tr.Error != "invalid_grant" {
			t.Fatalf("expired code exchange: status=%d err=%q, want invalid_grant", status, tr.Error)
		}
	})
}

func TestAMROTPDroppedOnRestart(t *testing.T) {
	env := setupEnv(t, 0)
	ctx := context.Background()
	enr, err := env.brokerSvc.BeginTOTPEnrollment(ctx, env.user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	code1, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.brokerSvc.ConfirmTOTPEnrollment(ctx, env.user.Sub, code1); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}

	rid, _ := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if rid == "" {
		t.Fatal("authorize failed")
	}
	if _, err := env.storage.PasswordLogin(ctx, rid, testEmail, testPassword); err != nil {
		t.Fatalf("password login: %v", err)
	}
	code2, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	if err != nil {
		t.Fatal(err)
	}
	out2, err := env.storage.TOTPLogin(ctx, rid, code2)
	if err != nil || !out2.Done {
		t.Fatalf("totp login: out=%+v err=%v", out2, err)
	}
	code := env.callbackCode(t, rid)

	// Рестарт до /token: stateFromAuthCode восстанавливает состояние из БД
	// с дефолтным amr=[pwd] (otp теряется).
	env2 := env.restart(t)
	status, tr := env2.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK {
		t.Fatalf("exchange after restart: %d %+v", status, tr)
	}
	idt := parseJWT(t, tr.IDToken)
	amr := claimList(idt.Claims, "amr")
	hasPWD, hasOTP := false, false
	for _, v := range amr {
		if v == "pwd" {
			hasPWD = true
		}
		if v == "otp" {
			hasOTP = true
		}
	}
	if !hasPWD || hasOTP {
		t.Errorf("id_token amr after restart = %v, want [pwd] without otp", amr)
	}
}

type shortDeriveKeyring struct{ EnvelopeKeyring }

func (shortDeriveKeyring) DeriveKey(string, string) ([]byte, error) { return []byte("short"), nil }

func TestPublicInterfacesEnvelopeCompatibility(t *testing.T) {
	if PurposeSigningKey != icrypto.PurposeSigningKey {
		t.Fatalf("PurposeSigningKey = %q, want %q", PurposeSigningKey, icrypto.PurposeSigningKey)
	}
	if PurposeOPCrypto != "op-crypto" {
		t.Fatalf("PurposeOPCrypto = %q, want op-crypto", PurposeOPCrypto)
	}

	rawKR, err := icrypto.NewKeyring(map[string][]byte{"compat-k1": []byte("01234567890123456789012345678901")}, "compat-k1")
	if err != nil {
		t.Fatalf("raw keyring: %v", err)
	}
	fake := newFakeStore()
	storage, err := NewStorage(Config{
		Issuer:    testIssuer,
		Users:     fake,
		Clients:   fake,
		Keys:      fake,
		Ephemeral: fake,
		Refresh:   fake,
		Keyring:   testOIDCKeyring{kr: rawKR},
	})
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}

	// Derived OP crypto key must match raw *icrypto.Keyring.DeriveKey byte-for-byte.
	wantSub, err := rawKR.DeriveKey("op-crypto", rawKR.ActiveKeyID())
	if err != nil {
		t.Fatalf("raw derive key: %v", err)
	}
	if !bytes.Equal(storage.cfg.cryptoKey[:], wantSub) {
		t.Fatalf("derived cryptoKey mismatch")
	}

	// Signing key encrypted via EnvelopeKeyring must decrypt byte-for-byte with raw *icrypto.Keyring.
	ctx := context.Background()
	if err := storage.EnsureSigningKey(ctx); err != nil {
		t.Fatalf("EnsureSigningKey: %v", err)
	}
	sk, err := fake.ActiveSigningKey(ctx)
	if err != nil {
		t.Fatalf("ActiveSigningKey: %v", err)
	}
	rawAAD, err := icrypto.NewPurposeAAD("signing-key:" + sk.KID)
	if err != nil {
		t.Fatalf("raw aad: %v", err)
	}
	pemBytes, err := rawKR.Decrypt(icrypto.PurposeSigningKey, rawAAD, sk.PrivateKeyEnc)
	if err != nil {
		t.Fatalf("raw decrypt signing key: %v", err)
	}
	if !bytes.Contains(pemBytes, []byte("BEGIN PRIVATE KEY")) {
		t.Fatalf("decrypted signing key is not PKCS8 PEM: %q", string(pemBytes[:min(len(pemBytes), 32)]))
	}

	// Short derived key from custom EnvelopeKeyring must be rejected fail-fast.
	_, err = NewStorage(Config{
		Issuer:    testIssuer,
		Users:     fake,
		Clients:   fake,
		Keys:      fake,
		Ephemeral: fake,
		Refresh:   fake,
		Keyring:   shortDeriveKeyring{EnvelopeKeyring: testOIDCKeyring{kr: rawKR}},
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("short derived key err = %v, want ErrInvalidConfig", err)
	}
}

func (e *testEnv) authorizeClient(t *testing.T, clientID, redirectURI, scopes string) (string, *http.Response) {
	t.Helper()
	q := url.Values{}
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", scopes)
	q.Set("state", testState)
	q.Set("nonce", testNonce)
	q.Set("code_challenge", s256(testVerifier))
	q.Set("code_challenge_method", "S256")
	resp, err := e.client.Get(e.srv.URL + e.endpoints["authorization_endpoint"] + "?" + q.Encode())
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/login?request_id=") {
		return "", resp
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("login url parse: %v", err)
	}
	return u.Query().Get("request_id"), resp
}

func (e *testEnv) callbackRedirect(t *testing.T, requestID string) string {
	t.Helper()
	cbPath := e.endpoints["authorization_endpoint"] + "/callback"
	resp, err := e.client.Get(e.srv.URL + cbPath + "?id=" + url.QueryEscape(requestID))
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("callback status %d: %s", resp.StatusCode, body)
	}
	return resp.Header.Get("Location")
}

func TestIDTokenEmailScopeFilteringAndAccessTokenScope(t *testing.T) {
	t.Run("openid-without-email-omits-email-from-id-token", func(t *testing.T) {
		env := setupEnv(t, 0)
		tr := env.fullFlow(t, "openid")
		idt := parseJWT(t, tr.IDToken)
		if _, ok := idt.Claims["email"]; ok {
			t.Errorf("id_token email present without email scope: %v", idt.Claims["email"])
		}
		if _, ok := idt.Claims["email_verified"]; ok {
			t.Errorf("id_token email_verified present without email scope: %v", idt.Claims["email_verified"])
		}
		at := parseJWT(t, tr.AccessToken)
		if got := claimStr(at.Claims, "scope"); got != "openid" {
			t.Errorf("access scope = %q, want %q", got, "openid")
		}
	})

	t.Run("refresh-preserves-access-token-scope", func(t *testing.T) {
		env := setupEnv(t, 0)
		const scopes = "openid profile email offline_access"
		tr := env.fullFlow(t, scopes)
		status, tr2 := env.refreshGrant(t, tr.RefreshToken)
		if status != http.StatusOK {
			t.Fatalf("refresh: %d %+v", status, tr2)
		}
		at2 := parseJWT(t, tr2.AccessToken)
		if got := claimStr(at2.Claims, "scope"); got != scopes {
			t.Errorf("refreshed access scope = %q, want %q", got, scopes)
		}
		idt2 := parseJWT(t, tr2.IDToken)
		if _, hasScope := idt2.Claims["scope"]; hasScope {
			t.Errorf("refreshed id_token unexpectedly has scope: %v", idt2.Claims["scope"])
		}
		if claimStr(idt2.Claims, "email") != testEmail {
			t.Errorf("refreshed id_token email = %q, want %q", claimStr(idt2.Claims, "email"), testEmail)
		}
	})

	t.Run("GetPrivateClaimsFromRequest-unit", func(t *testing.T) {
		env := setupEnv(t, 0)
		ctx := context.Background()
		got, err := env.storage.GetPrivateClaimsFromRequest(ctx, nil, nil)
		if err != nil || got != nil {
			t.Fatalf("nil request: got=%v err=%v, want nil, nil", got, err)
		}
		emptyReq := &refreshTokenRequest{}
		got, err = env.storage.GetPrivateClaimsFromRequest(ctx, emptyReq, nil)
		if err != nil || got != nil {
			t.Fatalf("empty scopes: got=%v err=%v, want nil, nil", got, err)
		}
		req := &refreshTokenRequest{scopes: []string{"openid", "profile", "email"}}
		got, err = env.storage.GetPrivateClaimsFromRequest(ctx, req, nil)
		if err != nil {
			t.Fatalf("GetPrivateClaimsFromRequest: %v", err)
		}
		if got["scope"] != "openid profile email" {
			t.Fatalf("scope claim = %v, want %q", got["scope"], "openid profile email")
		}
		dupReq := &refreshTokenRequest{scopes: []string{"", "openid", "openid", "email", "", "openid", "profile", "email"}}
		got, err = env.storage.GetPrivateClaimsFromRequest(ctx, dupReq, nil)
		if err != nil {
			t.Fatalf("GetPrivateClaimsFromRequest (dedup): %v", err)
		}
		if got["scope"] != "openid email profile" {
			t.Fatalf("dedup scope claim = %v, want %q", got["scope"], "openid email profile")
		}
		onlyEmptyReq := &refreshTokenRequest{scopes: []string{"", ""}}
		got, err = env.storage.GetPrivateClaimsFromRequest(ctx, onlyEmptyReq, nil)
		if err != nil || got != nil {
			t.Fatalf("only empty scopes: got=%v err=%v, want nil, nil", got, err)
		}
	})

	t.Run("duplicate-requested-scopes-deduplicated-in-access-token", func(t *testing.T) {
		env := setupEnv(t, 0)
		tr := env.fullFlow(t, "openid openid email")
		at := parseJWT(t, tr.AccessToken)
		if got := claimStr(at.Claims, "scope"); got != "openid email" {
			t.Errorf("access scope = %q, want %q", got, "openid email")
		}
	})
}

func TestClientApplicationTypeAndNativeRedirects(t *testing.T) {
	if got := newOPClient(store.Client{ApplicationType: "native"}, "/login", time.Minute, nil).ApplicationType(); got != op.ApplicationTypeNative {
		t.Errorf("native ApplicationType = %v, want ApplicationTypeNative", got)
	}
	if got := newOPClient(store.Client{ApplicationType: "web"}, "/login", time.Minute, nil).ApplicationType(); got != op.ApplicationTypeWeb {
		t.Errorf("web ApplicationType = %v, want ApplicationTypeWeb", got)
	}
	if got := newOPClient(store.Client{}, "/login", time.Minute, nil).ApplicationType(); got != op.ApplicationTypeWeb {
		t.Errorf("empty ApplicationType = %v, want ApplicationTypeWeb", got)
	}

	env := setupEnv(t, 0)
	env.fake.mu.Lock()
	env.fake.clients["native-client"] = store.Client{
		ClientID:        "native-client",
		RedirectURIs:    []string{"scoreomr://auth/callback", "http://127.0.0.1/cb"},
		ApplicationType: "native",
	}
	env.fake.clients["web-custom-scheme"] = store.Client{
		ClientID:        "web-custom-scheme",
		RedirectURIs:    []string{"scoreomr://auth/callback"},
		ApplicationType: "web",
	}
	env.fake.mu.Unlock()

	for _, redir := range []string{"scoreomr://auth/callback", "http://127.0.0.1:54321/cb"} {
		rid, resp := env.authorizeClient(t, "native-client", redir, "openid profile email")
		if resp.StatusCode != http.StatusFound || rid == "" {
			t.Fatalf("native authorize (%s): status=%d loc=%q", redir, resp.StatusCode, resp.Header.Get("Location"))
		}
		env.login(t, rid)
		loc := env.callbackRedirect(t, rid)
		if !strings.HasPrefix(loc, redir+"?") {
			t.Fatalf("native callback loc=%q, want prefix %q", loc, redir+"?")
		}
		u, err := url.Parse(loc)
		if err != nil {
			t.Fatalf("parse callback loc: %v", err)
		}
		code := u.Query().Get("code")
		if code == "" {
			t.Fatalf("native callback missing code: %q", loc)
		}
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {redir},
			"client_id":     {"native-client"},
			"code_verifier": {testVerifier},
		}
		status, tr := env.postToken(t, form)
		if status != http.StatusOK {
			t.Fatalf("native token exchange (%s): %d %+v", redir, status, tr)
		}
		at := parseJWT(t, tr.AccessToken)
		if claimStr(at.Claims, "scope") != "openid profile email" {
			t.Errorf("native access scope=%q, want %q", claimStr(at.Claims, "scope"), "openid profile email")
		}
		idt := parseJWT(t, tr.IDToken)
		if claimStr(idt.Claims, "email") != testEmail {
			t.Errorf("native id_token email=%q, want %q", claimStr(idt.Claims, "email"), testEmail)
		}
	}

	rid, resp := env.authorizeClient(t, "web-custom-scheme", "scoreomr://auth/callback", "openid")
	if rid != "" || (resp.StatusCode == http.StatusFound && strings.Contains(resp.Header.Get("Location"), "/login")) {
		t.Errorf("web client unexpectedly allowed custom scheme redirect: status=%d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
}
