package broker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/store"
)

// --- Fake store: один фейк на все интерфейсы store (broker-тесты по задаче).

type fakeStore struct {
	mu sync.Mutex

	nextID    int64
	users     map[int64]store.User
	sessions  map[string]store.Session // by hash string
	refresh   map[string]*fakeRefresh
	emailToks map[string]*fakeEmailToken
	backup    map[int64]map[string]bool // userID -> set of hash strings
	fed       map[string]int64          // provider\x00subject -> userID
	links     []string

	revokedSessions []int64
	revokedRefresh  []int64
}

type fakeRefresh struct {
	family  string
	userID  int64
	revoked bool
}

type fakeEmailToken struct {
	userID  int64
	kind    store.EmailTokenKind
	used    bool
	expires time.Time
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		users:     map[int64]store.User{},
		sessions:  map[string]store.Session{},
		refresh:   map[string]*fakeRefresh{},
		emailToks: map[string]*fakeEmailToken{},
		backup:    map[int64]map[string]bool{},
		fed:       map[string]int64{},
	}
}

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return hex.EncodeToString(b)
}

func randHexStr(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (f *fakeStore) CreateUser(_ context.Context, u store.NewUser) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, existing := range f.users {
		if existing.DeletedAt == nil && existing.EmailNormalized != nil && *existing.EmailNormalized == u.EmailNormalized {
			return store.User{}, store.ErrEmailExists
		}
	}
	f.nextID++
	email := u.EmailNormalized
	ph := u.PasswordHash
	// Sub из NewUser сохраняется как есть (SubjectAsLocalSub); пустой —
	// генерируем случайный, как store.
	sub := u.Sub
	if sub == "" {
		sub = fmt.Sprintf("sub-%d-%s", f.nextID, randHexStr(4))
	}
	user := store.User{
		ID:              f.nextID,
		Sub:             sub,
		EmailNormalized: &email,
		PasswordHash:    &ph,
		CreatedAt:       time.Now(),
		UpdatedAt:       time.Now(),
	}
	f.users[user.ID] = user
	return user, nil
}

func (f *fakeStore) UserByEmail(_ context.Context, email string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.DeletedAt == nil && u.EmailNormalized != nil && *u.EmailNormalized == email {
			return u, nil
		}
	}
	return store.User{}, store.ErrNotFound
}

func (f *fakeStore) UserBySub(_ context.Context, sub string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.DeletedAt == nil && u.Sub == sub {
			return u, nil
		}
	}
	return store.User{}, store.ErrNotFound
}

// UserByID — этап 5: интерфейс UserStore расширен.
func (f *fakeStore) UserByID(_ context.Context, userID int64) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok || u.DeletedAt != nil {
		return store.User{}, store.ErrNotFound
	}
	return u, nil
}

func (f *fakeStore) SetEmailVerified(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.EmailVerified = true
	f.users[userID] = u
	return nil
}

func (f *fakeStore) UpdatePasswordHash(_ context.Context, userID int64, phc string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.PasswordHash = &phc
	f.users[userID] = u
	return nil
}

func (f *fakeStore) SoftDeleteUser(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	now := time.Now()
	u.DeletedAt = &now
	f.users[userID] = u
	return nil
}

func (f *fakeStore) CreateSession(_ context.Context, s store.NewSession) (store.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sess := store.Session{Sub: s.Sub, AuthTime: s.AuthTime, LastSeenAt: s.AuthTime, ExpiresAt: s.ExpiresAt}
	f.sessions[string(s.TokenHash)] = sess
	return sess, nil
}

func (f *fakeStore) SessionByTokenHash(_ context.Context, hash []byte) (store.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sess, ok := f.sessions[string(hash)]
	if !ok {
		return store.Session{}, store.ErrNotFound
	}
	return sess, nil
}

func (f *fakeStore) RotateSession(_ context.Context, oldHash, newHash []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	sess, ok := f.sessions[string(oldHash)]
	if !ok {
		return store.ErrNotFound
	}
	delete(f.sessions, string(oldHash))
	f.sessions[string(newHash)] = sess
	return nil
}

func (f *fakeStore) RevokeUserSessions(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokedSessions = append(f.revokedSessions, userID)
	sub := f.users[userID].Sub
	for h, sess := range f.sessions {
		if sess.Sub == sub {
			delete(f.sessions, h)
		}
	}
	return nil
}

func fakeToken(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func (f *fakeStore) CreateRefreshFamily(_ context.Context, userID int64, _ time.Duration) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	family := fakeToken("fam-")
	token := fakeToken("refresh-")
	f.refresh[string(store.HashToken(token))] = &fakeRefresh{family: family, userID: userID}
	return family, token, nil
}

func (f *fakeStore) RotateRefreshToken(_ context.Context, oldToken string, _, _ time.Duration) (string, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old, ok := f.refresh[string(store.HashToken(oldToken))]
	if !ok || old.revoked {
		return "", 0, store.ErrNotFound
	}
	old.revoked = true
	newToken := fakeToken("refresh-")
	f.refresh[string(store.HashToken(newToken))] = &fakeRefresh{family: old.family, userID: old.userID}
	return newToken, old.userID, nil
}

func (f *fakeStore) RevokeRefreshToken(_ context.Context, token string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if rt, ok := f.refresh[string(store.HashToken(token))]; ok {
		rt.revoked = true
	}
	return nil
}

func (f *fakeStore) RevokeUserRefreshTokens(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokedRefresh = append(f.revokedRefresh, userID)
	for _, rt := range f.refresh {
		if rt.userID == userID {
			rt.revoked = true
		}
	}
	return nil
}

// RevokeRefreshFamily — этап 5: интерфейс RefreshStore расширен.
func (f *fakeStore) RevokeRefreshFamily(_ context.Context, familyID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rt := range f.refresh {
		if rt.family == familyID {
			rt.revoked = true
		}
	}
	return nil
}

func (f *fakeStore) CleanupExpired(_ context.Context) error { return nil }

func (f *fakeStore) CleanupExpiredEmailTokens(_ context.Context) error { return nil }

func (f *fakeStore) Issue(_ context.Context, userID int64, kind store.EmailTokenKind) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	token := fakeToken("tok-")
	f.emailToks[string(store.HashToken(token))] = &fakeEmailToken{userID: userID, kind: kind, expires: time.Now().Add(time.Hour)}
	return token, nil
}

func (f *fakeStore) Consume(_ context.Context, kind store.EmailTokenKind, token string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	et, ok := f.emailToks[string(store.HashToken(token))]
	if !ok || et.used || et.kind != kind || time.Now().After(et.expires) {
		return 0, store.ErrNotFound
	}
	et.used = true
	return et.userID, nil
}

// TotpStore (fake).
func (f *fakeStore) RegisterTOTPFailure(_ context.Context, userID int64, maxAttempts int, lockout time.Duration) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return false, store.ErrNotFound
	}
	now := time.Now()
	if u.TotpLockedUntil != nil && u.TotpLockedUntil.After(now) {
		return true, nil
	}
	u.TotpFailedAttempts++
	locked := u.TotpFailedAttempts >= maxAttempts
	if locked {
		until := now.Add(lockout)
		u.TotpLockedUntil = &until
	}
	f.users[userID] = u
	return locked, nil
}

func (f *fakeStore) ClearTOTPFailures(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.TotpFailedAttempts = 0
	u.TotpLockedUntil = nil
	f.users[userID] = u
	return nil
}

func (f *fakeStore) UpdateTOTPLastTimestep(_ context.Context, userID int64, timestep int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok || timestep <= u.TotpLastTimestep {
		return store.ErrTOTPReplay
	}
	u.TotpLastTimestep = timestep
	f.users[userID] = u
	return nil
}

func (f *fakeStore) SetTOTPSecret(_ context.Context, userID int64, secretEnc []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.TotpSecretEnc = secretEnc
	f.users[userID] = u
	return nil
}

func (f *fakeStore) EnableTOTP(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.TotpEnabled = true
	f.users[userID] = u
	return nil
}

func (f *fakeStore) SetBackupCodeHashes(_ context.Context, userID int64, hashes [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	set := map[string]bool{}
	for _, h := range hashes {
		set[string(h)] = true
	}
	f.backup[userID] = set
	return nil
}

func (f *fakeStore) ConsumeBackupCode(_ context.Context, userID int64, codeHash []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	set, ok := f.backup[userID]
	if !ok || !set[string(codeHash)] {
		return store.ErrNotFound
	}
	delete(set, string(codeHash))
	return nil
}

// FederatedIdentityStore (fake).
func (f *fakeStore) UserByFederatedIdentity(_ context.Context, provider, subject string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	uid, ok := f.fed[provider+"\x00"+subject]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	u, ok := f.users[uid]
	if !ok || u.DeletedAt != nil {
		return store.User{}, store.ErrNotFound
	}
	return u, nil
}

func (f *fakeStore) LinkFederatedIdentity(_ context.Context, userID int64, provider, subject string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := provider + "\x00" + subject
	if existing, ok := f.fed[key]; ok && existing != userID {
		return fmt.Errorf("fake: already linked to another user")
	}
	if _, ok := f.fed[key]; !ok {
		f.links = append(f.links, provider+":"+subject)
	}
	f.fed[key] = userID
	return nil
}

// helpers проверки состояния фейка.
func (f *fakeStore) sessionCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sessions)
}

func (f *fakeStore) refreshFamilyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := map[string]bool{}
	for _, rt := range f.refresh {
		seen[rt.family] = true
	}
	return len(seen)
}

func (f *fakeStore) userByEmailDirect(email string) (store.User, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.EmailNormalized != nil && *u.EmailNormalized == email {
			return u, true
		}
	}
	return store.User{}, false
}

func (f *fakeStore) backupHashCount(userID int64) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.backup[userID])
}

// --- Fake mailer -----------------------------------------------------------

type fakeMail struct {
	kind string // confirm|reset
	to   string
	url  string
}

type fakeMailer struct {
	mu   sync.Mutex
	mail []fakeMail
	err  error // если задан — отправка падает
}

func (m *fakeMailer) SendEmailConfirmation(_ context.Context, to, actionURL string) error {
	if m.err != nil {
		return m.err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mail = append(m.mail, fakeMail{kind: "confirm", to: to, url: actionURL})
	return nil
}

func (m *fakeMailer) SendPasswordReset(_ context.Context, to, actionURL string) error {
	if m.err != nil {
		return m.err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mail = append(m.mail, fakeMail{kind: "reset", to: to, url: actionURL})
	return nil
}

func (m *fakeMailer) find(kind string) []fakeMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []fakeMail
	for _, mm := range m.mail {
		if mm.kind == kind {
			out = append(out, mm)
		}
	}
	return out
}

func tokenFromActionURL(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse action url %q: %v", raw, err)
	}
	tok := u.Query().Get("token")
	if tok == "" {
		t.Fatalf("no token in action url %q", raw)
	}
	return tok
}

// --- test clock ------------------------------------------------------------

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func fastHasher(t *testing.T, memory uint32) *crypto.PasswordHasher {
	t.Helper()
	h, err := crypto.NewPasswordHasher(crypto.PasswordParams{
		Memory: memory, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32,
	}, 2)
	if err != nil {
		t.Fatalf("hasher: %v", err)
	}
	return h
}

type cryptoKeyringAdapter struct{ kr *crypto.Keyring }

func (a cryptoKeyringAdapter) Encrypt(purpose string, aad AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, crypto.AAD(aad), plaintext)
}

func (a cryptoKeyringAdapter) Decrypt(purpose string, aad AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, crypto.AAD(aad), envelope)
}

func testKeyring(t *testing.T) EnvelopeKeyring {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	kr, err := crypto.NewKeyring(map[string][]byte{"test-k1": key}, "test-k1")
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	return cryptoKeyringAdapter{kr: kr}
}

type testEnv struct {
	svc   *AuthService
	fake  *fakeStore
	mail  *fakeMailer
	clock *testClock
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	fake := newFakeStore()
	mail := &fakeMailer{}
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	cfg := DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	cfg.Mailer = mail
	cfg.Users = fake
	cfg.Sessions = fake
	cfg.Refresh = fake
	cfg.EmailTokens = fake
	cfg.Totp = fake
	cfg.BackupCodes = fake
	cfg.Federated = fake
	cfg.Hasher = fastHasher(t, 64)
	cfg.Keyring = testKeyring(t)
	cfg.Now = clock.Now
	svc, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("NewAuthService: %v", err)
	}
	return &testEnv{svc: svc, fake: fake, mail: mail, clock: clock}
}

func (e *testEnv) registerConfirmed(t *testing.T, email, password string) store.User {
	t.Helper()
	ctx := context.Background()
	if err := e.svc.Register(ctx, email, password); err != nil {
		t.Fatalf("register: %v", err)
	}
	mails := e.mail.find("confirm")
	token := tokenFromActionURL(t, mails[len(mails)-1].url)
	if err := e.svc.ConfirmEmail(ctx, token); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	u, ok := e.fake.userByEmailDirect(strings.ToLower(email))
	if !ok {
		t.Fatalf("user %s not in fake", email)
	}
	return u
}

func wrongTOTCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	valid := map[string]bool{}
	for _, delta := range []int64{-1, 0, 1} {
		c, err := totp.CodeAt(secret, totp.Timestep(at)+delta)
		if err != nil {
			t.Fatalf("code at: %v", err)
		}
		valid[c] = true
	}
	for _, cand := range []string{"000000", "111111", "222222", "999999"} {
		if !valid[cand] {
			return cand
		}
	}
	t.Fatal("no wrong code candidate")
	return ""
}

func enrollTOTP(t *testing.T, e *testEnv, sub string) (secret string, backupPlain []string) {
	t.Helper()
	ctx := context.Background()
	enr, err := e.svc.BeginTOTPEnrollment(ctx, sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	code, err := totp.CodeAt(enr.Secret, totp.Timestep(e.clock.Now()))
	if err != nil {
		t.Fatalf("code at: %v", err)
	}
	plain, err := e.svc.ConfirmTOTPEnrollment(ctx, sub, code)
	if err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}
	return enr.Secret, plain
}

// --- Тесты -----------------------------------------------------------------

func TestNormalizeEmail(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"User@Example.COM ", "user@example.com", false},
		{"a@b.co", "a@b.co", false},
		{"", "", true},
		{"no-at.example.com", "", true},
		{"a@@b.co", "", true},
		{"a b@c.co", "", true},
		{"@b.co", "", true},
		{"a@nodot", "", true},
		{"a@.b.co", "", true},
		{strings.Repeat("a", 65) + "@b.co", "", true},
		{strings.Repeat("a", 250) + "@b.co", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeEmail(tc.in)
		if tc.wantErr {
			if !errors.Is(err, ErrInvalidEmail) {
				t.Errorf("NormalizeEmail(%q): err=%v, want ErrInvalidEmail", tc.in, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("NormalizeEmail(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestRegisterConfirmLogin(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()

	if err := e.svc.Register(ctx, "User@Example.com", "correct horse battery staple"); err != nil {
		t.Fatalf("register: %v", err)
	}
	mails := e.mail.find("confirm")
	if len(mails) != 1 || mails[0].to != "user@example.com" {
		t.Fatalf("confirm mails: %+v", mails)
	}
	if !strings.HasPrefix(mails[0].url, "https://auth.example.com/confirm-email?token=") {
		t.Fatalf("confirm url: %s", mails[0].url)
	}
	u, _ := e.fake.userByEmailDirect("user@example.com")
	if u.EmailVerified {
		t.Error("user must start unverified")
	}

	token := tokenFromActionURL(t, mails[0].url)
	if err := e.svc.ConfirmEmail(ctx, token); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	u, _ = e.fake.userByEmailDirect("user@example.com")
	if !u.EmailVerified {
		t.Error("user must be verified after confirm")
	}
	if err := e.svc.ConfirmEmail(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("token reuse: %v, want ErrInvalidToken", err)
	}

	if _, err := e.svc.Login(ctx, "user@example.com", "wrong password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong password: %v, want ErrInvalidCredentials", err)
	}
	if _, err := e.svc.Login(ctx, "ghost@example.com", "correct horse battery staple"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("unknown user: %v, want ErrInvalidCredentials", err)
	}
	res, err := e.svc.Login(ctx, "USER@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if res.Status != LoginSuccess || res.SessionToken == "" || res.RefreshToken == "" || res.RefreshFamilyID == "" {
		t.Fatalf("login result: %+v", res)
	}
	if _, err := e.fake.SessionByTokenHash(ctx, store.HashToken(res.SessionToken)); err != nil {
		t.Errorf("session must be stored by hash: %v", err)
	}
}

func TestRegisterDuplicateAndInvalid(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	if err := e.svc.Register(ctx, "dup@example.com", "password-123"); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := e.svc.Register(ctx, "dup@example.com", "password-456"); !errors.Is(err, ErrEmailExists) {
		t.Errorf("duplicate: %v, want ErrEmailExists", err)
	}
	if err := e.svc.Register(ctx, "ok@example.com", strings.Repeat("x", 257)); !errors.Is(err, ErrInvalidPassword) {
		t.Errorf("long password: %v, want ErrInvalidPassword", err)
	}
	if err := e.svc.Register(ctx, "not-an-email", "password-123"); !errors.Is(err, ErrInvalidEmail) {
		t.Errorf("bad email: %v, want ErrInvalidEmail", err)
	}
}

func TestLoginVerifyRehash(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	e.registerConfirmed(t, "rehash@example.com", "password-123")

	// Сервис с другими параметрами: логин должен обновить PHC.
	cfg := DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	cfg.Mailer = e.mail
	cfg.Users, cfg.Sessions, cfg.Refresh, cfg.EmailTokens, cfg.Totp = e.fake, e.fake, e.fake, e.fake, e.fake
	cfg.BackupCodes, cfg.Federated = e.fake, e.fake
	cfg.Hasher = fastHasher(t, 128)
	cfg.Keyring = testKeyring(t)
	cfg.Now = e.clock.Now
	svc2, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("svc2: %v", err)
	}
	if _, err := svc2.Login(ctx, "rehash@example.com", "password-123"); err != nil {
		t.Fatalf("login svc2: %v", err)
	}
	u, _ := e.fake.userByEmailDirect("rehash@example.com")
	if u.PasswordHash == nil || !strings.Contains(*u.PasswordHash, "m=128") {
		t.Fatalf("expected rehash to m=128, got %v", u.PasswordHash)
	}
}

func TestTOTPEnrollmentAndLoginInterruption(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "totp@example.com", "password-123")

	secret, backupPlain := enrollTOTP(t, e, u.Sub)
	if len(backupPlain) != 8 {
		t.Fatalf("backup codes: %d, want 8", len(backupPlain))
	}
	after, _ := e.fake.UserBySub(ctx, u.Sub)
	if !after.TotpEnabled {
		t.Fatal("totp must be enabled after confirm")
	}
	if e.fake.backupHashCount(u.ID) != 8 {
		t.Fatalf("backup hashes stored: %d, want 8", e.fake.backupHashCount(u.ID))
	}
	if err := e.fake.ConsumeBackupCode(ctx, u.ID, totp.BackupCodeHash(backupPlain[0])); err != nil {
		t.Fatalf("stored hash must match plain code: %v", err)
	}

	// Подтверждающий код enrollment продвигает timestep — логин тем же
	// кодом в том же окне был бы replay; шаг вперёд.
	e.clock.Advance(31 * time.Second)
	res, err := e.svc.Login(ctx, "totp@example.com", "password-123")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if res.Status != LoginTOTPRequired || res.TOTPChallenge == "" || res.SessionToken != "" || res.RefreshToken != "" {
		t.Fatalf("pending result: %+v", res)
	}
	if e.fake.sessionCount() != 0 || e.fake.refreshFamilyCount() != 0 {
		t.Fatal("no session/family may exist before second factor")
	}

	if _, err := e.svc.CompleteTOTPLogin(ctx, res.TOTPChallenge, wrongTOTCode(t, secret, e.clock.Now())); !errors.Is(err, ErrTOTPInvalid) {
		t.Errorf("wrong code: %v, want ErrTOTPInvalid", err)
	}
	if e.fake.sessionCount() != 0 {
		t.Fatal("wrong code must not finalize login")
	}

	code, err := totp.CodeAt(secret, totp.Timestep(e.clock.Now()))
	if err != nil {
		t.Fatalf("code at: %v", err)
	}
	done, err := e.svc.CompleteTOTPLogin(ctx, res.TOTPChallenge, code)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if done.Status != LoginSuccess || done.SessionToken == "" || done.RefreshToken == "" {
		t.Fatalf("completed: %+v", done)
	}
	// Challenge одноразовый.
	if _, err := e.svc.CompleteTOTPLogin(ctx, res.TOTPChallenge, code); !errors.Is(err, ErrTOTPInvalid) {
		t.Errorf("challenge reuse: %v, want ErrTOTPInvalid", err)
	}
}

// TestTOTPDirectChallengeRequiresEmptyRequestID: локальный Login создаёт
// challenge с пустым requestID — CompleteTOTPLoginForRequest обязан отклонять
// непустой requestID (ErrTOTPInvalid) без сжигания challenge; завершение с
// пустым requestID (CompleteTOTPLogin) проходит успешно.
func TestTOTPDirectChallengeRequiresEmptyRequestID(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "unbound@example.com", "password-123")
	secret, _ := enrollTOTP(t, e, u.Sub)
	e.clock.Advance(31 * time.Second)
	res, err := e.svc.Login(ctx, "unbound@example.com", "password-123")
	if err != nil || res.Status != LoginTOTPRequired {
		t.Fatalf("login: %+v %v", res, err)
	}
	code, err := totp.CodeAt(secret, totp.Timestep(e.clock.Now()))
	if err != nil {
		t.Fatalf("code at: %v", err)
	}
	if _, err := e.svc.CompleteTOTPLoginForRequest(ctx, res.TOTPChallenge, code, "req-unrelated-1"); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("complete direct challenge with non-empty request id: err=%v, want ErrTOTPInvalid", err)
	}
	if e.fake.sessionCount() != 0 {
		t.Fatalf("mismatched request id must not create session, got %d", e.fake.sessionCount())
	}
	// Challenge не сожжён: прямой CompleteTOTPLogin (requestID == "") завершает вход.
	done, err := e.svc.CompleteTOTPLogin(ctx, res.TOTPChallenge, code)
	if err != nil {
		t.Fatalf("complete direct challenge with empty request id: %v", err)
	}
	if done.Status != LoginSuccess || done.SessionToken == "" || done.OIDCRequestID != "" {
		t.Fatalf("done: %+v", done)
	}
}

func TestTOTPBackupCodeLogin(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "backup-login@example.com", "password-123")
	_, plain := enrollTOTP(t, e, u.Sub)

	res, err := e.svc.Login(ctx, "backup-login@example.com", "password-123")
	if err != nil || res.Status != LoginTOTPRequired {
		t.Fatalf("login: %+v %v", res, err)
	}
	if _, err := e.svc.CompleteTOTPLogin(ctx, res.TOTPChallenge, plain[1]); err != nil {
		t.Fatalf("complete with backup code: %v", err)
	}
	// Тот же резервный код повторно не принимается.
	res2, err := e.svc.Login(ctx, "backup-login@example.com", "password-123")
	if err != nil {
		t.Fatalf("login2: %v", err)
	}
	if _, err := e.svc.CompleteTOTPLogin(ctx, res2.TOTPChallenge, plain[1]); !errors.Is(err, ErrTOTPInvalid) {
		t.Errorf("backup reuse: %v, want ErrTOTPInvalid", err)
	}
}

func TestTOTPEnrollmentActivationGate(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "pending@example.com", "password-123")

	enr, err := e.svc.BeginTOTPEnrollment(ctx, u.Sub)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	after, _ := e.fake.UserBySub(ctx, u.Sub)
	if after.TotpEnabled {
		t.Fatal("pending secret must not enable TOTP")
	}
	if len(after.TotpSecretEnc) == 0 {
		t.Fatal("pending secret must be stored encrypted")
	}
	if _, err := e.svc.ConfirmTOTPEnrollment(ctx, u.Sub, wrongTOTCode(t, enr.Secret, e.clock.Now())); !errors.Is(err, ErrTOTPInvalid) {
		t.Errorf("confirm wrong code: %v, want ErrTOTPInvalid", err)
	}
	after, _ = e.fake.UserBySub(ctx, u.Sub)
	if after.TotpEnabled {
		t.Fatal("wrong confirm code must not enable TOTP")
	}
	// Логин без включённого TOTP не прерывается pending-секретом.
	res, err := e.svc.Login(ctx, "pending@example.com", "password-123")
	if err != nil || res.Status != LoginSuccess {
		t.Fatalf("login with pending secret: %+v %v", res, err)
	}
}

func TestPasswordResetRevokesSessionsAndFamilies(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	e.registerConfirmed(t, "reset@example.com", "old-password-1")
	login, err := e.svc.Login(ctx, "reset@example.com", "old-password-1")
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	// Всегда nil снаружи, письмо только существующему.
	if err := e.svc.RequestPasswordReset(ctx, "ghost@example.com"); err != nil {
		t.Fatalf("request unknown: %v", err)
	}
	if err := e.svc.RequestPasswordReset(ctx, "not-an-email"); err != nil {
		t.Fatalf("request invalid: %v", err)
	}
	if len(e.mail.find("reset")) != 0 {
		t.Fatal("no reset mail for unknown/invalid")
	}
	if err := e.svc.RequestPasswordReset(ctx, "reset@example.com"); err != nil {
		t.Fatalf("request known: %v", err)
	}
	mails := e.mail.find("reset")
	if len(mails) != 1 {
		t.Fatalf("reset mails: %d, want 1", len(mails))
	}
	token := tokenFromActionURL(t, mails[0].url)

	if err := e.svc.ResetPassword(ctx, token, "new-password-2"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	u, _ := e.fake.userByEmailDirect("reset@example.com")
	foundSessionRevoke, foundRefreshRevoke := false, false
	for _, id := range e.fake.revokedSessions {
		if id == u.ID {
			foundSessionRevoke = true
		}
	}
	for _, id := range e.fake.revokedRefresh {
		if id == u.ID {
			foundRefreshRevoke = true
		}
	}
	if !foundSessionRevoke || !foundRefreshRevoke {
		t.Fatalf("revocations missing: sessions=%v refresh=%v", e.fake.revokedSessions, e.fake.revokedRefresh)
	}
	if e.fake.sessionCount() != 0 {
		t.Fatal("sessions must be revoked on reset")
	}
	if _, err := e.svc.Refresh(ctx, login.RefreshToken); !errors.Is(err, ErrInvalidRefresh) {
		t.Errorf("old refresh after reset: %v, want ErrInvalidRefresh", err)
	}
	if _, err := e.svc.Login(ctx, "reset@example.com", "old-password-1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("old password after reset: %v", err)
	}
	if _, err := e.svc.Login(ctx, "reset@example.com", "new-password-2"); err != nil {
		t.Errorf("new password after reset: %v", err)
	}
	if err := e.svc.ResetPassword(ctx, token, "another-password"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("token reuse: %v, want ErrInvalidToken", err)
	}
}

func TestResetPasswordVerifiesEmail(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	if err := e.svc.Register(ctx, "unverified@example.com", "password-123"); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := e.svc.RequestPasswordReset(ctx, "unverified@example.com"); err != nil {
		t.Fatalf("request: %v", err)
	}
	token := tokenFromActionURL(t, e.mail.find("reset")[0].url)
	if err := e.svc.ResetPassword(ctx, token, "password-456"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	u, _ := e.fake.userByEmailDirect("unverified@example.com")
	if !u.EmailVerified {
		t.Fatal("reset must set email_verified (mailbox control proven)")
	}
}

func TestChangePasswordRevokesAndFreshSession(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "change@example.com", "current-password")
	login, err := e.svc.Login(ctx, "change@example.com", "current-password")
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	if _, err := e.svc.ChangePassword(ctx, u.Sub, "wrong-current", "new-password-9"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong current: %v, want ErrInvalidCredentials", err)
	}
	if e.fake.sessionCount() != 1 {
		t.Fatal("failed change must not revoke sessions")
	}

	res, err := e.svc.ChangePassword(ctx, u.Sub, "current-password", "new-password-9")
	if err != nil {
		t.Fatalf("change: %v", err)
	}
	if res.Status != LoginSuccess || res.SessionToken == login.SessionToken || res.RefreshToken == login.RefreshToken {
		t.Fatalf("fresh session expected, got %+v (old session %q)", res, login.SessionToken)
	}
	if _, err := e.svc.Refresh(ctx, login.RefreshToken); !errors.Is(err, ErrInvalidRefresh) {
		t.Errorf("old refresh after change: %v, want ErrInvalidRefresh", err)
	}
	if _, err := e.svc.Refresh(ctx, res.RefreshToken); err != nil {
		t.Errorf("fresh refresh must rotate: %v", err)
	}
	if _, err := e.svc.Login(ctx, "change@example.com", "current-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("old password after change: %v", err)
	}
}

func TestRefreshAndLogout(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "refresh@example.com", "password-123")
	login, err := e.svc.Login(ctx, "refresh@example.com", "password-123")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	rotated, err := e.svc.Refresh(ctx, login.RefreshToken)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if rotated.RefreshToken == login.RefreshToken || rotated.UserID != u.ID {
		t.Fatalf("rotated: %+v", rotated)
	}
	if err := e.svc.Logout(ctx, rotated.RefreshToken); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := e.svc.Refresh(ctx, rotated.RefreshToken); !errors.Is(err, ErrInvalidRefresh) {
		t.Errorf("refresh after logout: %v, want ErrInvalidRefresh", err)
	}
	if err := e.svc.Logout(ctx, ""); err != nil {
		t.Errorf("empty logout must be idempotent nil: %v", err)
	}
}

func TestConfigDefaultsSemaphoreCap2(t *testing.T) {
	if DefaultConfig().PasswordSemaphoreCap != 2 || DefaultPasswordSemaphoreCap != 2 {
		t.Fatalf("default semaphore cap = %d/%d, want 2", DefaultConfig().PasswordSemaphoreCap, DefaultPasswordSemaphoreCap)
	}
	e := newTestEnv(t)
	cfg := DefaultConfig()
	cfg.PasswordSemaphoreCap = 0 // => дефолт 2 в конструкторе
	cfg.BaseURL = "https://auth.example.com"
	cfg.Mailer = e.mail
	cfg.Users, cfg.Sessions, cfg.Refresh, cfg.EmailTokens, cfg.Totp = e.fake, e.fake, e.fake, e.fake, e.fake
	cfg.BackupCodes, cfg.Federated = e.fake, e.fake
	cfg.Hasher = nil // конструктор создаёт с cap=2 и DefaultPasswordParams
	cfg.Keyring = testKeyring(t)
	cfg.Now = e.clock.Now
	svc, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("NewAuthService: %v", err)
	}
	if svc.cfg.PasswordSemaphoreCap != 2 {
		t.Fatalf("resolved cap = %d, want 2", svc.cfg.PasswordSemaphoreCap)
	}
	if _, err := svc.Hasher().Hash(context.Background(), "password-123"); err != nil {
		t.Fatalf("default hasher hash: %v", err)
	}

	bad := cfg
	bad.PasswordSemaphoreCap = -1
	if _, err := NewAuthService(bad); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("negative cap: %v, want ErrInvalidConfig", err)
	}
	bad2 := cfg
	bad2.Mailer = nil
	if _, err := NewAuthService(bad2); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("nil mailer: %v, want ErrInvalidConfig", err)
	}
	bad3 := cfg
	bad3.BaseURL = "not-a-url"
	if _, err := NewAuthService(bad3); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("bad base url: %v, want ErrInvalidConfig", err)
	}
	bad4 := cfg
	bad4.Keyring = nil
	if _, err := NewAuthService(bad4); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("nil keyring: %v, want ErrInvalidConfig", err)
	}
}

// Прямые примитивы этапа 5: FinalizeLogin + VerifyTOTP без pending-challenge.
func TestFinalizeLoginAndVerifyTOTPPrimitives(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "prim@example.com", "password-123")
	secret, _ := enrollTOTP(t, e, u.Sub)
	e.clock.Advance(31 * time.Second)

	au, err := e.svc.VerifyPassword(ctx, "prim@example.com", "password-123")
	if err != nil {
		t.Fatalf("verify password: %v", err)
	}
	if !au.TotpEnabled {
		t.Fatal("user must report totp enabled")
	}
	code, err := totp.CodeAt(secret, totp.Timestep(e.clock.Now()))
	if err != nil {
		t.Fatalf("code at: %v", err)
	}
	if _, err := e.svc.VerifyTOTP(ctx, au.Sub, wrongTOTCode(t, secret, e.clock.Now())); !errors.Is(err, ErrTOTPInvalid) {
		t.Errorf("verify totp wrong: %v, want ErrTOTPInvalid", err)
	}
	if _, err := e.svc.VerifyTOTP(ctx, au.Sub, code); err != nil {
		t.Fatalf("verify totp: %v", err)
	}
	res, err := e.svc.FinalizeLogin(ctx, au)
	if err != nil {
		t.Fatalf("finalize: %v", err)
	}
	if res.Status != LoginSuccess || res.SessionToken == "" || res.RefreshToken == "" {
		t.Fatalf("finalize result: %+v", res)
	}
}

func TestFinalizeSessionReuse(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "reuse@example.com", "password-123")
	au := authUserFromStore(u)
	now := e.clock.Now()

	origAuth := now.Add(-2 * time.Hour)
	origExp := now.Add(6 * time.Hour)
	res, err := e.svc.FinalizeSessionReuse(ctx, au, origAuth, origExp)
	if err != nil {
		t.Fatalf("FinalizeSessionReuse: %v", err)
	}
	if res.Status != LoginSuccess || res.SessionToken == "" || res.RefreshToken == "" || res.RefreshFamilyID == "" {
		t.Fatalf("unexpected LoginResult: %+v", res)
	}
	if !res.SessionExpiry.Equal(origExp) {
		t.Fatalf("SessionExpiry = %v, want %v", res.SessionExpiry, origExp)
	}
	sess, err := e.fake.SessionByTokenHash(ctx, store.HashToken(res.SessionToken))
	if err != nil {
		t.Fatalf("SessionByTokenHash: %v", err)
	}
	if !sess.AuthTime.Equal(origAuth) {
		t.Fatalf("stored AuthTime = %v, want %v", sess.AuthTime, origAuth)
	}
	if !sess.ExpiresAt.Equal(origExp) {
		t.Fatalf("stored ExpiresAt = %v, want %v", sess.ExpiresAt, origExp)
	}

	// Guards: нулевые/некорректные границы и истёкшая сессия отклоняются без создания записей.
	sessBefore := e.fake.sessionCount()
	for _, tc := range []struct {
		name    string
		auth    time.Time
		exp     time.Time
		wantErr error
	}{
		{"zero authTime", time.Time{}, now.Add(time.Hour), store.ErrInvalidInput},
		{"zero expiresAt", now.Add(-time.Hour), time.Time{}, store.ErrInvalidInput},
		{"expiresAt equals authTime", now.Add(time.Hour), now.Add(time.Hour), store.ErrInvalidInput},
		{"expiresAt before authTime", now.Add(2 * time.Hour), now.Add(time.Hour), store.ErrInvalidInput},
		{"expiresAt equals now", now.Add(-time.Hour), now, store.ErrTokenExpired},
		{"expiresAt before now", now.Add(-2 * time.Hour), now.Add(-time.Minute), store.ErrTokenExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := e.svc.FinalizeSessionReuse(ctx, au, tc.auth, tc.exp); !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
	if got := e.fake.sessionCount(); got != sessBefore {
		t.Fatalf("invalid calls created sessions: got %d, want %d", got, sessBefore)
	}
}

// Невалидный новый пароль не должен сжигать reset-токен.
func TestResetPasswordInvalidNewDoesNotConsumeToken(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	e.registerConfirmed(t, "keep-token@example.com", "password-123")
	if err := e.svc.RequestPasswordReset(ctx, "keep-token@example.com"); err != nil {
		t.Fatalf("request: %v", err)
	}
	token := tokenFromActionURL(t, e.mail.find("reset")[0].url)
	if err := e.svc.ResetPassword(ctx, token, strings.Repeat("x", 257)); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("long new password: %v, want ErrInvalidPassword", err)
	}
	if err := e.svc.ResetPassword(ctx, token, "password-789"); err != nil {
		t.Fatalf("token must survive invalid password attempt: %v", err)
	}
}

// Пустые входы — generic ошибки; неизвестный sub в ChangePassword — credentials.
func TestEmptyInputsGeneric(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	if err := e.svc.ConfirmEmail(ctx, ""); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("confirm empty: %v", err)
	}
	if err := e.svc.ResetPassword(ctx, "", "password-123"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("reset empty token: %v", err)
	}
	if _, err := e.svc.Refresh(ctx, ""); !errors.Is(err, ErrInvalidRefresh) {
		t.Errorf("refresh empty: %v", err)
	}
	if _, err := e.svc.ChangePassword(ctx, "sub-ghost", "password-123", "password-456"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("change ghost sub: %v, want ErrInvalidCredentials", err)
	}
	if _, err := e.svc.Login(ctx, "not-an-email", "password-123"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("login bad email format: %v, want ErrInvalidCredentials", err)
	}
}

// Сбой Mailer при регистрации: ошибка наружу, пользователь создан неверифицированным.
func TestRegisterMailerFailure(t *testing.T) {
	e := newTestEnv(t)
	e.mail.err = errors.New("smtp down")
	if err := e.svc.Register(context.Background(), "mailfail@example.com", "password-123"); err == nil {
		t.Fatal("register must surface mailer failure")
	}
	if _, ok := e.fake.userByEmailDirect("mailfail@example.com"); !ok {
		t.Fatal("user must exist (unverified) after mailer failure")
	}
}

func TestResolveFederatedLoginConcurrent(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	local := e.registerConfirmed(t, "fed-conc@example.com", "password-123")
	p := OAuthProvider{TrustEmailForLinking: true}
	claims := upstreamClaims{
		Subject:       "upstream-conc-sub-1",
		Email:         "fed-conc@example.com",
		EmailVerified: true,
	}

	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	results := make(chan LoginResult, n)
	start := make(chan struct{})
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := e.svc.resolveFederatedLogin(ctx, "google", p, claims, "")
			errs <- err
			results <- res
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	close(results)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent resolveFederatedLogin: %v", err)
		}
	}
	for res := range results {
		if res.Status != LoginSuccess || res.User.UserID != local.ID {
			t.Fatalf("unexpected result: %+v", res)
		}
	}

	e.fake.mu.Lock()
	linkCount := len(e.fake.links)
	e.fake.mu.Unlock()
	if linkCount != 1 {
		t.Fatalf("links count = %d, want 1", linkCount)
	}
}

func TestChangePasswordNegativeBranches(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "chg-neg@example.com", "current-password")
	login, err := e.svc.Login(ctx, "chg-neg@example.com", "current-password")
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	if _, err := e.svc.ChangePassword(ctx, "", "current-password", "new-password-1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("empty sub: %v, want ErrInvalidCredentials", err)
	}
	if _, err := e.svc.ChangePassword(ctx, u.Sub, "current-password", ""); !errors.Is(err, ErrInvalidPassword) {
		t.Errorf("empty new password: %v, want ErrInvalidPassword", err)
	}
	if _, err := e.svc.ChangePassword(ctx, u.Sub, "current-password", strings.Repeat("a", 257)); !errors.Is(err, ErrInvalidPassword) {
		t.Errorf("too long new password: %v, want ErrInvalidPassword", err)
	}
	if e.fake.sessionCount() != 1 {
		t.Fatal("failed ChangePassword must not revoke existing session")
	}
	if _, err := e.svc.Refresh(ctx, login.RefreshToken); err != nil {
		t.Fatalf("refresh after failed ChangePassword: %v", err)
	}

	// Federated-only user without PasswordHash.
	noPass := e.registerConfirmed(t, "nopass@example.com", "temp-password-1")
	e.fake.mu.Lock()
	nu := e.fake.users[noPass.ID]
	nu.PasswordHash = nil
	e.fake.users[noPass.ID] = nu
	e.fake.mu.Unlock()
	if _, err := e.svc.ChangePassword(ctx, noPass.Sub, "temp-password-1", "new-password-2"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("nil PasswordHash: %v, want ErrInvalidCredentials", err)
	}
}

func TestResetPasswordNegativeBranches(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	e.registerConfirmed(t, "rst-neg@example.com", "password-123")
	if err := e.svc.RequestPasswordReset(ctx, "rst-neg@example.com"); err != nil {
		t.Fatalf("request reset: %v", err)
	}
	token := tokenFromActionURL(t, e.mail.find("reset")[0].url)

	if err := e.svc.ResetPassword(ctx, "   ", "new-password-1"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("whitespace token: %v, want ErrInvalidToken", err)
	}
	if err := e.svc.ResetPassword(ctx, "tok-does-not-exist", "new-password-1"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("unknown token: %v, want ErrInvalidToken", err)
	}
	if err := e.svc.ResetPassword(ctx, token, ""); !errors.Is(err, ErrInvalidPassword) {
		t.Errorf("empty new password: %v, want ErrInvalidPassword", err)
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := e.svc.ResetPassword(cctx, token, "new-password-1"); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled ctx: %v, want context.Canceled", err)
	}

	// Token survived all failed attempts.
	if err := e.svc.ResetPassword(ctx, token, "new-password-1"); err != nil {
		t.Fatalf("valid reset after negative attempts: %v", err)
	}
}

func TestVerifyPasswordCorruptedPHCRunsVerifyDummy(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "corrupt-phc@example.com", "password-123")

	for _, badPHC := range []string{"not-a-phc", "$argon2id$v=19$m=64,t=1,p=1$bad$bad"} {
		if _, err := e.svc.Hasher().Verify(ctx, badPHC, "password-123"); !errors.Is(err, crypto.ErrInvalidPasswordHash) {
			t.Fatalf("Hasher.Verify(%q) err=%v, want ErrInvalidPasswordHash", badPHC, err)
		}
		e.fake.mu.Lock()
		stored := e.fake.users[u.ID]
		phc := badPHC
		stored.PasswordHash = &phc
		e.fake.users[u.ID] = stored
		e.fake.mu.Unlock()

		if _, err := e.svc.VerifyPassword(ctx, "corrupt-phc@example.com", "password-123"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("VerifyPassword(%q) err=%v, want ErrInvalidCredentials", badPHC, err)
		}
		if _, err := e.svc.Login(ctx, "corrupt-phc@example.com", "password-123"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("Login(%q) err=%v, want ErrInvalidCredentials", badPHC, err)
		}
	}
}

func TestConfirmTOTPEnrollmentWrongCodePreservesBackupCodes(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	u := e.registerConfirmed(t, "preserve-backup@example.com", "password-123")

	oldHashes := [][]byte{
		totp.BackupCodeHash("OLD-CODE-1"),
		totp.BackupCodeHash("OLD-CODE-2"),
	}
	if err := e.fake.SetBackupCodeHashes(ctx, u.ID, oldHashes); err != nil {
		t.Fatalf("seed backup codes: %v", err)
	}

	enr, err := e.svc.BeginTOTPEnrollment(ctx, u.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	if _, err := e.svc.ConfirmTOTPEnrollment(ctx, u.Sub, wrongTOTCode(t, enr.Secret, e.clock.Now())); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("wrong confirm code: %v, want ErrTOTPInvalid", err)
	}
	if got := e.fake.backupHashCount(u.ID); got != 2 {
		t.Fatalf("backup hash count = %d, want 2 (preserved)", got)
	}
	if err := e.fake.ConsumeBackupCode(ctx, u.ID, oldHashes[0]); err != nil {
		t.Fatalf("old backup code must remain intact: %v", err)
	}
}

func TestPublicInterfacesEnvelopeCompatibility(t *testing.T) {
	if PurposeTOTP != crypto.PurposeTOTP {
		t.Fatalf("PurposeTOTP = %q, want %q", PurposeTOTP, crypto.PurposeTOTP)
	}
	if PurposeOAuthState != crypto.PurposeStateCookie {
		t.Fatalf("PurposeOAuthState = %q, want %q", PurposeOAuthState, crypto.PurposeStateCookie)
	}
	defTOTP := DefaultTOTPConfig()
	if defTOTP.MaxFailedAttempts != totp.DefaultPolicy().MaxFailedAttempts || defTOTP.Lockout != totp.DefaultPolicy().Lockout {
		t.Fatalf("DefaultTOTPConfig = %+v, want %+v", defTOTP, totp.DefaultPolicy())
	}

	rawKey := make([]byte, 32)
	for i := range rawKey {
		rawKey[i] = byte(i + 10)
	}
	rawKR, err := crypto.NewKeyring(map[string][]byte{"compat-k1": rawKey}, "compat-k1")
	if err != nil {
		t.Fatalf("raw keyring: %v", err)
	}

	fake := newFakeStore()
	mail := &fakeMailer{}
	cfg := DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	cfg.Mailer = mail
	cfg.Users, cfg.Sessions, cfg.Refresh, cfg.EmailTokens, cfg.Totp = fake, fake, fake, fake, fake
	cfg.BackupCodes, cfg.Federated = fake, fake
	cfg.Hasher = fastHasher(t, 64)
	cfg.Keyring = cryptoKeyringAdapter{kr: rawKR}
	cfg.TOTP = TOTPConfig{MaxFailedAttempts: 3, Lockout: 5 * time.Minute}
	cfg.Providers = map[string]OAuthProvider{
		"demo": {
			ClientID: "cid", AuthURL: "https://idp.example/auth", TokenURL: "https://idp.example/token",
		},
	}
	svc, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("NewAuthService: %v", err)
	}
	var _ PasswordHasher = svc.Hasher()

	ctx := context.Background()
	if err := svc.Register(ctx, "compat@example.com", "password-123"); err != nil {
		t.Fatalf("register: %v", err)
	}
	u, ok := fake.userByEmailDirect("compat@example.com")
	if !ok {
		t.Fatal("user not found")
	}

	// TOTP secret encrypted via EnvelopeKeyring must decrypt byte-for-byte with raw *crypto.Keyring.
	enr, err := svc.BeginTOTPEnrollment(ctx, u.Sub)
	if err != nil {
		t.Fatalf("begin totp: %v", err)
	}
	stored, err := fake.UserBySub(ctx, u.Sub)
	if err != nil {
		t.Fatalf("user by sub: %v", err)
	}
	rowAAD, err := crypto.NewRowAAD("users", "totp_secret_enc", stored.ID)
	if err != nil {
		t.Fatalf("row aad: %v", err)
	}
	gotSecret, err := rawKR.Decrypt(crypto.PurposeTOTP, rowAAD, stored.TotpSecretEnc)
	if err != nil {
		t.Fatalf("raw decrypt totp secret: %v", err)
	}
	if string(gotSecret) != enr.Secret {
		t.Fatalf("decrypted totp secret = %q, want %q", string(gotSecret), enr.Secret)
	}

	// OAuth state cookie encrypted via EnvelopeKeyring must decrypt byte-for-byte with raw *crypto.Keyring.
	_, cookieVal, err := svc.BeginOAuthFlow(ctx, "demo")
	if err != nil {
		t.Fatalf("begin oauth: %v", err)
	}
	rawEnv, err := base64.RawURLEncoding.DecodeString(cookieVal)
	if err != nil {
		t.Fatalf("decode state cookie: %v", err)
	}
	purposeAAD, err := crypto.NewPurposeAAD(crypto.PurposeStateCookie)
	if err != nil {
		t.Fatalf("purpose aad: %v", err)
	}
	pt, err := rawKR.Decrypt(crypto.PurposeStateCookie, purposeAAD, rawEnv)
	if err != nil {
		t.Fatalf("raw decrypt state cookie: %v", err)
	}
	if !strings.Contains(string(pt), `"provider":"demo"`) {
		t.Fatalf("state cookie plaintext = %q, want provider demo", string(pt))
	}
}
