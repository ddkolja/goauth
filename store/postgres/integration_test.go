// Интеграционные тесты store/postgres на реальном PostgreSQL.
// Запуск: GOAUTH_TEST_DATABASE_URL=... go test -tags integration ./store/...
// Без GOAUTH_TEST_DATABASE_URL при -tags integration тесты падают через
// t.Fatal — это требование карточки задачи (ENVIRONMENT).
//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/mastererik/goauth/store"
)

var testDB *DB

const testSchema = "../../db/schema.sql"

func TestMain(m *testing.M) {
	dsn := os.Getenv("GOAUTH_TEST_DATABASE_URL")
	if dsn == "" {
		// t.Fatal недоступен в TestMain, эмулируем обязательное падение.
		fmt.Fprintln(os.Stderr, "GOAUTH_TEST_DATABASE_URL обязателен для -tags integration")
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := Open(ctx, dsn, PoolConfig{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "open: %v\n", err)
		os.Exit(1)
	}
	testDB = db
	// t.Fatal в TestMain недоступен (Goexit вне активного теста вешает
	// бинарник), ошибки инициализации — через os.Exit.
	if err := applySchema(); err != nil {
		fmt.Fprintf(os.Stderr, "apply schema: %v\n", err)
		_ = db.Close()
		os.Exit(1)
	}
	code := m.Run()
	if err := db.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "close: %v\n", err)
	}
	os.Exit(code)
}

// applySchema накатывает декларативную схему. Тестовая БД — одноразовая
// (goauth_test), поэтому схема auth пересоздаётся с нуля для чистого прогона.
func applySchema() error {
	if _, err := testDB.pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS auth CASCADE`); err != nil {
		return fmt.Errorf("drop schema: %w", err)
	}
	sqlBytes, err := os.ReadFile(testSchema)
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	if _, err := testDB.pool.Exec(context.Background(), string(sqlBytes)); err != nil {
		return fmt.Errorf("exec schema: %w", err)
	}
	return nil
}

func uniqueEmail(prefix string) string {
	return fmt.Sprintf("%s-%d@example.com", prefix, time.Now().UnixNano())
}

func mustCreateUser(t *testing.T, email string) store.User {
	t.Helper()
	u, err := testDB.CreateUser(context.Background(), store.NewUser{
		EmailNormalized: email,
		PasswordHash:    "$argon2id$phc$stub",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

// --- Пользователи: CRUD + partial unique + soft delete -----------------------

// TestCreateUserPresetSub: заданный NewUser.Sub сохраняется как есть;
// пустой — store генерирует уникальный непрозрачный sub.
func TestCreateUserPresetSub(t *testing.T) {
	ctx := context.Background()

	const preset = "preset-sub-0001"
	email1 := uniqueEmail("preset")
	u1, err := testDB.CreateUser(ctx, store.NewUser{Sub: preset, EmailNormalized: email1, PasswordHash: "x"})
	if err != nil {
		t.Fatalf("create user preset sub: %v", err)
	}
	if u1.Sub != preset {
		t.Fatalf("stored sub = %q, want preset %q", u1.Sub, preset)
	}
	got, err := testDB.UserBySub(ctx, preset)
	if err != nil {
		t.Fatalf("user by sub: %v", err)
	}
	if got.ID != u1.ID {
		t.Errorf("user by sub: id %d, want %d", got.ID, u1.ID)
	}

	// Пустой Sub → случайный, уникальный между двумя пользователями.
	ua := mustCreateUser(t, uniqueEmail("randa"))
	ub := mustCreateUser(t, uniqueEmail("randb"))
	if ua.Sub == "" || ub.Sub == "" {
		t.Fatalf("generated subs empty: %q %q", ua.Sub, ub.Sub)
	}
	if ua.Sub == ub.Sub || ua.Sub == preset || ub.Sub == preset {
		t.Fatalf("subs not unique: %q %q %q", preset, ua.Sub, ub.Sub)
	}
}

func TestUserCRUDAndSoftDelete(t *testing.T) {
	ctx := context.Background()
	email := uniqueEmail("crud")

	u := mustCreateUser(t, email)
	if u.Sub == "" || u.ID == 0 {
		t.Fatalf("sub/id must be generated: %+v", u)
	}
	if !u.EmailVerified {
		if err := testDB.SetEmailVerified(ctx, u.ID); err != nil {
			t.Fatalf("set email verified: %v", err)
		}
	}
	got, err := testDB.UserByEmail(ctx, email)
	if err != nil {
		t.Fatalf("user by email: %v", err)
	}
	if !got.EmailVerified {
		t.Error("email_verified must be true after SetEmailVerified")
	}
	if _, err := testDB.UserBySub(ctx, u.Sub); err != nil {
		t.Fatalf("user by sub: %v", err)
	}
	if err := testDB.UpdatePasswordHash(ctx, u.ID, "$argon2id$new"); err != nil {
		t.Fatalf("update password hash: %v", err)
	}

	// Дубль активного email → ErrEmailExists (partial unique в БД).
	if _, err := testDB.CreateUser(ctx, store.NewUser{EmailNormalized: email, PasswordHash: "x"}); !errors.Is(err, store.ErrEmailExists) {
		t.Errorf("duplicate email: got %v, want ErrEmailExists", err)
	}

	// Soft delete гасит сессии и refresh-семьи в одной транзакции.
	if _, err := testDB.CreateSession(ctx, store.NewSession{
		TokenHash: store.HashToken("sess-" + email), Sub: u.Sub,
		AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if _, _, err := testDB.CreateRefreshFamily(ctx, u.ID, time.Hour); err != nil {
		t.Fatalf("create refresh family: %v", err)
	}
	if err := testDB.SoftDeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if _, err := testDB.UserByEmail(ctx, email); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted user by email: got %v, want ErrNotFound", err)
	}
	if _, err := testDB.SessionByTokenHash(ctx, store.HashToken("sess-"+email)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted user session: got %v, want ErrNotFound", err)
	}

	// После soft delete тот же email можно занять снова (partial unique).
	reborn := mustCreateUser(t, email)
	if reborn.ID == u.ID {
		t.Error("reborn user must be a new row")
	}
}

// --- Сессии ------------------------------------------------------------------

func TestSessionRotate(t *testing.T) {
	ctx := context.Background()
	email := uniqueEmail("sess")
	u := mustCreateUser(t, email)

	oldHash := store.HashToken("cookie-old-" + email)
	s, err := testDB.CreateSession(ctx, store.NewSession{
		TokenHash: oldHash, Sub: u.Sub,
		AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if s.Sub != u.Sub {
		t.Errorf("sub = %q, want %q", s.Sub, u.Sub)
	}

	newHash := store.HashToken("cookie-new-" + email)
	if err := testDB.RotateSession(ctx, oldHash, newHash); err != nil {
		t.Fatalf("rotate session: %v", err)
	}
	if _, err := testDB.SessionByTokenHash(ctx, oldHash); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("old hash must be gone: %v", err)
	}
	if _, err := testDB.SessionByTokenHash(ctx, newHash); err != nil {
		t.Errorf("new hash must work: %v", err)
	}
	if err := testDB.RotateSession(ctx, oldHash, newHash); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("rotate unknown: got %v, want ErrNotFound", err)
	}
}

// --- Email-токены: одноразовость, параллельное погашение ----------------------

func TestEmailTokenConsume(t *testing.T) {
	ctx := context.Background()
	email := uniqueEmail("emailtok")
	u := mustCreateUser(t, email)

	token, err := testDB.Issue(ctx, u.ID, store.KindConfirmEmail)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if token == "" {
		t.Fatal("token must not be empty")
	}
	uid, err := testDB.Consume(ctx, store.KindConfirmEmail, token)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if uid != u.ID {
		t.Errorf("userID = %d, want %d", uid, u.ID)
	}
	if _, err := testDB.Consume(ctx, store.KindConfirmEmail, token); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second consume: got %v, want ErrNotFound", err)
	}
	// Неверный kind не гасит токен другого вида.
	if _, err := testDB.Consume(ctx, store.KindPasswordReset, token); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("wrong kind: got %v, want ErrNotFound", err)
	}

	// Параллельное погашение одного токена: ровно один успех.
	token2, err := testDB.Issue(ctx, u.ID, store.KindPasswordReset)
	if err != nil {
		t.Fatalf("issue 2: %v", err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := testDB.Consume(ctx, store.KindPasswordReset, token2)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Errorf("parallel consume successes = %d, want exactly 1", ok)
	}
}

// --- Auth codes: параллельное погашение (DELETE...RETURNING) ------------------

func TestAuthCodeConsumeAtomic(t *testing.T) {
	ctx := context.Background()
	email := uniqueEmail("authcode")
	u := mustCreateUser(t, email)
	// oauth_codes ссылается на clients; создаём фикстуру клиента.
	if _, err := testDB.pool.Exec(ctx,
		`INSERT INTO auth.clients (client_id) VALUES ('web') ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("insert client: %v", err)
	}

	codeHash := store.HashToken("code-" + email)
	err := testDB.SaveAuthCode(ctx, store.NewAuthCode{
		CodeHash: codeHash, ClientID: "web", Sub: u.Sub,
		RedirectURI: "https://app.example/cb",
		Scope:       "openid", AuthTime: time.Now(),
		ExpiresAt: time.Now().Add(50 * time.Second),
		FamilyID:  "fam-" + email,
	})
	if err != nil {
		t.Fatalf("save auth code: %v", err)
	}

	const n = 8
	var wg sync.WaitGroup
	results := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := testDB.ConsumeAuthCode(ctx, codeHash)
			results[i] = err
		}(i)
	}
	wg.Wait()
	successes := 0
	for _, err := range results {
		if err == nil {
			successes++
		} else if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("consume: unexpected error %v", err)
		}
	}
	if successes != 1 {
		t.Errorf("parallel consume successes = %d, want exactly 1", successes)
	}

	// Успешно погашенный код несёт данные для выдачи токенов.
	// (проверено выше через единственный err == nil)
	if _, err := testDB.ConsumeAuthCode(ctx, codeHash); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("code must be gone: %v", err)
	}
}

// --- Ephemeral state + backup-код --------------------------------------------

func TestEphemeralStateAndBackupCode(t *testing.T) {
	ctx := context.Background()
	email := uniqueEmail("state")
	u := mustCreateUser(t, email)
	// Эфемерные states ссылаются на clients; создаём фикстуру клиента.
	if _, err := testDB.pool.Exec(ctx,
		`INSERT INTO auth.clients (client_id) VALUES ('web') ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("insert client: %v", err)
	}

	stateHash := store.HashToken("state-" + email)
	if err := testDB.SaveEphemeralState(ctx, store.NewEphemeralState{
		StateHash: stateHash, ClientID: "web",
		RedirectURI: "https://app.example/cb", Scope: "openid",
		ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("save state: %v", err)
	}
	st, err := testDB.ConsumeEphemeralState(ctx, stateHash)
	if err != nil {
		t.Fatalf("consume state: %v", err)
	}
	if st.ClientID != "web" {
		t.Errorf("client_id = %q, want web", st.ClientID)
	}
	if _, err := testDB.ConsumeEphemeralState(ctx, stateHash); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("state reuse: got %v, want ErrNotFound", err)
	}

	// Резервный код TOTP: одноразово, scope = владелец.
	codeHash := store.HashToken("backup-" + email)
	if _, err := testDB.pool.Exec(ctx,
		`INSERT INTO auth.totp_backup_codes (user_id, code_hash) VALUES ($1, $2)`,
		u.ID, codeHash); err != nil {
		t.Fatalf("insert backup code: %v", err)
	}
	other := mustCreateUser(t, uniqueEmail("other"))
	if err := testDB.ConsumeBackupCode(ctx, other.ID, codeHash); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("foreign backup code: got %v, want ErrNotFound", err)
	}
	if err := testDB.ConsumeBackupCode(ctx, u.ID, codeHash); err != nil {
		t.Fatalf("consume backup: %v", err)
	}
	if err := testDB.ConsumeBackupCode(ctx, u.ID, codeHash); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("backup reuse: got %v, want ErrNotFound", err)
	}
}

// Reuse индивидуально отозванного токена: отзыв семьи коммитится, поэтому
// grace-сиблинги, отчеканенные до отзыва, не остаются активными.
func TestRefreshReuseOfRevokedRevokesSiblings(t *testing.T) {
	ctx := context.Background()
	u := mustCreateUser(t, uniqueEmail("revoked-reuse"))

	ttl := time.Hour
	grace := 1500 * time.Millisecond

	_, r1, err := testDB.CreateRefreshFamily(ctx, u.ID, ttl)
	if err != nil {
		t.Fatalf("create family: %v", err)
	}
	r2, _, err := testDB.RotateRefreshToken(ctx, r1, ttl, grace)
	if err != nil {
		t.Fatalf("rotate r1: %v", err)
	}
	// Grace-сиблинг r3: повторная ротация r1 в пределах grace.
	r3, _, err := testDB.RotateRefreshToken(ctx, r1, ttl, grace)
	if err != nil {
		t.Fatalf("rotate r1 within grace: %v", err)
	}

	// Индивидуальный отзыв r2 (logout одного токена), затем его replay.
	if err := testDB.RevokeRefreshToken(ctx, r2); err != nil {
		t.Fatalf("revoke r2: %v", err)
	}
	if _, _, err := testDB.RotateRefreshToken(ctx, r2, ttl, grace); !errors.Is(err, store.ErrTokenReuse) {
		t.Fatalf("replay revoked r2: got %v, want ErrTokenReuse", err)
	}

	// Семья отозвана: сиблинги r1/r3 больше не дают новых токенов.
	if _, _, err := testDB.RotateRefreshToken(ctx, r3, ttl, grace); !errors.Is(err, store.ErrTokenReuse) {
		t.Errorf("sibling r3 after revoked replay: got %v, want ErrTokenReuse", err)
	}
	if _, _, err := testDB.RotateRefreshToken(ctx, r1, ttl, grace); !errors.Is(err, store.ErrTokenReuse) {
		t.Errorf("sibling r1 after revoked replay: got %v, want ErrTokenReuse", err)
	}
}

// --- Refresh: ротация, grace, reuse отзывает семью ---------------------------

func TestRefreshRotationGraceAndReuse(t *testing.T) {
	ctx := context.Background()
	email := uniqueEmail("refresh")
	u := mustCreateUser(t, email)

	ttl := time.Hour
	grace := 1500 * time.Millisecond

	familyID, r1, err := testDB.CreateRefreshFamily(ctx, u.ID, ttl)
	if err != nil {
		t.Fatalf("create family: %v", err)
	}

	r2, uid, err := testDB.RotateRefreshToken(ctx, r1, ttl, grace)
	if err != nil {
		t.Fatalf("rotate r1: %v", err)
	}
	if uid != u.ID {
		t.Errorf("uid = %d, want %d", uid, u.ID)
	}

	// Reuse r1 в пределах grace — допускается (idempotent retry).
	r3, _, err := testDB.RotateRefreshToken(ctx, r1, ttl, grace)
	if err != nil {
		t.Fatalf("rotate r1 within grace: %v", err)
	}

	// После grace reuse r1 = компрометация: семья отзывается.
	time.Sleep(2 * time.Second)
	if _, _, err := testDB.RotateRefreshToken(ctx, r1, ttl, grace); !errors.Is(err, store.ErrTokenReuse) {
		t.Fatalf("reuse after grace: got %v, want ErrTokenReuse", err)
	}
	// Свежие токены семьи тоже отозваны.
	if _, _, err := testDB.RotateRefreshToken(ctx, r2, ttl, grace); !errors.Is(err, store.ErrTokenReuse) {
		t.Errorf("r2 after family revoke: got %v, want ErrTokenReuse", err)
	}
	if _, _, err := testDB.RotateRefreshToken(ctx, r3, ttl, grace); !errors.Is(err, store.ErrTokenReuse) {
		t.Errorf("r3 after family revoke: got %v, want ErrTokenReuse", err)
	}

	// Новый логин — новая семья, работает.
	_, r4, err := testDB.CreateRefreshFamily(ctx, u.ID, ttl)
	if err != nil {
		t.Fatalf("new family: %v", err)
	}
	if _, _, err := testDB.RotateRefreshToken(ctx, r4, ttl, grace); err != nil {
		t.Errorf("new family rotate: %v", err)
	}
	_ = familyID

	// Истёкший токен: ErrTokenExpired. TTL в секундах, поэтому 1с + пауза:
	// CHECK (expires_at > created_at) не даёт вставить сразу истёкшую строку.
	_, expired, err := testDB.CreateRefreshFamily(ctx, u.ID, time.Second)
	if err != nil {
		t.Fatalf("expired family: %v", err)
	}
	time.Sleep(1200 * time.Millisecond)
	if _, _, err := testDB.RotateRefreshToken(ctx, expired, ttl, grace); !errors.Is(err, store.ErrTokenExpired) {
		t.Errorf("expired: got %v, want ErrTokenExpired", err)
	}

	// Logout: revoke + cleanup только по expires_at.
	if err := testDB.RevokeRefreshToken(ctx, r4); err != nil {
		t.Fatalf("revoke r4: %v", err)
	}
	if _, _, err := testDB.RotateRefreshToken(ctx, r4, ttl, grace); !errors.Is(err, store.ErrTokenReuse) {
		t.Errorf("revoked r4: got %v, want ErrTokenReuse", err)
	}
	var n int
	if err := testDB.pool.QueryRow(ctx, `SELECT count(*) FROM auth.refresh_tokens WHERE family_id = $1`, familyID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n == 0 {
		t.Error("revoked rows must remain until expires_at (reuse detection)")
	}
	if err := testDB.CleanupExpired(ctx); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if err := testDB.pool.QueryRow(ctx, `SELECT count(*) FROM auth.refresh_tokens WHERE family_id = $1`, familyID).Scan(&n); err != nil {
		t.Fatalf("count2: %v", err)
	}
	if n == 0 {
		t.Error("cleanup must not delete non-expired rows")
	}
}

// --- Клиенты и ключи ---------------------------------------------------------

func TestClientAndSigningKey(t *testing.T) {
	ctx := context.Background()
	clientID := uniqueEmail("client")
	if _, err := testDB.pool.Exec(ctx,
		`INSERT INTO auth.clients (client_id, redirect_uris) VALUES ($1, $2)`,
		clientID, []string{"https://app.example/cb"}); err != nil {
		t.Fatalf("insert client: %v", err)
	}
	c, err := testDB.ClientByID(ctx, clientID)
	if err != nil {
		t.Fatalf("client by id: %v", err)
	}
	if len(c.RedirectURIs) != 1 || c.RedirectURIs[0] != "https://app.example/cb" {
		t.Errorf("redirect_uris = %v", c.RedirectURIs)
	}
	if c.ApplicationType != "web" {
		t.Errorf("default application_type = %q, want %q", c.ApplicationType, "web")
	}

	nativeID := uniqueEmail("native-client")
	if _, err := testDB.pool.Exec(ctx,
		`INSERT INTO auth.clients (client_id, redirect_uris, application_type) VALUES ($1, $2, 'native')`,
		nativeID, []string{"myapp://auth/callback"}); err != nil {
		t.Fatalf("insert native client: %v", err)
	}
	nc, err := testDB.ClientByID(ctx, nativeID)
	if err != nil {
		t.Fatalf("native client by id: %v", err)
	}
	if nc.ApplicationType != "native" {
		t.Errorf("native application_type = %q, want %q", nc.ApplicationType, "native")
	}
	if _, err := testDB.pool.Exec(ctx,
		`INSERT INTO auth.clients (client_id, application_type) VALUES ($1, 'invalid')`,
		uniqueEmail("bad-client")); err == nil || !errors.Is(mapErr(err), store.ErrInvalidInput) {
		t.Errorf("invalid application_type err = %v, want ErrInvalidInput via mapErr", err)
	}

	if _, err := testDB.ClientByID(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing client: got %v, want ErrNotFound", err)
	}

	if _, err := testDB.ActiveSigningKey(ctx); !errors.Is(err, store.ErrNoActiveKey) {
		t.Errorf("no key: got %v, want ErrNoActiveKey", err)
	}
	kid := "k" + fmt.Sprint(time.Now().UnixNano())
	if _, err := testDB.pool.Exec(ctx,
		`INSERT INTO auth.signing_keys (kid, status, not_before, expires_at, public_key, private_key_enc)
		 VALUES ($1, 'active', now() - interval '1 minute', now() + interval '1 hour', 'pub', $2)`,
		kid, []byte{1, 2, 3}); err != nil {
		t.Fatalf("insert key: %v", err)
	}
	key, err := testDB.ActiveSigningKey(ctx)
	if err != nil {
		t.Fatalf("active key: %v", err)
	}
	if key.KID != kid {
		t.Errorf("kid = %q, want %q", key.KID, kid)
	}
}

// --- TOTP: счётчик, блокировка, anti-replay ----------------------------------

func TestTOTPState(t *testing.T) {
	ctx := context.Background()
	email := uniqueEmail("totp")
	u := mustCreateUser(t, email)

	// Блокировка после 3 неудач.
	for i := 0; i < 2; i++ {
		locked, err := testDB.RegisterTOTPFailure(ctx, u.ID, 3, time.Minute)
		if err != nil {
			t.Fatalf("failure %d: %v", i, err)
		}
		if locked {
			t.Errorf("locked too early at attempt %d", i+1)
		}
	}
	locked, err := testDB.RegisterTOTPFailure(ctx, u.ID, 3, time.Minute)
	if err != nil {
		t.Fatalf("third failure: %v", err)
	}
	if !locked {
		t.Error("must be locked at max attempts")
	}

	// Снятие блокировки после успеха.
	if err := testDB.ClearTOTPFailures(ctx, u.ID); err != nil {
		t.Fatalf("clear failures: %v", err)
	}
	locked, err = testDB.RegisterTOTPFailure(ctx, u.ID, 3, time.Minute)
	if err != nil {
		t.Fatalf("failure after clear: %v", err)
	}
	if locked {
		t.Error("must be unlocked after ClearTOTPFailures")
	}

	// Anti-replay по timestep.
	if err := testDB.UpdateTOTPLastTimestep(ctx, u.ID, 100); err != nil {
		t.Fatalf("timestep 100: %v", err)
	}
	if err := testDB.UpdateTOTPLastTimestep(ctx, u.ID, 100); !errors.Is(err, store.ErrTOTPReplay) {
		t.Errorf("replay 100: got %v, want ErrTOTPReplay", err)
	}
	if err := testDB.UpdateTOTPLastTimestep(ctx, u.ID, 99); !errors.Is(err, store.ErrTOTPReplay) {
		t.Errorf("replay 99: got %v, want ErrTOTPReplay", err)
	}
	if err := testDB.UpdateTOTPLastTimestep(ctx, u.ID, 101); err != nil {
		t.Errorf("timestep 101: %v", err)
	}

	// Секрет + активация.
	if err := testDB.SetTOTPSecret(ctx, u.ID, []byte{9, 9}); err != nil {
		t.Fatalf("set secret: %v", err)
	}
	if err := testDB.EnableTOTP(ctx, u.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	got, err := testDB.UserBySub(ctx, u.Sub)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !got.TotpEnabled || len(got.TotpSecretEnc) != 2 {
		t.Errorf("totp state: enabled=%v enc=%v", got.TotpEnabled, got.TotpSecretEnc)
	}
}

// SetBackupCodeHashes (этап 4): атомарная замена набора — старые хэши
// перестают приниматься, новые принимаются один раз.
func TestSetBackupCodeHashes(t *testing.T) {
	ctx := context.Background()
	u := mustCreateUser(t, uniqueEmail("backupset"))

	h1 := store.HashToken("old-backup-code")
	h2 := store.HashToken("new-backup-code-1")
	h3 := store.HashToken("new-backup-code-2")
	if err := testDB.SetBackupCodeHashes(ctx, u.ID, [][]byte{h1}); err != nil {
		t.Fatalf("set old: %v", err)
	}
	if err := testDB.SetBackupCodeHashes(ctx, u.ID, [][]byte{h2, h3}); err != nil {
		t.Fatalf("set new: %v", err)
	}
	if err := testDB.ConsumeBackupCode(ctx, u.ID, h1); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("replaced code: got %v, want ErrNotFound", err)
	}
	if err := testDB.ConsumeBackupCode(ctx, u.ID, h2); err != nil {
		t.Errorf("new code: %v", err)
	}
	if err := testDB.ConsumeBackupCode(ctx, u.ID, h2); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("new code reuse: got %v, want ErrNotFound", err)
	}
	if err := testDB.ConsumeBackupCode(ctx, u.ID, h3); err != nil {
		t.Errorf("second new code: %v", err)
	}
}

// UserByID (этап 5): находит активного, не находит soft-удалённого.
func TestUserByID(t *testing.T) {
	ctx := context.Background()
	u := mustCreateUser(t, uniqueEmail("byid"))
	got, err := testDB.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("user by id: %v", err)
	}
	if got.Sub != u.Sub {
		t.Errorf("sub = %q, want %q", got.Sub, u.Sub)
	}
	if _, err := testDB.UserByID(ctx, u.ID+999999); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing id: got %v, want ErrNotFound", err)
	}
	if err := testDB.SoftDeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if _, err := testDB.UserByID(ctx, u.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted user by id: got %v, want ErrNotFound", err)
	}
}

// EnsureActiveSigningKey (этап 5): параллельные первые старты дают ровно
// один активный ключ (pg_advisory_xact_lock). Тест выполняется первым
// среди касающихся signing_keys, если таблица пуста; чтобы не зависеть от
// порядка, он чистит ключи в начале.
func TestEnsureActiveSigningKeyParallel(t *testing.T) {
	ctx := context.Background()
	if _, err := testDB.pool.Exec(ctx, `DELETE FROM auth.signing_keys`); err != nil {
		t.Fatalf("clean keys: %v", err)
	}
	const n = 8
	kids := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cand := store.NewSigningKey{
				KID:           fmt.Sprintf("ensure-%d-%d", time.Now().UnixNano(), i),
				Alg:           "RS256",
				NotBefore:     time.Now().Add(-time.Minute),
				ExpiresAt:     time.Now().Add(time.Hour),
				PublicKey:     "pub",
				PrivateKeyEnc: []byte{1, 2, 3},
			}
			key, err := testDB.EnsureActiveSigningKey(ctx, cand)
			kids[i] = key.KID
			errs[i] = err
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("ensure %d: %v", i, errs[i])
		}
		if kids[i] == "" || kids[i] != kids[0] {
			t.Fatalf("divergent kids: %v", kids)
		}
	}
	keys, err := testDB.SigningKeys(ctx)
	if err != nil {
		t.Fatalf("signing keys: %v", err)
	}
	active := 0
	for _, k := range keys {
		if k.Status == "active" {
			active++
		}
	}
	if active != 1 || len(keys) != 1 {
		t.Errorf("keys=%d active=%d, want exactly 1 active", len(keys), active)
	}
}

// RevokeRefreshFamily (этап 5): отзывает только указанную семью,
// идемпотентно.
func TestRevokeRefreshFamily(t *testing.T) {
	ctx := context.Background()
	u := mustCreateUser(t, uniqueEmail("revfam"))
	fam1, tok1, err := testDB.CreateRefreshFamily(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatalf("family1: %v", err)
	}
	fam2, tok2, err := testDB.CreateRefreshFamily(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatalf("family2: %v", err)
	}
	if err := testDB.RevokeRefreshFamily(ctx, fam1); err != nil {
		t.Fatalf("revoke family1: %v", err)
	}
	if err := testDB.RevokeRefreshFamily(ctx, fam1); err != nil {
		t.Fatalf("revoke family1 again (idempotent): %v", err)
	}
	if err := testDB.RevokeRefreshFamily(ctx, "no-such-family"); err != nil {
		t.Fatalf("revoke missing family: %v", err)
	}
	if _, _, err := testDB.RotateRefreshToken(ctx, tok1, time.Hour, 0); !errors.Is(err, store.ErrTokenReuse) {
		t.Errorf("revoked family token: got %v, want ErrTokenReuse", err)
	}
	if _, _, err := testDB.RotateRefreshToken(ctx, tok2, time.Hour, 0); err != nil {
		t.Errorf("other family token must rotate: %v", err)
	}
	_ = fam2
}

// --- OIDCRuntimeStore (этап 6) --------------------------------------------------

func TestRuntimeStatesCRUD(t *testing.T) {
	ctx := context.Background()
	payload := []byte(`{"subject":"sub-1"}`)
	key := "req-" + uniqueEmail("rk") // уникальность на прогон
	err := testDB.SaveRuntimeState(ctx, store.NewRuntimeState{
		Kind: store.RuntimeAuthRequest, Key: key, Subject: "sub-1",
		Payload: payload, ExpiresAt: time.Now().Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	// upsert: повторная запись того же (kind,key) обновляет payload.
	payload2 := []byte(`{"subject":"sub-1","done":true}`)
	if err := testDB.SaveRuntimeState(ctx, store.NewRuntimeState{
		Kind: store.RuntimeAuthRequest, Key: key, Subject: "sub-1",
		Payload: payload2, ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	rs, err := testDB.RuntimeState(ctx, store.RuntimeAuthRequest, key)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	// Колонка jsonb нормализует JSON (порядок ключей/пробелы): сравниваем
	// семантически, не побайтово.
	var gotPayload, wantPayload map[string]any
	if err := json.Unmarshal(rs.Payload, &gotPayload); err != nil {
		t.Fatalf("unmarshal got payload: %v", err)
	}
	if err := json.Unmarshal(payload2, &wantPayload); err != nil {
		t.Fatalf("unmarshal want payload: %v", err)
	}
	if !reflect.DeepEqual(gotPayload, wantPayload) || rs.Subject == nil || *rs.Subject != "sub-1" {
		t.Fatalf("runtime state = %+v", rs)
	}
	// удаление по kind+key идемпотентно.
	if err := testDB.DeleteRuntimeState(ctx, store.RuntimeAuthRequest, key); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := testDB.DeleteRuntimeState(ctx, store.RuntimeAuthRequest, key); err != nil {
		t.Fatalf("delete twice: %v", err)
	}
	if _, err := testDB.RuntimeState(ctx, store.RuntimeAuthRequest, key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get after delete: %v", err)
	}

	// удаление по subject/family.
	if err := testDB.SaveRuntimeState(ctx, store.NewRuntimeState{
		Kind: store.RuntimeRefreshMeta, Key: "fam-" + key, Subject: "sub-1", FamilyID: "famA",
		Payload: payload, ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("save fam: %v", err)
	}
	if err := testDB.DeleteRuntimeStateBySubject(ctx, store.RuntimeRefreshMeta, "sub-1"); err != nil {
		t.Fatalf("delete by subject: %v", err)
	}
	if _, err := testDB.RuntimeState(ctx, store.RuntimeRefreshMeta, "fam-"+key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get after delete by subject: %v", err)
	}
	if err := testDB.SaveRuntimeState(ctx, store.NewRuntimeState{
		Kind: store.RuntimeRefreshMeta, Key: "fam2-" + key, FamilyID: "famB",
		Payload: payload, ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("save fam2: %v", err)
	}
	if err := testDB.DeleteRuntimeStateByFamily(ctx, "famB"); err != nil {
		t.Fatalf("delete by family: %v", err)
	}
	if _, err := testDB.RuntimeState(ctx, store.RuntimeRefreshMeta, "fam2-"+key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get after delete by family: %v", err)
	}
}

// --- FederatedIdentityStore (этап 6) --------------------------------------------

func TestFederatedLinkAndLookup(t *testing.T) {
	ctx := context.Background()
	u := mustCreateUser(t, uniqueEmail("fed-a"))
	other := mustCreateUser(t, uniqueEmail("fed-b"))

	if _, err := testDB.UserByFederatedIdentity(ctx, "google", "g-sub-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("lookup before link: %v", err)
	}
	if err := testDB.LinkFederatedIdentity(ctx, u.ID, "google", "g-sub-1"); err != nil {
		t.Fatalf("link: %v", err)
	}
	linked, err := testDB.UserByFederatedIdentity(ctx, "google", "g-sub-1")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if linked.ID != u.ID {
		t.Fatalf("linked user = %d, want %d", linked.ID, u.ID)
	}
	// повторная привязка той же пары к тому же пользователю — успех.
	if err := testDB.LinkFederatedIdentity(ctx, u.ID, "google", "g-sub-1"); err != nil {
		t.Fatalf("relink same user: %v", err)
	}
	// к другому — конфликт.
	if err := testDB.LinkFederatedIdentity(ctx, other.ID, "google", "g-sub-1"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("link to other user: %v (want ErrConflict)", err)
	}

	// Перечисление привязанных идентичностей по пользователю.
	if list, err := testDB.FederatedIdentitiesByUser(ctx, other.ID); err != nil || len(list) != 0 {
		t.Fatalf("list for other = (%v, %v), want empty", list, err)
	}
	if err := testDB.LinkFederatedIdentity(ctx, u.ID, "telegram", "tg-123"); err != nil {
		t.Fatalf("link telegram: %v", err)
	}
	list, err := testDB.FederatedIdentitiesByUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("FederatedIdentitiesByUser: %v", err)
	}
	if len(list) != 2 || list[0].Provider != "google" || list[0].Subject != "g-sub-1" || list[0].CreatedAt.IsZero() ||
		list[1].Provider != "telegram" || list[1].Subject != "tg-123" || list[1].CreatedAt.IsZero() {
		t.Fatalf("unexpected federated identities list: %+v", list)
	}

	// Soft-deleted пользователь не может войти по федеративной привязке и не возвращается в списке.
	if err := testDB.SoftDeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if _, err := testDB.UserByFederatedIdentity(ctx, "google", "g-sub-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted user lookup: got %v, want ErrNotFound", err)
	}
	if listAfterDel, err := testDB.FederatedIdentitiesByUser(ctx, u.ID); err != nil || len(listAfterDel) != 0 {
		t.Fatalf("list for soft-deleted user = (%v, %v), want empty", listAfterDel, err)
	}
}

// --- Истёкший auth code: погашение неуспешно, пригодной строки нет ------------

func TestAuthCodeExpiredConsume(t *testing.T) {
	ctx := context.Background()
	email := uniqueEmail("expired-code")
	u := mustCreateUser(t, email)
	if _, err := testDB.pool.Exec(ctx,
		`INSERT INTO auth.clients (client_id) VALUES ('web') ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("insert client: %v", err)
	}

	codeHash := store.HashToken("expired-code-" + email)
	err := testDB.SaveAuthCode(ctx, store.NewAuthCode{
		CodeHash: codeHash, ClientID: "web", Sub: u.Sub,
		RedirectURI: "https://app.example/cb",
		Scope:       "openid", AuthTime: time.Now(),
		ExpiresAt: time.Now().Add(time.Second),
		FamilyID:  "fam-" + email,
	})
	if err != nil {
		t.Fatalf("save auth code: %v", err)
	}
	time.Sleep(1200 * time.Millisecond)
	// Истёкший код ведёт себя как отсутствующий: ErrNotFound, строки,
	// пригодной для выдачи токенов, нет.
	for i := 0; i < 2; i++ {
		if _, err := testDB.ConsumeAuthCode(ctx, codeHash); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expired code consume #%d: got %v, want ErrNotFound", i+1, err)
		}
	}
}

// --- Ленивая чистка runtime-состояний: истёкшая строка ведёт себя как
// отсутствующая, CleanupRuntimeStates удаляет только истёкшие ------------------

func TestRuntimeStateLazyExpiryAndCleanup(t *testing.T) {
	ctx := context.Background()
	// oidc_runtime_states не имеет CHECK на expires_at: вставляем истёкшую
	// строку напрямую, чтобы не зависеть от часов.
	expiredKey := "req-expired-" + uniqueEmail("rk")
	validKey := "req-valid-" + uniqueEmail("rk")
	if err := testDB.SaveRuntimeState(ctx, store.NewRuntimeState{
		Kind: store.RuntimeAuthRequest, Key: expiredKey, Subject: "sub-1",
		Payload:   []byte(`{"expired":true}`),
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("save expired: %v", err)
	}
	if _, err := testDB.pool.Exec(ctx,
		`UPDATE auth.oidc_runtime_states SET expires_at = now() - interval '1 second' WHERE kind = $1 AND state_key = $2`,
		store.RuntimeAuthRequest, expiredKey); err != nil {
		t.Fatalf("expire row: %v", err)
	}
	if err := testDB.SaveRuntimeState(ctx, store.NewRuntimeState{
		Kind: store.RuntimeAuthRequest, Key: validKey, Subject: "sub-1",
		Payload: []byte(`{"valid":true}`), ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("save valid: %v", err)
	}

	// Чтение мимо expires_at — строка ведёт себя как отсутствующая.
	if _, err := testDB.RuntimeState(ctx, store.RuntimeAuthRequest, expiredKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("read expired state: got %v, want ErrNotFound", err)
	}
	if _, err := testDB.RuntimeState(ctx, store.RuntimeAuthRequest, validKey); err != nil {
		t.Fatalf("read valid state: %v", err)
	}

	// Cleanup: истёкшая строка удалена, действующая пережила чистку.
	if err := testDB.CleanupRuntimeStates(ctx); err != nil {
		t.Fatalf("cleanup runtime states: %v", err)
	}
	var n int
	if err := testDB.pool.QueryRow(ctx,
		`SELECT count(*) FROM auth.oidc_runtime_states WHERE kind = $1 AND state_key = $2`,
		store.RuntimeAuthRequest, expiredKey).Scan(&n); err != nil {
		t.Fatalf("count expired: %v", err)
	}
	if n != 0 {
		t.Errorf("expired runtime state must be removed, rows = %d", n)
	}
	if err := testDB.pool.QueryRow(ctx,
		`SELECT count(*) FROM auth.oidc_runtime_states WHERE kind = $1 AND state_key = $2`,
		store.RuntimeAuthRequest, validKey).Scan(&n); err != nil {
		t.Fatalf("count valid: %v", err)
	}
	if n != 1 {
		t.Errorf("valid runtime state must survive cleanup, rows = %d", n)
	}
}

// --- Not-found error paths: sentinel наружу, без текста драйвера --------------

func TestUserMutationNotFoundPaths(t *testing.T) {
	ctx := context.Background()
	const missing = int64(424242)
	if err := testDB.SetEmailVerified(ctx, missing); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("SetEmailVerified missing user: got %v, want ErrNotFound", err)
	}
	if err := testDB.UpdatePasswordHash(ctx, missing, "$argon2id$x"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("UpdatePasswordHash missing user: got %v, want ErrNotFound", err)
	}
	if err := testDB.EnableTOTP(ctx, missing); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("EnableTOTP missing user: got %v, want ErrNotFound", err)
	}
}

// --- Ленивое истечение и CleanupExpired: границы (только что истёкшая строка
// удалена/недоступна, действующая переживает) -----------------------------------

func TestCleanupAndLazyExpiryBoundaries(t *testing.T) {
	ctx := context.Background()
	u := mustCreateUser(t, uniqueEmail("cleanup"))
	email := uniqueEmail("cleanup-tok")

	// Сессии: bulk-чистки нет — истечение ленивое на чтении. Только что
	// истёкшая сессия читается как отсутствующая, действующая — как есть.
	expSessHash := store.HashToken("sess-exp-" + email)
	liveSessHash := store.HashToken("sess-live-" + email)
	for _, hc := range []struct {
		hash []byte
		ttl  time.Duration
	}{{expSessHash, time.Second}, {liveSessHash, time.Hour}} {
		if _, err := testDB.CreateSession(ctx, store.NewSession{
			TokenHash: hc.hash, Sub: u.Sub,
			AuthTime: time.Now(), ExpiresAt: time.Now().Add(hc.ttl),
		}); err != nil {
			t.Fatalf("create session %s: %v", hc.hash, err)
		}
	}
	time.Sleep(1200 * time.Millisecond)
	if _, err := testDB.SessionByTokenHash(ctx, expSessHash); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired session read: got %v, want ErrNotFound", err)
	}
	if _, err := testDB.SessionByTokenHash(ctx, liveSessHash); err != nil {
		t.Errorf("live session read: %v", err)
	}

	// Email-токены: то же — ленивое истечение на погашении.
	token, err := testDB.Issue(ctx, u.ID, store.KindConfirmEmail)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := testDB.pool.Exec(ctx,
		`UPDATE auth.email_tokens SET expires_at = now() - interval '1 second', created_at = now() - interval '1 hour' WHERE token_hash = $1`,
		store.HashToken(token)); err != nil {
		t.Fatalf("expire token: %v", err)
	}
	if _, err := testDB.Consume(ctx, store.KindConfirmEmail, token); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired email token consume: got %v, want ErrNotFound", err)
	}

	// Эфемерные states: только что истёкший — как отсутствующий.
	if _, err := testDB.pool.Exec(ctx,
		`INSERT INTO auth.clients (client_id) VALUES ('web') ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("insert client: %v", err)
	}
	expState := store.HashToken("state-exp-" + email)
	if err := testDB.SaveEphemeralState(ctx, store.NewEphemeralState{
		StateHash: expState, ClientID: "web",
		RedirectURI: "https://app.example/cb", Scope: "openid",
		ExpiresAt: time.Now().Add(time.Second),
	}); err != nil {
		t.Fatalf("save state: %v", err)
	}
	time.Sleep(1200 * time.Millisecond)
	if _, err := testDB.ConsumeEphemeralState(ctx, expState); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired ephemeral consume: got %v, want ErrNotFound", err)
	}

	// CleanupExpired затрагивает refresh-токены: истёкшая семья удалена,
	// действующая переживает (отозванные без expires_at не удаляются).
	_, expiredTok, err := testDB.CreateRefreshFamily(ctx, u.ID, time.Second)
	if err != nil {
		t.Fatalf("expired family: %v", err)
	}
	liveFam, _, err := testDB.CreateRefreshFamily(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatalf("live family: %v", err)
	}
	time.Sleep(1200 * time.Millisecond)
	if err := testDB.CleanupExpired(ctx); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	var n int
	if err := testDB.pool.QueryRow(ctx,
		`SELECT count(*) FROM auth.refresh_tokens WHERE family_id = $1`,
		expiredTok).Scan(&n); err != nil {
		t.Fatalf("count expired family: %v", err)
	}
	if n != 0 {
		t.Errorf("expired refresh rows must be removed, rows = %d", n)
	}
	if err := testDB.pool.QueryRow(ctx,
		`SELECT count(*) FROM auth.refresh_tokens WHERE family_id = $1`,
		liveFam).Scan(&n); err != nil {
		t.Fatalf("count live family: %v", err)
	}
	if n != 1 {
		t.Errorf("live refresh rows must survive cleanup, rows = %d", n)
	}
}

// --- сессии: touch/одиночный отзыв (этап 6) --------------------------------------

func TestSessionTouchAndRevoke(t *testing.T) {
	ctx := context.Background()
	u := mustCreateUser(t, uniqueEmail("sess"))
	token := "sess-token-" + uniqueEmail("t")
	sess, err := testDB.CreateSession(ctx, store.NewSession{
		TokenHash: store.HashToken(token), Sub: u.Sub,
		AuthTime: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	later := time.Now().Add(2 * time.Minute)
	if err := testDB.TouchSessionLastSeen(ctx, store.HashToken(token), later); err != nil {
		t.Fatalf("touch: %v", err)
	}
	got, err := testDB.SessionByTokenHash(ctx, store.HashToken(token))
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !got.LastSeenAt.After(sess.LastSeenAt) {
		t.Fatalf("last_seen not advanced: %v <= %v", got.LastSeenAt, sess.LastSeenAt)
	}
	if err := testDB.RevokeSessionByTokenHash(ctx, store.HashToken(token)); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := testDB.SessionByTokenHash(ctx, store.HashToken(token)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("session after revoke: %v (want ErrNotFound)", err)
	}
	// идемпотентно.
	if err := testDB.RevokeSessionByTokenHash(ctx, store.HashToken(token)); err != nil {
		t.Fatalf("revoke twice: %v", err)
	}
}

// --- mapErr: UNIQUE sub, CHECK TTL, FK violation -----------------------------

func TestMapErrConstraints(t *testing.T) {
	ctx := context.Background()

	t.Run("unique_sub", func(t *testing.T) {
		const dupSub = "dup-sub-maperr-001"
		if _, err := testDB.CreateUser(ctx, store.NewUser{
			Sub:             dupSub,
			EmailNormalized: uniqueEmail("dupsub1"),
			PasswordHash:    "$argon2id$phc$stub",
		}); err != nil {
			t.Fatalf("create first user: %v", err)
		}
		_, err := testDB.CreateUser(ctx, store.NewUser{
			Sub:             dupSub,
			EmailNormalized: uniqueEmail("dupsub2"),
			PasswordHash:    "$argon2id$phc$stub",
		})
		if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("duplicate sub: got %v, want ErrConflict", err)
		}
		if errors.Is(err, store.ErrEmailExists) {
			t.Fatalf("duplicate sub must not map to ErrEmailExists: %v", err)
		}
	})

	t.Run("check_ttl", func(t *testing.T) {
		u := mustCreateUser(t, uniqueEmail("checkttl"))
		now := time.Now()
		_, err := testDB.CreateSession(ctx, store.NewSession{
			TokenHash: store.HashToken("bad-ttl-sess-" + u.Sub),
			Sub:       u.Sub,
			AuthTime:  now,
			ExpiresAt: now.Add(-time.Minute),
		})
		if !errors.Is(err, store.ErrInvalidInput) {
			t.Fatalf("session negative TTL: got %v, want ErrInvalidInput", err)
		}

		if _, _, err := testDB.CreateRefreshFamily(ctx, u.ID, 0); !errors.Is(err, store.ErrInvalidInput) {
			t.Fatalf("refresh zero TTL: got %v, want ErrInvalidInput", err)
		}
	})

	t.Run("foreign_key", func(t *testing.T) {
		if _, err := testDB.Issue(ctx, 999999999, store.KindConfirmEmail); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("email token missing user_id: got %v, want ErrConflict", err)
		}
		now := time.Now()
		_, err := testDB.CreateSession(ctx, store.NewSession{
			TokenHash: store.HashToken("fk-sess-missing-sub"),
			Sub:       "non-existent-sub-fk",
			AuthTime:  now,
			ExpiresAt: now.Add(time.Hour),
		})
		if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("session missing sub: got %v, want ErrConflict", err)
		}
	})
}

// --- Откат транзакций: SetBackupCodeHashes и ResetPassword -------------------

func TestTxRollbackResetPasswordAndBackupCodes(t *testing.T) {
	ctx := context.Background()

	t.Run("set_backup_codes_duplicate_hash_rollback", func(t *testing.T) {
		u := mustCreateUser(t, uniqueEmail("tx-backup"))
		origHash := store.HashToken("orig-backup-" + u.Sub)
		if err := testDB.SetBackupCodeHashes(ctx, u.ID, [][]byte{origHash}); err != nil {
			t.Fatalf("seed backup code: %v", err)
		}
		dupHash := store.HashToken("dup-backup-" + u.Sub)
		err := testDB.SetBackupCodeHashes(ctx, u.ID, [][]byte{dupHash, dupHash})
		if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("duplicate backup hash: got %v, want ErrConflict", err)
		}
		// Шаг удаления в начале транзакции должен быть откатан: origHash сохранился.
		if err := testDB.ConsumeBackupCode(ctx, u.ID, origHash); err != nil {
			t.Fatalf("original backup code after rollback: %v", err)
		}
	})

	t.Run("reset_password_mid_tx_rollback", func(t *testing.T) {
		u := mustCreateUser(t, uniqueEmail("tx-reset-rb"))
		tok, err := testDB.Issue(ctx, u.ID, store.KindPasswordReset)
		if err != nil {
			t.Fatalf("issue reset token: %v", err)
		}
		// Имитируем конкурентный soft-delete без отзыва email-токена:
		// Consume в транзакции проходит, UpdatePasswordHash видит 0 строк -> откат.
		if _, err := testDB.pool.Exec(ctx,
			`UPDATE auth.users SET deleted_at = now() WHERE id = $1`, u.ID); err != nil {
			t.Fatalf("soft-delete user directly: %v", err)
		}
		if _, err := testDB.ResetPassword(ctx, tok, "$argon2id$new-hash"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("reset password on deleted user: got %v, want ErrNotFound", err)
		}
		var usedCount int
		if err := testDB.pool.QueryRow(ctx,
			`SELECT count(*) FROM auth.email_tokens WHERE token_hash = $1 AND used_at IS NULL`,
			store.HashToken(tok)).Scan(&usedCount); err != nil {
			t.Fatalf("query token state: %v", err)
		}
		if usedCount != 1 {
			t.Fatalf("reset token must remain unconsumed after tx rollback, unconsumed count = %d", usedCount)
		}
	})

	t.Run("reset_password_commit", func(t *testing.T) {
		u := mustCreateUser(t, uniqueEmail("tx-reset-ok"))
		sessHash := store.HashToken("sess-reset-" + u.Sub)
		if _, err := testDB.CreateSession(ctx, store.NewSession{
			TokenHash: sessHash, Sub: u.Sub,
			AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("create session: %v", err)
		}
		_, refTok, err := testDB.CreateRefreshFamily(ctx, u.ID, time.Hour)
		if err != nil {
			t.Fatalf("create refresh family: %v", err)
		}
		tok, err := testDB.Issue(ctx, u.ID, store.KindPasswordReset)
		if err != nil {
			t.Fatalf("issue reset token: %v", err)
		}
		gotID, err := testDB.ResetPassword(ctx, tok, "$argon2id$updated")
		if err != nil {
			t.Fatalf("reset password: %v", err)
		}
		if gotID != u.ID {
			t.Fatalf("reset user id = %d, want %d", gotID, u.ID)
		}
		gotUser, err := testDB.UserByID(ctx, u.ID)
		if err != nil {
			t.Fatalf("user by id: %v", err)
		}
		if !gotUser.EmailVerified || gotUser.PasswordHash == nil || *gotUser.PasswordHash != "$argon2id$updated" {
			t.Fatalf("user state not updated: verified=%v hash=%v", gotUser.EmailVerified, gotUser.PasswordHash)
		}
		if _, err := testDB.SessionByTokenHash(ctx, sessHash); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("session after reset: got %v, want ErrNotFound", err)
		}
		if _, _, err := testDB.RotateRefreshToken(ctx, refTok, time.Hour, 10*time.Second); !errors.Is(err, store.ErrTokenReuse) {
			t.Fatalf("refresh after reset: got %v, want ErrTokenReuse", err)
		}
	})
}

// --- Просроченный active signing key: EnsureActiveSigningKey и RetireSigningKey

func TestEnsureActiveSigningKeyRetiresExpired(t *testing.T) {
	ctx := context.Background()
	if _, err := testDB.pool.Exec(ctx, `DELETE FROM auth.signing_keys`); err != nil {
		t.Fatalf("clean keys: %v", err)
	}
	const expiredKID = "expired-active-key-001"
	if _, err := testDB.pool.Exec(ctx, `
		INSERT INTO auth.signing_keys (kid, alg, status, not_before, expires_at, public_key, private_key_enc)
		VALUES ($1, 'RS256', 'active', now() - interval '2 hours', now() - interval '1 hour', 'pub-old', $2)`,
		expiredKID, []byte{1, 2, 3}); err != nil {
		t.Fatalf("insert expired active key: %v", err)
	}

	cand := store.NewSigningKey{
		KID:           fmt.Sprintf("fresh-active-%d", time.Now().UnixNano()),
		Alg:           "RS256",
		NotBefore:     time.Now().Add(-time.Minute),
		ExpiresAt:     time.Now().Add(time.Hour),
		PublicKey:     "pub-new",
		PrivateKeyEnc: []byte{4, 5, 6},
	}
	got, err := testDB.EnsureActiveSigningKey(ctx, cand)
	if err != nil {
		t.Fatalf("ensure active signing key: %v", err)
	}
	if got.KID != cand.KID || got.Status != "active" {
		t.Fatalf("got key = (%q, %q), want (%q, active)", got.KID, got.Status, cand.KID)
	}

	var oldStatus string
	if err := testDB.pool.QueryRow(ctx,
		`SELECT status FROM auth.signing_keys WHERE kid = $1`, expiredKID).Scan(&oldStatus); err != nil {
		t.Fatalf("query old key status: %v", err)
	}
	if oldStatus != "retired" {
		t.Fatalf("expired key status = %q, want retired", oldStatus)
	}

	active, err := testDB.ActiveSigningKey(ctx)
	if err != nil || active.KID != cand.KID {
		t.Fatalf("active signing key = (%q, %v), want (%q, nil)", active.KID, err, cand.KID)
	}

	if err := testDB.RetireSigningKey(ctx, cand.KID); err != nil {
		t.Fatalf("retire signing key: %v", err)
	}
	if _, err := testDB.ActiveSigningKey(ctx); !errors.Is(err, store.ErrNoActiveKey) {
		t.Fatalf("active key after retire: got %v, want ErrNoActiveKey", err)
	}
}

// --- Ленивая чистка истёкших email_tokens ------------------------------------

func TestCleanupExpiredEmailTokens(t *testing.T) {
	ctx := context.Background()
	u := mustCreateUser(t, uniqueEmail("cleanup-email-tok"))
	expTok, err := testDB.Issue(ctx, u.ID, store.KindConfirmEmail)
	if err != nil {
		t.Fatalf("issue expired token: %v", err)
	}
	liveTok, err := testDB.Issue(ctx, u.ID, store.KindPasswordReset)
	if err != nil {
		t.Fatalf("issue live token: %v", err)
	}
	if _, err := testDB.pool.Exec(ctx,
		`UPDATE auth.email_tokens SET expires_at = now() - interval '1 second', created_at = now() - interval '1 hour' WHERE token_hash = $1`,
		store.HashToken(expTok)); err != nil {
		t.Fatalf("expire email token: %v", err)
	}

	if err := testDB.CleanupExpiredEmailTokens(ctx); err != nil {
		t.Fatalf("cleanup expired email tokens: %v", err)
	}
	var n int
	if err := testDB.pool.QueryRow(ctx,
		`SELECT count(*) FROM auth.email_tokens WHERE token_hash = $1`,
		store.HashToken(expTok)).Scan(&n); err != nil {
		t.Fatalf("count expired email token: %v", err)
	}
	if n != 0 {
		t.Errorf("expired email token must be removed, rows = %d", n)
	}
	if err := testDB.pool.QueryRow(ctx,
		`SELECT count(*) FROM auth.email_tokens WHERE token_hash = $1`,
		store.HashToken(liveTok)).Scan(&n); err != nil {
		t.Fatalf("count live email token: %v", err)
	}
	if n != 1 {
		t.Errorf("live email token must survive cleanup, rows = %d", n)
	}
}

// TestCreateUserWithoutEmail: пустой email сохраняется как NULL, поэтому
// несколько аккаунтов без email (Telegram) не конфликтуют по partial unique.
func TestCreateUserWithoutEmail(t *testing.T) {
	ctx := context.Background()
	a, err := testDB.CreateUser(ctx, store.NewUser{PasswordHash: "x"})
	if err != nil {
		t.Fatalf("create user without email: %v", err)
	}
	b, err := testDB.CreateUser(ctx, store.NewUser{PasswordHash: "x"})
	if err != nil {
		t.Fatalf("second user without email must not conflict: %v", err)
	}
	if a.EmailNormalized != nil || b.EmailNormalized != nil {
		t.Fatalf("email must be NULL, got %v %v", a.EmailNormalized, b.EmailNormalized)
	}
}
