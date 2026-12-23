// Адаптер op.Storage поверх store-интерфейсов.
//
// Хранение по местам (этап 6, фикс medium-отклонения stage 5):
//   - при заданном Config.Runtime (store.OIDCRuntimeStore, реализация —
//     store/postgres поверх auth.oidc_runtime_states) pending auth-requests,
//     refresh/access-мета и tombstones использованных кодов переживают
//     рестарт: карта в памяти — write-through/read-through кэш поверх БД,
//     payload содержит только несекретные данные (сырые токены в БД не
//     попадают никогда). Без Runtime — прежнее поведение: только память.
//   - рестарт между выдачей кода и /token покрывается реконструкцией
//     auth-request из строки auth.oauth_codes (client/scope/challenge/
//     nonce/sub/auth_time там есть): обмен кода работает, но исходная
//     refresh-семья логина теряется — адаптер минтит НОВУЮ семью и отзывает
//     старую (RevokeRefreshFamily), amr в этом пути = pwd (см. отчёт).
//   - сами auth codes — в БД (auth.oauth_codes, только хэш, TTL<=60s):
//     пишутся в SaveAuthCode, атомарно погашаются в AuthRequestByCode
//     через EphemeralStore.ConsumeAuthCode. Reuse после погашения
//     детектится tombstone (память + БД) и отзывает семью через
//     RefreshStore.RevokeRefreshFamily.
//   - refresh-токены — только хэш в БД; ротация store.RotateRefreshToken
//     (family+grace в postgres), сырой токен брокер выдаёт при логине
//     (FinalizeLogin) и при ротации — адаптер возвращает его клиенту
//     из CreateAccessAndRefreshTokens, как задумано формой этапа 4.
//   - access-токены существуют только как JWT (RS256); jti→scopes/
//     client мета (память + БД) нужна userinfo/introspection/revoke.
//
// Разделение состояния (T-A6, решение владельца D3=β): Storage агрегирует
// под-хранилища, каждое со СВОИМ sync.Mutex:
//
//   - authReqStore (authrequest.go)  — pending + codes под одним mutex:
//     удаление pending вместе с её кодом атомарно, чистка codes
//     консистентна с pending;
//   - usedCodeStore (runtime.go)      — tombstones погашенных кодов;
//   - refreshMetaStore (tokens.go)    — мета refresh-токенов;
//   - accessMetaStore (tokens.go)     — мета access-токенов (jti).
//
// Таблица lock-ordering: общего s.mu НЕТ. Единственное правило — mutex
// одновременно держится максимум ОДНОГО под-хранилища; любая операция,
// работающая с несколькими картами (CreateAuthRequest,
// CreateAccessAndRefreshTokens, AuthRequestByCode, DeleteAuthRequest,
// TerminateSession, revokeFamily), захватывает mutex'ы под-хранилищ
// строго ПОСЛЕДОВАТЕЛЬНО, отпуская предыдущий до захвата следующего.
// Порядок захвата (когда она всё же нужна последовательность освобождения):
// authReqs → usedCodes → refreshMeta → accessMeta; вложенных захватов нет,
// поэтому инверсия порядка невозможна. Инвариант «одна операция — одна
// критическая секция» сохранён там, где он был: погашение auth-кода
// атомарно в БД (ConsumeAuthCode), done+persist — persist вне st.mu
// (инвариант T-B1), lookupPending — память → БД → повторный insert
// под локом authReqStore. Инвариант пары pending+codes (DeleteAuthRequest,
// purge codes) остаётся под общим mutex authReqStore.
package oidc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/store"
)

var (
	_ op.Storage                        = (*Storage)(nil)
	_ op.CanSetUserinfoFromRequest      = (*Storage)(nil)
	_ op.CanGetPrivateClaimsFromRequest = (*Storage)(nil)
)

// usedCodeTombstoneTTL — сколько живёт tombstone погашенного кода в БД
// (сверх expires_at самого кода): окно, в котором reuse ретроактивно
// отзывает семью. Сырой код к этому моменту уже невосстановим (хэш).
const usedCodeTombstoneTTL = 10 * time.Minute

// Storage — реализация zitadel op.Storage поверх store/*.
type Storage struct {
	cfg normalizedConfig

	authReqs  *authReqStore
	usedCodes *usedCodeStore
	refresh   *refreshMetaStore
	access    *accessMetaStore

	// cleanupLastUnix — atomic time-gate последнего CleanupRuntimeStates
	// (unix-секунды); без mutex и без тикеров.
	cleanupLastUnix atomic.Int64
}

// newStorage собирает Storage с инициализированными под-хранилищами.
func newStorage(nc normalizedConfig) *Storage {
	return &Storage{
		cfg:       nc,
		authReqs:  newAuthReqStore(),
		usedCodes: newUsedCodeStore(),
		refresh:   newRefreshMetaStore(),
		access:    newAccessMetaStore(),
	}
}

// runtimeCleanupInterval — минимальный интервал между вызовами
// CleanupRuntimeStates (ленивая чистка не чаще раза в 10 минут).
const runtimeCleanupInterval = 10 * time.Minute

type usedCode struct {
	familyID  string
	subject   string
	usedAt    time.Time
	expiresAt time.Time
}

type refreshMeta struct {
	subject   string
	clientID  string
	familyID  string
	scopes    []string
	audience  []string
	amr       []string
	authTime  time.Time
	expiresAt time.Time
}

type accessMeta struct {
	subject   string
	clientID  string
	scopes    []string
	audience  []string
	expiresAt time.Time
}

// --- персистентные payload'ы (JSON без секретов) ------------------------------

type authRequestPersist struct {
	Request         oidc.AuthRequest `json:"request"`
	Subject         string           `json:"subject"`
	Done            bool             `json:"done"`
	AuthTime        time.Time        `json:"auth_time"`
	CreatedAt       time.Time        `json:"created_at"`
	AMR             []string         `json:"amr,omitempty"`
	Audience        []string         `json:"audience,omitempty"`
	PasswordUserSub string           `json:"password_user_sub,omitempty"`
}

type refreshMetaPersist struct {
	Subject   string    `json:"subject"`
	ClientID  string    `json:"client_id"`
	FamilyID  string    `json:"family_id"`
	Scopes    []string  `json:"scopes,omitempty"`
	Audience  []string  `json:"audience,omitempty"`
	AMR       []string  `json:"amr,omitempty"`
	AuthTime  time.Time `json:"auth_time"`
	ExpiresAt time.Time `json:"expires_at"`
}

type accessMetaPersist struct {
	Subject   string    `json:"subject"`
	ClientID  string    `json:"client_id"`
	Scopes    []string  `json:"scopes,omitempty"`
	Audience  []string  `json:"audience,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

type usedCodePersist struct {
	FamilyID string    `json:"family_id"`
	Subject  string    `json:"subject"`
	UsedAt   time.Time `json:"used_at"`
}

// runtimeCleaner — опциональная ленивая чистка истёкших строк БД
// (реализует store/postgres.DB; собственных тикеров нет).
type runtimeCleaner interface {
	CleanupRuntimeStates(ctx context.Context) error
}

// emailTokenCleaner — опциональная ленивая чистка истёкших email_tokens
// (реализует store/postgres.DB).
type emailTokenCleaner interface {
	CleanupExpiredEmailTokens(ctx context.Context) error
}

// --- authRequestState ---------------------------------------------------------

type authRequestState struct {
	mu        sync.Mutex
	id        string
	req       oidc.AuthRequest // снимок распарсенного запроса (неизменяем)
	subject   string           // hint-subject, после логина — аутентифицированный sub
	done      bool
	authTime  time.Time
	createdAt time.Time
	amr       []string
	audience  []string

	login           *broker.LoginResult // результат FinalizeLogin (сырой refresh одноразовый)
	passwordUser    *broker.AuthenticatedUser
	passwordUserSub string
	codeHash        []byte
	codeConsumed    bool
	// codeFamilyID — семья из строки oauth_codes (реконструкция после
	// рестарта: login-результат потерян, семья минтится заново).
	codeFamilyID string
}

func cloneAuthRequest(r *oidc.AuthRequest) oidc.AuthRequest {
	cp := *r
	cp.Scopes = append(oidc.SpaceDelimitedArray(nil), r.Scopes...)
	cp.Prompt = append(oidc.SpaceDelimitedArray(nil), r.Prompt...)
	cp.ACRValues = append(oidc.SpaceDelimitedArray(nil), r.ACRValues...)
	cp.UILocales = append(oidc.Locales(nil), r.UILocales...)
	if r.MaxAge != nil {
		v := *r.MaxAge
		cp.MaxAge = &v
	}
	return cp
}

func (s *authRequestState) GetID() string { return s.id }

func (s *authRequestState) GetACR() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ""
}

func (s *authRequestState) GetAMR() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.amr...)
}

func (s *authRequestState) GetAudience() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.audience...)
}

func (s *authRequestState) GetAuthTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authTime
}

func (s *authRequestState) GetClientID() string { return s.req.ClientID }

func (s *authRequestState) GetCodeChallenge() *oidc.CodeChallenge {
	if s.req.CodeChallenge == "" {
		return nil
	}
	return &oidc.CodeChallenge{Challenge: s.req.CodeChallenge, Method: s.req.CodeChallengeMethod}
}

func (s *authRequestState) GetNonce() string { return s.req.Nonce }

func (s *authRequestState) GetRedirectURI() string { return s.req.RedirectURI }

func (s *authRequestState) GetResponseType() oidc.ResponseType { return s.req.ResponseType }

func (s *authRequestState) GetResponseMode() oidc.ResponseMode { return s.req.ResponseMode }

func (s *authRequestState) GetScopes() []string {
	return append([]string(nil), s.req.Scopes...)
}

func (s *authRequestState) GetState() string { return s.req.State }

func (s *authRequestState) GetSubject() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.subject
}

func (s *authRequestState) Done() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.done
}

var (
	_ op.AuthRequest    = (*authRequestState)(nil)
	_ op.TokenRequest   = (*authRequestState)(nil)
	_ op.IDTokenRequest = (*authRequestState)(nil)
)

// --- refreshTokenRequest -------------------------------------------------------

type refreshTokenRequest struct {
	subject  string
	clientID string
	scopes   []string
	audience []string
	amr      []string
	authTime time.Time
	familyID string
}

func (r *refreshTokenRequest) GetAMR() []string {
	return append([]string(nil), r.amr...)
}
func (r *refreshTokenRequest) GetAudience() []string {
	return append([]string(nil), r.audience...)
}
func (r *refreshTokenRequest) GetAuthTime() time.Time { return r.authTime }
func (r *refreshTokenRequest) GetClientID() string    { return r.clientID }
func (r *refreshTokenRequest) GetScopes() []string {
	return append([]string(nil), r.scopes...)
}
func (r *refreshTokenRequest) GetSubject() string { return r.subject }
func (r *refreshTokenRequest) SetCurrentScopes(scopes []string) {
	r.scopes = append([]string(nil), scopes...)
}

var (
	_ op.RefreshTokenRequest = (*refreshTokenRequest)(nil)
	_ op.TokenRequest        = (*refreshTokenRequest)(nil)
	_ op.IDTokenRequest      = (*refreshTokenRequest)(nil)
)

// --- helpers -------------------------------------------------------------------

func tokenHashHex(token string) string {
	return hex.EncodeToString(store.HashToken(token))
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("oidc: entropy: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func strPtrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func strValOrEmpty(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// runtime возвращает персистентное хранилище или nil (режим памяти).
func (s *Storage) runtime() store.OIDCRuntimeStore { return s.cfg.cfg.Runtime }

// maybeCleanupRuntime — ленивая чистка истёкших runtime-строк: time-gate без
// тикера — не чаще раза в runtimeCleanupInterval; часы — s.cfg.now(); gate —
// atomic CAS по unix-времени (первый вызов проходит всегда, последний
// зафиксированный интервал читается lock-free).
func (s *Storage) maybeCleanupRuntime(ctx context.Context) {
	now := s.cfg.now().Unix()
	last := s.cleanupLastUnix.Load()
	if last != 0 && now-last < int64(runtimeCleanupInterval/time.Second) {
		return
	}
	if !s.cleanupLastUnix.CompareAndSwap(last, now) {
		return // параллельный вызов уже открыл окно чистки
	}
	if rt := s.runtime(); rt != nil {
		if c, ok := rt.(runtimeCleaner); ok {
			_ = c.CleanupRuntimeStates(ctx) // best-effort: чистка не блокирует флоу
		}
	}
	if s.cfg.cfg.Refresh != nil {
		_ = s.cfg.cfg.Refresh.CleanupExpired(ctx)
	}
	if s.cfg.cfg.Ephemeral != nil {
		_ = s.cfg.cfg.Ephemeral.CleanupExpired(ctx)
	}
	for _, candidate := range []any{s.cfg.cfg.Ephemeral, s.cfg.cfg.Refresh, s.cfg.cfg.Runtime, s.cfg.cfg.Users} {
		if ec, ok := candidate.(emailTokenCleaner); ok {
			_ = ec.CleanupExpiredEmailTokens(ctx)
			break
		}
	}
}

// persistAuthRequest пишет снимок pending-авторизации (без результата
// логина: сырые токены в БД не попадают). Вызывается вне s.mu.
func (s *Storage) persistAuthRequest(ctx context.Context, st *authRequestState) error {
	rt := s.runtime()
	if rt == nil {
		return nil
	}
	st.mu.Lock()
	payload := authRequestPersist{
		Request:         st.req,
		Subject:         st.subject,
		Done:            st.done,
		AuthTime:        st.authTime,
		CreatedAt:       st.createdAt,
		AMR:             append([]string(nil), st.amr...),
		Audience:        append([]string(nil), st.audience...),
		PasswordUserSub: st.passwordUserSub,
	}
	st.mu.Unlock()
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("oidc: marshal auth request state: %w", err)
	}
	expiresAt := payload.CreatedAt.Add(s.cfg.authReqTTL)
	if payload.Done && payload.AuthTime.After(payload.CreatedAt) {
		if maxExp := payload.AuthTime.Add(s.cfg.authReqTTL); expiresAt.After(maxExp) {
			expiresAt = maxExp
		}
	}
	return rt.SaveRuntimeState(ctx, store.NewRuntimeState{
		Kind:      store.RuntimeAuthRequest,
		Key:       st.id,
		Subject:   payload.Subject,
		Payload:   raw,
		ExpiresAt: expiresAt,
	})
}

// hydrateAuthRequest восстанавливает pending-авторизацию из БД.
func (s *Storage) hydrateAuthRequest(ctx context.Context, id string) (*authRequestState, error) {
	rt := s.runtime()
	if rt == nil {
		return nil, ErrRequestNotFound
	}
	rs, err := rt.RuntimeState(ctx, store.RuntimeAuthRequest, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrRequestNotFound
		}
		return nil, fmt.Errorf("oidc: load auth request state: %w", err)
	}
	var payload authRequestPersist
	if err := json.Unmarshal(rs.Payload, &payload); err != nil {
		return nil, fmt.Errorf("oidc: unmarshal auth request state: %w", err)
	}
	if s.cfg.now().After(rs.ExpiresAt) {
		_ = rt.DeleteRuntimeState(ctx, store.RuntimeAuthRequest, id) // лениво
		return nil, ErrRequestNotFound
	}
	// Результат логина сознательно не персистится: рестарт между логином
	// и выдачей кода покрывается реконструкцией из строки oauth_codes.
	return &authRequestState{
		id:              id,
		req:             payload.Request,
		subject:         payload.Subject,
		done:            payload.Done,
		authTime:        payload.AuthTime,
		createdAt:       payload.CreatedAt,
		amr:             payload.AMR,
		audience:        payload.Audience,
		passwordUserSub: payload.PasswordUserSub,
	}, nil
}

// purgeExpired лениво чистит истёкшие записи памяти во всех под-хранилищах
// (без тикеров: вызывается из горячих путей с низкой частотой). Мutex'ы
// под-хранилищ берутся строго последовательно, без вложенности.
func (s *Storage) purgeExpired(now time.Time) {
	s.authReqs.purgeExpired(now, s.cfg.authReqTTL)
	s.usedCodes.purgeExpired(now)
	s.refresh.purgeExpired(now)
	s.access.purgeExpired(now)
}

// lookupPending — память, затем (при заданном Runtime) БД с кэшированием
// в память. Mutex authReqStore не удерживается во время обращения к БД.
func (s *Storage) lookupPending(ctx context.Context, id string) (*authRequestState, error) {
	st, err := s.authReqs.lookup(id, s.cfg.now(), s.cfg.authReqTTL)
	if err == nil {
		return st, nil
	}
	if s.runtime() == nil {
		return nil, err
	}
	st, err = s.hydrateAuthRequest(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.authReqs.putIfAbsent(st), nil
}

// --- refresh/access-мета: write-through/read-through память+БД ----------------

func (s *Storage) putRefreshMeta(ctx context.Context, h string, m *refreshMeta) error {
	s.refresh.put(h, m)
	rt := s.runtime()
	if rt == nil {
		return nil
	}
	raw, err := json.Marshal(refreshMetaPersist{
		Subject: m.subject, ClientID: m.clientID, FamilyID: m.familyID,
		Scopes: m.scopes, Audience: m.audience, AMR: m.amr,
		AuthTime: m.authTime, ExpiresAt: m.expiresAt,
	})
	if err != nil {
		return fmt.Errorf("oidc: marshal refresh meta: %w", err)
	}
	if err := rt.SaveRuntimeState(ctx, store.NewRuntimeState{
		Kind: store.RuntimeRefreshMeta, Key: h, Subject: m.subject, FamilyID: m.familyID,
		Payload: raw, ExpiresAt: m.expiresAt,
	}); err != nil {
		return fmt.Errorf("oidc: persist refresh meta: %w", err)
	}
	return nil
}

func (s *Storage) getRefreshMeta(ctx context.Context, h string) *refreshMeta {
	if m, ok := s.refresh.get(h); ok {
		return m
	}
	rt := s.runtime()
	if rt == nil {
		return nil
	}
	rs, err := rt.RuntimeState(ctx, store.RuntimeRefreshMeta, h)
	if err != nil {
		return nil
	}
	var p refreshMetaPersist
	if err := json.Unmarshal(rs.Payload, &p); err != nil {
		return nil
	}
	m := &refreshMeta{
		subject: p.Subject, clientID: p.ClientID, familyID: p.FamilyID,
		scopes: p.Scopes, audience: p.Audience, amr: p.AMR,
		authTime: p.AuthTime, expiresAt: p.ExpiresAt,
	}
	return s.refresh.putIfAbsent(h, m)
}

func (s *Storage) deleteRefreshMeta(ctx context.Context, h string) {
	s.refresh.delete(h)
	if rt := s.runtime(); rt != nil {
		_ = rt.DeleteRuntimeState(ctx, store.RuntimeRefreshMeta, h)
	}
}

func (s *Storage) putAccessMeta(ctx context.Context, jti string, m *accessMeta) error {
	s.access.put(jti, m)
	rt := s.runtime()
	if rt == nil {
		return nil
	}
	raw, err := json.Marshal(accessMetaPersist{
		Subject: m.subject, ClientID: m.clientID, Scopes: m.scopes,
		Audience: m.audience, ExpiresAt: m.expiresAt,
	})
	if err != nil {
		return fmt.Errorf("oidc: marshal access meta: %w", err)
	}
	if err := rt.SaveRuntimeState(ctx, store.NewRuntimeState{
		Kind: store.RuntimeAccessMeta, Key: jti, Subject: m.subject,
		Payload: raw, ExpiresAt: m.expiresAt,
	}); err != nil {
		return fmt.Errorf("oidc: persist access meta: %w", err)
	}
	return nil
}

func (s *Storage) getAccessMeta(ctx context.Context, jti string) *accessMeta {
	if m, ok := s.access.get(jti); ok {
		return m
	}
	rt := s.runtime()
	if rt == nil {
		return nil
	}
	rs, err := rt.RuntimeState(ctx, store.RuntimeAccessMeta, jti)
	if err != nil {
		return nil
	}
	var p accessMetaPersist
	if err := json.Unmarshal(rs.Payload, &p); err != nil {
		return nil
	}
	m := &accessMeta{
		subject: p.Subject, clientID: p.ClientID, scopes: p.Scopes,
		audience: p.Audience, expiresAt: p.ExpiresAt,
	}
	return s.access.putIfAbsent(jti, m)
}

func (s *Storage) deleteAccessMeta(ctx context.Context, jti string) {
	s.access.delete(jti)
	if rt := s.runtime(); rt != nil {
		_ = rt.DeleteRuntimeState(ctx, store.RuntimeAccessMeta, jti)
	}
}

// lookupUsedCode — tombstone погашенного кода (память, затем БД).
func (s *Storage) lookupUsedCode(ctx context.Context, h string) *usedCode {
	if u, ok := s.usedCodes.get(h); ok {
		return &u
	}
	rt := s.runtime()
	if rt == nil {
		return nil
	}
	rs, err := rt.RuntimeState(ctx, store.RuntimeUsedCode, h)
	if err != nil {
		return nil
	}
	var p usedCodePersist
	if err := json.Unmarshal(rs.Payload, &p); err != nil {
		return nil
	}
	u := usedCode{familyID: p.FamilyID, subject: p.Subject, usedAt: p.UsedAt, expiresAt: rs.ExpiresAt}
	s.usedCodes.put(h, u)
	return &u
}

func (s *Storage) saveUsedCode(ctx context.Context, h string, familyID, subject string, codeExpiresAt time.Time) error {
	now := s.cfg.now()
	u := usedCode{familyID: familyID, subject: subject, usedAt: now, expiresAt: codeExpiresAt.Add(usedCodeTombstoneTTL)}
	s.usedCodes.put(h, u)
	rt := s.runtime()
	if rt == nil {
		return nil
	}
	raw, err := json.Marshal(usedCodePersist{FamilyID: familyID, Subject: subject, UsedAt: now})
	if err != nil {
		return fmt.Errorf("oidc: marshal used code: %w", err)
	}
	if err := rt.SaveRuntimeState(ctx, store.NewRuntimeState{
		Kind: store.RuntimeUsedCode, Key: h, Subject: subject, FamilyID: familyID,
		Payload: raw, ExpiresAt: u.expiresAt,
	}); err != nil {
		return fmt.Errorf("oidc: persist used code: %w", err)
	}
	return nil
}

// revokeFamily отзывает refresh-семью в БД и чистит её мету (память+БД).
func (s *Storage) revokeFamily(ctx context.Context, familyID string) error {
	if familyID == "" {
		return nil
	}
	if err := s.cfg.cfg.Refresh.RevokeRefreshFamily(ctx, familyID); err != nil {
		return fmt.Errorf("oidc: revoke refresh family: %w", err)
	}
	s.refresh.purgeFamily(familyID)
	if rt := s.runtime(); rt != nil {
		_ = rt.DeleteRuntimeStateByFamily(ctx, familyID)
	}
	return nil
}

func subjectAndClient(req op.TokenRequest) (string, string) {
	clientID := ""
	switch r := req.(type) {
	case *authRequestState:
		clientID = r.GetClientID()
	case *refreshTokenRequest:
		clientID = r.GetClientID()
	case op.IDTokenRequest:
		clientID = r.GetClientID()
	}
	return req.GetSubject(), clientID
}

// newAccessToken регистрирует access-мету (память+БД) и возвращает jti+exp.
func (s *Storage) newAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	jti, err := randomID()
	if err != nil {
		return "", time.Time{}, err
	}
	subject, clientID := subjectAndClient(req)
	exp := s.cfg.now().Add(s.cfg.accessTTL)
	if err := s.putAccessMeta(ctx, jti, &accessMeta{
		subject:   subject,
		clientID:  clientID,
		scopes:    req.GetScopes(),
		audience:  req.GetAudience(),
		expiresAt: exp,
	}); err != nil {
		return "", time.Time{}, err
	}
	return jti, exp, nil
}

// stateFromAuthCode реконструирует auth-request из строки погашенного
// кода (путь после рестарта: pending и login-результат потеряны).
func (s *Storage) stateFromAuthCode(row store.AuthCode) *authRequestState {
	return &authRequestState{
		id: "code:" + hex.EncodeToString(row.CodeHash),
		req: oidc.AuthRequest{
			ClientID:            row.ClientID,
			RedirectURI:         row.RedirectURI,
			ResponseType:        oidc.ResponseTypeCode,
			Scopes:              oidc.SpaceDelimitedArray(strings.Fields(row.Scope)),
			Nonce:               strValOrEmpty(row.Nonce),
			CodeChallenge:       strValOrEmpty(row.CodeChallenge),
			CodeChallengeMethod: oidc.CodeChallengeMethod(strValOrEmpty(row.CodeChallengeMethod)),
		},
		subject:      row.Sub,
		done:         true,
		authTime:     row.AuthTime,
		createdAt:    row.AuthTime,
		amr:          []string{amrPassword},
		audience:     []string{s.cfg.audience},
		codeHash:     row.CodeHash,
		codeConsumed: true,
		codeFamilyID: row.FamilyID,
	}
}

// --- op.Storage: AuthStorage ---------------------------------------------------

// CreateAuthRequest сохраняет pending-авторизацию (память; при заданном
// Runtime — и в БД). PKCE S256 обязателен (поверх клиентской проверки
// challenge на /token) и openid scope обязателен для OIDC code flow.
func (s *Storage) CreateAuthRequest(ctx context.Context, authReq *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	if authReq.CodeChallenge == "" || authReq.CodeChallengeMethod != oidc.CodeChallengeMethodS256 {
		return nil, oidc.ErrInvalidRequest().WithDescription("PKCE S256 is required")
	}
	if authReq.ResponseType != oidc.ResponseTypeCode {
		return nil, oidc.ErrInvalidRequest().WithDescription("only response_type=code is supported")
	}
	if !slices.Contains([]string(authReq.Scopes), oidc.ScopeOpenID) {
		return nil, oidc.ErrInvalidScope().WithDescription("openid scope is required")
	}
	sessionSub, _ := ctx.Value(authSessionKey{}).(string)
	if len(authReq.Prompt) == 1 && authReq.Prompt[0] == oidc.PromptNone && userID == "" && sessionSub == "" {
		return nil, oidc.ErrLoginRequired()
	}
	id, err := crypto.RandomToken(32)
	if err != nil {
		return nil, fmt.Errorf("oidc: auth request id: %w", err)
	}
	now := s.cfg.now()
	st := &authRequestState{
		id:        id,
		req:       cloneAuthRequest(authReq),
		subject:   userID,
		createdAt: now,
		audience:  []string{s.cfg.audience},
	}
	s.purgeExpired(now)
	s.authReqs.add(st)
	s.maybeCleanupRuntime(ctx)
	if err := s.persistAuthRequest(ctx, st); err != nil {
		s.authReqs.removeForRollback(id)
		return nil, err
	}
	return st, nil
}

func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	st, err := s.lookupPending(ctx, id)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// SaveAuthCode пишет строку auth.oauth_codes (только хэш кода). Семья —
// из LoginResult логина (FinalizeLogin при завершении авторизации).
func (s *Storage) SaveAuthCode(ctx context.Context, id string, code string) error {
	st, err := s.lookupPending(ctx, id)
	if err != nil {
		return err
	}
	st.mu.Lock()
	if !st.done || st.login == nil || st.login.RefreshFamilyID == "" {
		st.mu.Unlock()
		return fmt.Errorf("%w: login not completed", ErrRequestNotFound)
	}
	familyID := st.login.RefreshFamilyID
	authTime := st.authTime
	subject := st.subject
	st.mu.Unlock()

	now := s.cfg.now()
	expiresAt := now.Add(s.cfg.codeTTL)
	// В auth.oauth_codes действует CHECK: expires_at > auth_time AND
	// expires_at <= auth_time + 60s. При свежем логине authTime ≈ now; при SSO
	// session reuse authTime отражает исходное время аутентификации сессии
	// (может быть часами раньше), поэтому в колонку oauth_codes.auth_time пишем
	// now, если authTime выходит за окно maxCodeTTL. При этом st.authTime (для
	// id_token auth_time и refreshMeta) сохраняет исходное время аутентификации.
	codeAuthTime := authTime
	if codeAuthTime.IsZero() || !expiresAt.After(codeAuthTime) || expiresAt.After(codeAuthTime.Add(maxCodeTTL)) {
		codeAuthTime = now
	}
	codeHash := store.HashToken(code)
	if err := s.cfg.cfg.Ephemeral.SaveAuthCode(ctx, store.NewAuthCode{
		CodeHash:            codeHash,
		ClientID:            st.req.ClientID,
		Sub:                 subject,
		RedirectURI:         st.req.RedirectURI,
		CodeChallenge:       strPtrOrNil(st.req.CodeChallenge),
		CodeChallengeMethod: strPtrOrNil(string(st.req.CodeChallengeMethod)),
		Nonce:               strPtrOrNil(st.req.Nonce),
		Scope:               strings.Join(st.req.Scopes, " "),
		AuthTime:            codeAuthTime,
		ExpiresAt:           expiresAt,
		FamilyID:            familyID,
	}); err != nil {
		return fmt.Errorf("oidc: save auth code: %w", err)
	}

	st.mu.Lock()
	st.codeHash = codeHash
	st.mu.Unlock()
	s.authReqs.putCode(hex.EncodeToString(codeHash), id)
	return nil
}

// AuthRequestByCode атомарно погашает код в БД (ConsumeAuthCode) и ставит
// tombstone (память+БД). Повторное предъявление погашенного кода = reuse:
// семья, выданная по коду, отзывается (RevokeRefreshFamily), запрос
// отклоняется. Если pending потерян (рестарт), auth-request
// реконструируется из строки кода — обмен работает, семья минтится заново.
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	codeHash := store.HashToken(code)
	h := hex.EncodeToString(codeHash)

	if used := s.lookupUsedCode(ctx, h); used != nil {
		if !s.cfg.now().Before(used.usedAt.Add(s.cfg.authCodeGrace)) {
			if err := s.revokeFamily(ctx, used.familyID); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("oidc: auth code reuse detected")
		}
		return nil, fmt.Errorf("oidc: auth code invalid or expired")
	}
	requestID, inPending := s.authReqs.codeRequestID(h)

	row, err := s.cfg.cfg.Ephemeral.ConsumeAuthCode(ctx, codeHash)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("oidc: consume auth code: %w", err)
		}
		if used := s.lookupUsedCode(ctx, h); used != nil {
			if !s.cfg.now().Before(used.usedAt.Add(s.cfg.authCodeGrace)) {
				if err := s.revokeFamily(ctx, used.familyID); err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("oidc: auth code reuse detected")
			}
		}
		return nil, fmt.Errorf("oidc: auth code invalid or expired")
	}
	// Код погашен в БД: tombstone с семьёй из строки (или pending).
	if err := s.saveUsedCode(ctx, h, row.FamilyID, row.Sub, row.ExpiresAt); err != nil {
		return nil, err
	}

	if !inPending {
		// Pending потерян (рестарт), но строка БД только что погашена
		// этим предъявлением: реконструируем auth-request из строки.
		return s.stateFromAuthCode(row), nil
	}
	st, err := s.lookupPending(ctx, requestID)
	if err != nil {
		if !errors.Is(err, ErrRequestNotFound) {
			return nil, err
		}
		// Pending в памяти потерян, но БД-гидратация не помогла (строки
		// нет): реконструкция из строки кода.
		return s.stateFromAuthCode(row), nil
	}
	st.mu.Lock()
	st.codeConsumed = true
	if st.codeFamilyID == "" {
		st.codeFamilyID = row.FamilyID
	}
	st.mu.Unlock()
	return st, nil
}

func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	if !s.authReqs.delete(id) {
		if rt := s.runtime(); rt != nil {
			_ = rt.DeleteRuntimeState(ctx, store.RuntimeAuthRequest, id)
		}
		return nil
	}
	if rt := s.runtime(); rt != nil {
		_ = rt.DeleteRuntimeState(ctx, store.RuntimeAuthRequest, id)
	}
	return nil
}

// CreateAccessToken — stateless JWT (jti+exp в мета); для code flow без
// offline_access refresh-семья логина не выдаётся клиенту и отзывается.
func (s *Storage) CreateAccessToken(ctx context.Context, request op.TokenRequest) (string, time.Time, error) {
	s.maybeCleanupRuntime(ctx)
	if st, ok := request.(*authRequestState); ok {
		st.mu.Lock()
		var rawRefresh string
		var familyID string
		if st.login != nil {
			rawRefresh = st.login.RefreshToken
			st.login.RefreshToken = ""
			familyID = st.login.RefreshFamilyID
		} else {
			familyID = st.codeFamilyID
		}
		st.mu.Unlock()
		if rawRefresh != "" {
			if err := s.cfg.cfg.Refresh.RevokeRefreshToken(ctx, rawRefresh); err != nil {
				return "", time.Time{}, fmt.Errorf("oidc: revoke unused refresh token: %w", err)
			}
		} else if familyID != "" {
			// Реконструкция после рестарта: сырой токен потерян, семью
			// отзываем целиком (fail-safe).
			if err := s.cfg.cfg.Refresh.RevokeRefreshFamily(ctx, familyID); err != nil {
				return "", time.Time{}, fmt.Errorf("oidc: revoke unused refresh family: %w", err)
			}
		}
	}
	return s.newAccessToken(ctx, request)
}

// CreateAccessAndRefreshTokens: code flow возвращает refresh-токен брокера
// из логина; refresh flow ротирует через store (семья+grace) и сохраняет
// клиент/scope/audience/amr/auth_time из исходной авторизации.
// После рестарта (логин-результат потерян) code flow минтит НОВУЮ семью
// и отзывает семью из строки кода.
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, request op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	now := s.cfg.now()
	s.purgeExpired(now)
	s.maybeCleanupRuntime(ctx)

	if currentRefreshToken != "" {
		return s.rotateRefresh(ctx, request, currentRefreshToken)
	}

	st, ok := request.(*authRequestState)
	if !ok {
		return "", "", time.Time{}, fmt.Errorf("oidc: unsupported token request for code flow: %T", request)
	}
	st.mu.Lock()
	var raw, familyID string
	var refreshExp time.Time
	if st.login != nil && st.login.RefreshToken != "" {
		raw = st.login.RefreshToken
		familyID = st.login.RefreshFamilyID
		refreshExp = st.login.RefreshExpiry
		st.login.RefreshToken = "" // одноразово
	} else if st.subject != "" {
		familyID = st.codeFamilyID
	}
	subject := st.subject
	amr := append([]string(nil), st.amr...)
	authTime := st.authTime
	audience := append([]string(nil), st.audience...)
	clientID := st.req.ClientID
	scopes := st.GetScopes()
	codeHash := st.codeHash
	st.mu.Unlock()

	if raw == "" {
		// Рестарт между логином и /token: минтим новую семью, старую
		// (из строки кода) отзываем. amr/auth_time бережём из
		// реконструкции (amr=pwd по умолчанию).
		if subject == "" {
			return "", "", time.Time{}, fmt.Errorf("oidc: no refresh token issued for auth request (already used or not logged in)")
		}
		user, err := s.cfg.cfg.Users.UserBySub(ctx, subject)
		if err != nil {
			return "", "", time.Time{}, fmt.Errorf("oidc: re-issue refresh user lookup: %w", err)
		}
		newFamily, newToken, err := s.cfg.cfg.Refresh.CreateRefreshFamily(ctx, user.ID, s.cfg.refreshTTL)
		if err != nil {
			return "", "", time.Time{}, fmt.Errorf("oidc: re-issue refresh family: %w", err)
		}
		if err := s.revokeFamily(ctx, familyID); err != nil {
			return "", "", time.Time{}, err
		}
		// Tombstone кода теперь указывает на новую семью: reuse кода
		// после рестарта обязан отозвать именно её.
		if codeHash != nil {
			if err := s.saveUsedCode(ctx, hex.EncodeToString(codeHash), newFamily, subject, now); err != nil {
				return "", "", time.Time{}, err
			}
		}
		raw = newToken
		familyID = newFamily
		refreshExp = now.Add(s.cfg.refreshTTL)
	}
	if refreshExp.IsZero() {
		refreshExp = now.Add(s.cfg.refreshTTL)
	}

	if err := s.putRefreshMeta(ctx, tokenHashHex(raw), &refreshMeta{
		subject: subject, clientID: clientID, familyID: familyID,
		scopes: scopes, audience: audience, amr: amr, authTime: authTime,
		expiresAt: refreshExp,
	}); err != nil {
		return "", "", time.Time{}, err
	}

	jti, exp, err := s.newAccessToken(ctx, request)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return jti, raw, exp, nil
}

func (s *Storage) rotateRefresh(ctx context.Context, request op.TokenRequest, current string) (string, string, time.Time, error) {
	h := tokenHashHex(current)
	meta := s.getRefreshMeta(ctx, h)
	if meta == nil {
		return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("refresh token not found")
	}
	if s.cfg.now().After(meta.expiresAt) {
		s.deleteRefreshMeta(ctx, h)
		return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("refresh token expired")
	}

	newToken, userID, err := s.cfg.cfg.Refresh.RotateRefreshToken(ctx, current, s.cfg.refreshTTL, s.cfg.refreshGrace)
	if err != nil {
		if errors.Is(err, store.ErrTokenReuse) {
			// store уже отозвал семью в БД; чистим мету семьи (память+БД).
			if err := s.revokeFamily(ctx, meta.familyID); err != nil {
				return "", "", time.Time{}, err
			}
			return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("refresh token reuse detected")
		}
		return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("refresh token invalid")
	}

	// sub по user_id authoritative (этап 5, UserByID).
	user, err := s.cfg.cfg.Users.UserByID(ctx, userID)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("oidc: refresh user lookup: %w", err)
	}
	if user.Sub != meta.subject {
		return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("refresh token subject mismatch")
	}

	if err := s.putRefreshMeta(ctx, tokenHashHex(newToken), &refreshMeta{
		subject: user.Sub, clientID: meta.clientID, familyID: meta.familyID,
		scopes: request.GetScopes(), audience: request.GetAudience(), amr: meta.amr,
		authTime: meta.authTime, expiresAt: s.cfg.now().Add(s.cfg.refreshTTL),
	}); err != nil {
		return "", "", time.Time{}, err
	}

	jti, exp, err := s.newAccessToken(ctx, request)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return jti, newToken, exp, nil
}

func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	h := tokenHashHex(refreshToken)
	meta := s.getRefreshMeta(ctx, h)
	if meta == nil || s.cfg.now().After(meta.expiresAt) {
		if meta != nil {
			s.deleteRefreshMeta(ctx, h)
		}
		return nil, op.ErrInvalidRefreshToken
	}
	return &refreshTokenRequest{
		subject: meta.subject, clientID: meta.clientID, scopes: meta.scopes,
		audience: meta.audience, amr: meta.amr, authTime: meta.authTime, familyID: meta.familyID,
	}, nil
}

// TerminateSession (end_session): отзыв всех сессий и refresh-семей
// пользователя. Привязки семья↔клиент в схеме нет — отзыв шире одного
// клиента (безопасная сторона; зафиксировано в отчёте этапа 5).
func (s *Storage) TerminateSession(ctx context.Context, userID string, clientID string) error {
	s.maybeCleanupRuntime(ctx)
	user, err := s.cfg.cfg.Users.UserBySub(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil // идемпотентный logout неизвестного sub
		}
		return fmt.Errorf("oidc: terminate session user lookup: %w", err)
	}
	if s.cfg.cfg.Sessions != nil {
		if err := s.cfg.cfg.Sessions.RevokeUserSessions(ctx, user.ID); err != nil {
			return fmt.Errorf("oidc: terminate session revoke sessions: %w", err)
		}
	}
	if err := s.cfg.cfg.Refresh.RevokeUserRefreshTokens(ctx, user.ID); err != nil {
		return fmt.Errorf("oidc: terminate session revoke refresh: %w", err)
	}
	s.refresh.purgeSubject(userID)
	s.access.purgeSubject(userID)
	if rt := s.runtime(); rt != nil {
		_ = rt.DeleteRuntimeStateBySubject(ctx, store.RuntimeRefreshMeta, userID)
		_ = rt.DeleteRuntimeStateBySubject(ctx, store.RuntimeAccessMeta, userID)
	}
	return nil
}

// GetRefreshTokenInfo: userID=sub, tokenID="refresh:<hex(hash)>".
func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID string, token string) (string, string, error) {
	h := tokenHashHex(token)
	meta := s.getRefreshMeta(ctx, h)
	if meta == nil || s.cfg.now().After(meta.expiresAt) {
		return "", "", op.ErrInvalidRefreshToken
	}
	if clientID != "" && meta.clientID != clientID {
		return "", "", op.ErrInvalidRefreshToken
	}
	return meta.subject, "refresh:" + h, nil
}

// RevokeToken: refresh — отзыв токена в store и чистка меты (память+БД);
// доступ — только чистка меты (JWT stateless, живёт до exp<=15 мин).
// Для refresh из БД (после рестарта) сырой токен недоступен — отзыв идёт
// по семье (fail-safe, шире одиночного токена).
func (s *Storage) RevokeToken(ctx context.Context, tokenOrTokenID string, userID string, clientID string) *oidc.Error {
	s.maybeCleanupRuntime(ctx)
	// Прямой refresh-токен или наш tokenID "refresh:<hex>".
	if strings.HasPrefix(tokenOrTokenID, "refresh:") {
		h := strings.TrimPrefix(tokenOrTokenID, "refresh:")
		meta := s.getRefreshMeta(ctx, h)
		if meta != nil {
			if meta.clientID != "" && clientID != "" && meta.clientID != clientID {
				return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
			}
			if err := s.revokeRefreshMetaToken(ctx, h, meta); err != nil {
				return oidc.ErrServerError().WithParent(err)
			}
		}
		return nil
	}
	if meta := s.getRefreshMeta(ctx, tokenHashHex(tokenOrTokenID)); meta != nil {
		if meta.clientID != "" && clientID != "" && meta.clientID != clientID {
			return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
		}
		if err := s.revokeRefreshMetaToken(ctx, tokenHashHex(tokenOrTokenID), meta); err != nil {
			return oidc.ErrServerError().WithParent(err)
		}
		return nil
	}
	// Access-token jti (или неизвестный токен — RFC 7009: успех).
	s.deleteAccessMeta(ctx, tokenOrTokenID)
	return nil
}

// revokeRefreshMetaToken гасит токен отзывом семьи и чистит мету (память+БД).
func (s *Storage) revokeRefreshMetaToken(ctx context.Context, h string, meta *refreshMeta) error {
	if meta.familyID != "" {
		if err := s.revokeFamily(ctx, meta.familyID); err != nil {
			return err
		}
	}
	s.deleteRefreshMeta(ctx, h)
	return nil
}

func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	key, err := s.ensureActiveSigningKey(ctx)
	if err != nil {
		return nil, err
	}
	priv, err := s.parseSigningKey(key)
	if err != nil {
		return nil, err
	}
	return &signingKeyAdapter{kid: key.KID, alg: jose.SignatureAlgorithm(key.Alg), key: priv}, nil
}

func (s *Storage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	keys, err := s.cfg.cfg.Keys.SigningKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("oidc: signing keys: %w", err)
	}
	out := make([]op.Key, 0, len(keys))
	for _, k := range keys {
		pub, err := parsePublicKey(k.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("oidc: signing key %q: %w", k.KID, err)
		}
		out = append(out, &publicKeyAdapter{kid: k.KID, alg: jose.SignatureAlgorithm(k.Alg), key: pub})
	}
	return out, nil
}

// --- op.Storage: OPStorage -----------------------------------------------------

func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	c, err := s.cfg.cfg.Clients.ClientByID(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("oidc: client %q: %w", clientID, err)
	}
	return newOPClient(c, s.cfg.loginURL, s.cfg.idTokenTTL, s.cfg.extraScopes), nil
}

// AuthorizeClientIDSecret: схема не хранит секретов клиентов (все клиенты
// публичные, auth_method=none) — секрет игнорируется, проверяется только
// существование клиента. Confidential-клиентов в схеме нет.
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID string, clientSecret string) error {
	if _, err := s.cfg.cfg.Clients.ClientByID(ctx, clientID); err != nil {
		return fmt.Errorf("oidc: authorize client %q: %w", clientID, err)
	}
	return nil
}

// SetUserinfoFromScopes — deprecated в zitadel, намеренно пустая
// реализация (реальную работу делает SetUserinfoFromRequest).
func (s *Storage) SetUserinfoFromScopes(ctx context.Context, userinfo *oidc.UserInfo, userID, clientID string, scopes []string) error {
	return nil
}

func (s *Storage) SetUserinfoFromRequest(ctx context.Context, userinfo *oidc.UserInfo, token op.IDTokenRequest, scopes []string) error {
	return s.fillUserInfo(ctx, userinfo, token.GetSubject(), scopes)
}

// SetUserinfoFromToken (userinfo endpoint): scopes из access-меты по jti
// (память+БД); при полном промахе — только sub (безопасный минимум,
// без email).
func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, tokenID, subject, origin string) error {
	meta := s.getAccessMeta(ctx, tokenID)
	scopes := []string{oidc.ScopeOpenID}
	if meta != nil {
		if meta.subject != subject {
			return fmt.Errorf("oidc: userinfo token subject mismatch")
		}
		scopes = meta.scopes
	}
	return s.fillUserInfo(ctx, userinfo, subject, scopes)
}

func (s *Storage) SetIntrospectionFromToken(ctx context.Context, introspection *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	meta := s.getAccessMeta(ctx, tokenID)
	if meta == nil {
		return fmt.Errorf("oidc: token not known")
	}
	if meta.clientID != clientID {
		return fmt.Errorf("oidc: token was not issued for this client")
	}
	if meta.subject != subject {
		return fmt.Errorf("oidc: token subject mismatch")
	}
	introspection.Expiration = oidc.FromTime(meta.expiresAt)
	introspection.Scope = meta.scopes
	introspection.ClientID = meta.clientID
	ui := new(oidc.UserInfo)
	if err := s.fillUserInfo(ctx, ui, subject, meta.scopes); err != nil {
		return err
	}
	introspection.SetUserInfo(ui)
	return nil
}

// fillUserInfo: sub всегда; email/email_verified — только при scope email.
// Профиль-колонок в users нет (profile scope даёт только sub).
func (s *Storage) fillUserInfo(ctx context.Context, ui *oidc.UserInfo, subject string, scopes []string) error {
	user, err := s.cfg.cfg.Users.UserBySub(ctx, subject)
	if err != nil {
		return fmt.Errorf("oidc: userinfo user lookup: %w", err)
	}
	ui.Subject = user.Sub
	if slices.Contains(scopes, oidc.ScopeEmail) && user.EmailNormalized != nil && *user.EmailNormalized != "" {
		ui.Email = *user.EmailNormalized
		ui.EmailVerified = oidc.Bool(user.EmailVerified)
	}
	return nil
}

func (s *Storage) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	return nil, nil
}

// GetPrivateClaimsFromRequest возвращает клейм scope по RFC 9068 §2.2
// для access-токенов (zitadel вызывает этот метод только в CreateJWT).
// Читаем request.GetScopes() напрямую, т. к. из restrictedScopes
// библиотека предварительно вырезает openid/email/profile; дубликаты
// дедуплицируем с сохранением порядка, пустые элементы пропускаем.
func (s *Storage) GetPrivateClaimsFromRequest(ctx context.Context, request op.TokenRequest, restrictedScopes []string) (map[string]any, error) {
	if request == nil {
		return nil, nil
	}
	raw := request.GetScopes()
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	scopes := make([]string, 0, len(raw))
	for _, sc := range raw {
		if sc == "" {
			continue
		}
		if _, dup := seen[sc]; dup {
			continue
		}
		seen[sc] = struct{}{}
		scopes = append(scopes, sc)
	}
	if len(scopes) == 0 {
		return nil, nil
	}
	return map[string]any{"scope": strings.Join(scopes, " ")}, nil
}

// GetKeyByIDAndClientID — private_key_jwt не поддержан (AuthMethodPost/
// PrivateKeyJWT отключены в конфиге провайдера).
func (s *Storage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	return nil, fmt.Errorf("oidc: client assertion keys are not supported")
}

func (s *Storage) ValidateJWTProfileScopes(ctx context.Context, userID string, scopes []string) ([]string, error) {
	if slices.Contains(scopes, oidc.ScopeOpenID) {
		return []string{oidc.ScopeOpenID}, nil
	}
	return nil, nil
}

func (s *Storage) Health(ctx context.Context) error { return nil }
