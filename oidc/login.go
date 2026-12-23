// Login-seam для web-слоя (этап 6): zitadel только редиректит браузер
// на LoginURL с request_id; аутентификацию выполняет страница логина,
// вызывая эти методы Storage поверх broker-примитивов этапа 4
// (VerifyPassword → при TOTP VerifyTOTP → FinalizeLogin).
//
// Web НЕ должен вызывать broker.Login/CompleteTOTPLogin напрямую для
// OIDC-флоу: Login создал бы сессию+семью в обход pending-запроса.
// После Done web ставит cookie сессии из LoginOutcome.Result.SessionToken
// (__Host-, этап 6) и редиректит браузер на
// op.AuthCallbackURL(provider)(ctx, requestID).
package oidc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/store"
)

type authSessionKey struct{}

// WithSessionSubject прикрепляет subject активной браузерной сессии к ctx,
// чтобы CreateAuthRequest допускал prompt=none без id_token_hint при наличии сессии.
func WithSessionSubject(ctx context.Context, sub string) context.Context {
	return context.WithValue(ctx, authSessionKey{}, sub)
}

// sessionTokenRevoker — опциональный интерфейс для точечного отзыва сессии
// по хэшу токена при откате неудавшейся персистенции (реализует store/postgres).
type sessionTokenRevoker interface {
	RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error
}

// loginInFlight сериализует конкурирующие вызовы login-seam на одном
// *authRequestState: пока один вызов выполняет VerifyPassword/VerifyTOTP/
// FinalizeLogin/persistAuthRequest, второй получает ErrRequestDone (без гонки
// и утечки сессий/refresh-семей). Запись удаляется в defer.
var loginInFlight = struct {
	mu sync.Mutex
	m  map[*authRequestState]bool
}{m: map[*authRequestState]bool{}}

func acquireLoginInFlight(st *authRequestState) (func(), error) {
	st.mu.Lock()
	if st.done {
		st.mu.Unlock()
		return nil, ErrRequestDone
	}
	loginInFlight.mu.Lock()
	if loginInFlight.m[st] {
		loginInFlight.mu.Unlock()
		st.mu.Unlock()
		return nil, ErrRequestDone
	}
	loginInFlight.m[st] = true
	loginInFlight.mu.Unlock()
	st.mu.Unlock()

	return func() {
		loginInFlight.mu.Lock()
		delete(loginInFlight.m, st)
		loginInFlight.mu.Unlock()
	}, nil
}

// AMR-значения (OIDC стандарт: pwd — пароль, otp — одноразовый код).
const (
	amrPassword = "pwd"
	amrOTP      = "otp"
)

// LoginOutcome — исход шага логина.
type LoginOutcome struct {
	// Done — аутентификация завершена, Result валиден.
	Done bool
	// TOTPRequired — пароль принят, нужен второй фактор (TOTPLogin).
	TOTPRequired bool
	// User — аутентифицированный (после пароля) пользователь.
	User broker.AuthenticatedUser
	// Result — только при Done: сессия+refresh-семья созданы брокером.
	Result broker.LoginResult
}

// PendingAuthRequest — снимок pending-авторизации для страницы логина.
type PendingAuthRequest struct {
	ID        string
	ClientID  string
	Scopes    []string
	Prompt    []string
	MaxAge    *time.Duration
	LoginHint string
	Subject   string // sub из id_token_hint, если был (может быть пусто)
	CreatedAt time.Time
	ExpiresAt time.Time
}

// PendingRequest возвращает снимок pending auth-request по ID (память,
// при заданном Runtime — и БД: страница логина работает после рестарта).
func (s *Storage) PendingRequest(ctx context.Context, requestID string) (PendingAuthRequest, error) {
	st, err := s.lookupPending(ctx, requestID)
	if err != nil {
		return PendingAuthRequest{}, err
	}
	var maxAge *time.Duration
	if st.req.MaxAge != nil {
		d := time.Duration(*st.req.MaxAge) * time.Second
		maxAge = &d
	}
	return PendingAuthRequest{
		ID:        st.id,
		ClientID:  st.req.ClientID,
		Scopes:    st.GetScopes(),
		Prompt:    append([]string(nil), st.req.Prompt...),
		MaxAge:    maxAge,
		LoginHint: st.req.LoginHint,
		Subject:   st.GetSubject(),
		CreatedAt: st.createdAt,
		ExpiresAt: st.createdAt.Add(s.cfg.authReqTTL),
	}, nil
}

func (s *Storage) pendingState(ctx context.Context, requestID string) (*authRequestState, error) {
	return s.lookupPending(ctx, requestID)
}

// PasswordLogin — шаг 1: проверка пароля брокером. При включённом TOTP
// финализации нет (TOTPRequired=true): второй фактор — TOTPLogin.
func (s *Storage) PasswordLogin(ctx context.Context, requestID, email, password string) (LoginOutcome, error) {
	if s.cfg.cfg.Broker == nil {
		return LoginOutcome{}, ErrNoBroker
	}
	st, err := s.pendingState(ctx, requestID)
	if err != nil {
		return LoginOutcome{}, err
	}
	release, err := acquireLoginInFlight(st)
	if err != nil {
		return LoginOutcome{}, err
	}
	defer release()

	user, err := s.cfg.cfg.Broker.VerifyPassword(ctx, email, password)
	if err != nil {
		return LoginOutcome{}, err
	}
	if user.TotpEnabled {
		st.mu.Lock()
		prevPasswordUser := st.passwordUser
		prevPasswordUserSub := st.passwordUserSub
		st.passwordUser = &user
		st.passwordUserSub = user.Sub
		st.mu.Unlock()
		if err := s.persistAuthRequest(ctx, st); err != nil {
			st.mu.Lock()
			st.passwordUser = prevPasswordUser
			st.passwordUserSub = prevPasswordUserSub
			st.mu.Unlock()
			return LoginOutcome{}, fmt.Errorf("oidc: persist totp step: %w", err)
		}
		return LoginOutcome{TOTPRequired: true, User: user}, nil
	}
	res, err := s.completeLogin(ctx, st, user, []string{amrPassword})
	if err != nil {
		return LoginOutcome{}, err
	}
	return LoginOutcome{Done: true, User: user, Result: res}, nil
}

// TOTPLogin — шаг 2: второй фактор после PasswordLogin с TOTPRequired.
// Неудачный код challenge не сжигает (lockout защищает broker/internal/totp).
func (s *Storage) TOTPLogin(ctx context.Context, requestID, code string) (LoginOutcome, error) {
	if s.cfg.cfg.Broker == nil {
		return LoginOutcome{}, ErrNoBroker
	}
	st, err := s.pendingState(ctx, requestID)
	if err != nil {
		return LoginOutcome{}, err
	}
	release, err := acquireLoginInFlight(st)
	if err != nil {
		return LoginOutcome{}, err
	}
	defer release()

	st.mu.Lock()
	pu := st.passwordUser
	puSub := st.passwordUserSub
	st.mu.Unlock()
	var sub string
	switch {
	case pu != nil:
		sub = pu.Sub
	case puSub != "":
		u, err := s.cfg.cfg.Users.UserBySub(ctx, puSub)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return LoginOutcome{}, ErrPasswordStepRequired
			}
			return LoginOutcome{}, fmt.Errorf("oidc: totp user lookup: %w", err)
		}
		if u.DeletedAt != nil || !u.TotpEnabled {
			return LoginOutcome{}, ErrPasswordStepRequired
		}
		sub = u.Sub
	default:
		return LoginOutcome{}, ErrPasswordStepRequired
	}
	user, err := s.cfg.cfg.Broker.VerifyTOTP(ctx, sub, code)
	if err != nil {
		return LoginOutcome{}, err
	}
	res, err := s.completeLogin(ctx, st, user, []string{amrPassword, amrOTP})
	if err != nil {
		return LoginOutcome{}, err
	}
	return LoginOutcome{Done: true, User: user, Result: res}, nil
}

// CompleteLogin — завершение для уже полностью аутентифицированного
// пользователя (федеративный логин/SSO из web после собственной проверки,
// включая 2FA при необходимости). ВНИМАНИЕ: как broker.FinalizeLogin,
// второй фактор здесь НЕ проверяется — ответственность вызывающего.
func (s *Storage) CompleteLogin(ctx context.Context, requestID string, user broker.AuthenticatedUser) (broker.LoginResult, error) {
	return s.CompleteLoginWithAMR(ctx, requestID, user, nil)
}

// CompleteLoginWithAMR — CompleteLogin с явными amr для id_token.
func (s *Storage) CompleteLoginWithAMR(ctx context.Context, requestID string, user broker.AuthenticatedUser, amr []string) (broker.LoginResult, error) {
	if s.cfg.cfg.Broker == nil {
		return broker.LoginResult{}, ErrNoBroker
	}
	st, err := s.pendingState(ctx, requestID)
	if err != nil {
		return broker.LoginResult{}, err
	}
	release, err := acquireLoginInFlight(st)
	if err != nil {
		return broker.LoginResult{}, err
	}
	defer release()

	return s.completeLogin(ctx, st, user, amr)
}

// CompleteSessionLogin завершает pending-запрос для уже аутентифицированной
// активной сессии браузера: проверяет границы (authTime, expiresAt), загружает
// активного (не удалённого) пользователя по sub и ротирует сессию через
// broker.FinalizeSessionReuse, сохраняя исходные authTime и expiresAt как в
// новой строке auth.sessions, так и в st.authTime (для id_token auth_time и
// последующих проверок max_age).
func (s *Storage) CompleteSessionLogin(ctx context.Context, requestID, sub string, authTime, expiresAt time.Time, amr []string) (broker.LoginResult, error) {
	if s.cfg.cfg.Broker == nil {
		return broker.LoginResult{}, ErrNoBroker
	}
	if sub == "" {
		return broker.LoginResult{}, fmt.Errorf("oidc: session user lookup: %w", store.ErrNotFound)
	}
	if authTime.IsZero() || expiresAt.IsZero() || !expiresAt.After(authTime) {
		return broker.LoginResult{}, fmt.Errorf("oidc: invalid session window: %w", store.ErrInvalidInput)
	}
	if !expiresAt.After(s.cfg.now()) {
		return broker.LoginResult{}, fmt.Errorf("oidc: session expired: %w", store.ErrTokenExpired)
	}
	user, err := s.cfg.cfg.Users.UserBySub(ctx, sub)
	if err != nil {
		return broker.LoginResult{}, fmt.Errorf("oidc: session user lookup: %w", err)
	}
	if user.DeletedAt != nil {
		return broker.LoginResult{}, fmt.Errorf("oidc: session user deleted: %w", store.ErrNotFound)
	}
	email := ""
	if user.EmailNormalized != nil {
		email = *user.EmailNormalized
	}
	authUser := broker.AuthenticatedUser{
		UserID:          user.ID,
		Sub:             user.Sub,
		EmailNormalized: email,
		EmailVerified:   user.EmailVerified,
		TotpEnabled:     user.TotpEnabled,
	}
	st, err := s.pendingState(ctx, requestID)
	if err != nil {
		return broker.LoginResult{}, err
	}
	release, err := acquireLoginInFlight(st)
	if err != nil {
		return broker.LoginResult{}, err
	}
	defer release()

	res, err := s.cfg.cfg.Broker.FinalizeSessionReuse(ctx, authUser, authTime, expiresAt)
	if err != nil {
		return broker.LoginResult{}, fmt.Errorf("oidc: finalize session reuse: %w", err)
	}
	if err := s.markDoneAndPersist(ctx, st, res, authUser.Sub, authTime, amr); err != nil {
		return broker.LoginResult{}, err
	}
	return res, nil
}

// markDoneAndPersist — общий finish-путь: помечает pending-запрос done,
// фиксирует subject, auth_time и amr, сохраняет результат и персистит
// снимок. amr копируется (слайс не делится с вызывающим). Вызов на уже
// завершённом запросе — ErrRequestDone. persistAuthRequest строго вне st.mu.
// При ошибке persistAuthRequest состояние st откатывается (done=false,
// passwordUser восстанавливается), а созданные сессия и refresh-семья
// отзываются (best-effort). Внимание для TOTP-пути: из-за anti-replay
// в internal/totp тот же одноразовый код повторно принять нельзя — после
// отката пользователь должен ввести код следующего шага или backup-код.
func (s *Storage) markDoneAndPersist(ctx context.Context, st *authRequestState, res broker.LoginResult, subject string, authTime time.Time, amr []string) error {
	if authTime.IsZero() {
		authTime = s.cfg.now()
	}
	st.mu.Lock()
	if st.done {
		st.mu.Unlock()
		return ErrRequestDone
	}
	prevSubject := st.subject
	prevPasswordUser := st.passwordUser
	prevPasswordUserSub := st.passwordUserSub
	st.subject = subject
	st.done = true
	st.authTime = authTime
	st.amr = append([]string(nil), amr...)
	st.login = &res
	// passwordUser больше не нужен: повторные шаги закрывает Done.
	st.passwordUser = nil
	st.passwordUserSub = ""
	st.mu.Unlock()
	// Персистим снимок (done=true, без login-результата — секреты в БД
	// не попадают); при рестарте между логином и кодом обмен кода
	// реконструируется из строки oauth_codes.
	if err := s.persistAuthRequest(ctx, st); err != nil {
		st.mu.Lock()
		st.subject = prevSubject
		st.done = false
		st.authTime = time.Time{}
		st.amr = nil
		st.login = nil
		st.passwordUser = prevPasswordUser
		st.passwordUserSub = prevPasswordUserSub
		st.mu.Unlock()
		s.revokeLoginResult(ctx, res)
		return fmt.Errorf("oidc: persist auth request: %w", err)
	}
	return nil
}

func (s *Storage) revokeLoginResult(ctx context.Context, res broker.LoginResult) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if res.SessionToken != "" && s.cfg.cfg.Sessions != nil {
		if rev, ok := s.cfg.cfg.Sessions.(sessionTokenRevoker); ok {
			// Best-effort: откат созданной сессии при ошибке персистенции.
			_ = rev.RevokeSessionByTokenHash(cleanupCtx, store.HashToken(res.SessionToken))
		}
	}
	if res.RefreshFamilyID != "" && s.cfg.cfg.Refresh != nil {
		// Best-effort: откат созданной refresh-семьи при ошибке персистенции.
		_ = s.cfg.cfg.Refresh.RevokeRefreshFamily(cleanupCtx, res.RefreshFamilyID)
	}
}

// CompleteLoginWithResult — завершение pending-запроса результатом,
// УЖЕ финализированным брокером (HandleOAuthCallback создаёт сессию и
// refresh-семью внутри finishLogin). amr — значения для id_token
// ([]string{"otp"} при федеративном логине с TOTP, nil — без 2FA).
// Guards до markDoneAndPersist: res.Status != LoginSuccess →
// ErrInvalidLoginResult; непустой res.OIDCRequestID != requestID →
// ErrRequestMismatch (результат «чужого» запроса не завершает этот).
// Повторный вызов — ErrRequestDone.
func (s *Storage) CompleteLoginWithResult(ctx context.Context, requestID string, res broker.LoginResult, amr []string) error {
	st, err := s.pendingState(ctx, requestID)
	if err != nil {
		return err
	}
	if res.Status != broker.LoginSuccess {
		if st.Done() {
			return ErrRequestDone
		}
		return ErrInvalidLoginResult
	}
	if res.OIDCRequestID != "" && res.OIDCRequestID != requestID {
		if st.Done() {
			return ErrRequestDone
		}
		return ErrRequestMismatch
	}
	release, err := acquireLoginInFlight(st)
	if err != nil {
		return err
	}
	defer release()

	return s.markDoneAndPersist(ctx, st, res, res.User.Sub, s.cfg.now(), amr)
}

func (s *Storage) completeLogin(ctx context.Context, st *authRequestState, user broker.AuthenticatedUser, amr []string) (broker.LoginResult, error) {
	res, err := s.cfg.cfg.Broker.FinalizeLogin(ctx, user)
	if err != nil {
		return broker.LoginResult{}, fmt.Errorf("oidc: finalize login: %w", err)
	}
	if err := s.markDoneAndPersist(ctx, st, res, user.Sub, s.cfg.now(), amr); err != nil {
		return broker.LoginResult{}, err
	}
	return res, nil
}
