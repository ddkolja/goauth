package broker

import (
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/store"
)

// External OAuth2/OIDC: authorize/code + PKCE S256, state в зашифрованной
// __Host-cookie (не в БД), проверка upstream id_token (подпись по JWKS,
// iss/aud/exp/nonce) для OIDC-провайдеров и строгая линковка:
// только локальный email_verified AND доверенный провайдер с
// email_verified=true; Facebook-email для линковки не доверяем никогда.

// OAuthStateCookieName — имя зашифрованной state-cookie (__Host- префикс
// требует Secure, Path=/ и отсутствия Domain — см. NewOAuthStateCookie).
const OAuthStateCookieName = "__Host-goauth-oauth-state"

// OAuthProvider — upstream-провайдер. Для OIDC (OIDC=true) обязательны
// Issuer и получение подписанного id_token (JWKS по JWKSURL или
// Issuer+"/.well-known/jwks.json"); для plain OAuth2 (facebook и т.п.)
// идентичность берётся из UserInfoURL ответа с access token.
type OAuthProvider struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string
	AuthURL      string
	TokenURL     string
	Issuer       string // ожидаемый iss id_token (OIDC)
	UserInfoURL  string
	EmailsURL    string // дополнительный endpoint списка email для plain OAuth2 (например GitHub /user/emails)
	JWKSURL      string
	Scopes       []string
	OIDC         bool
	// TrustEmailForLinking разрешает линковку по подтверждённому email
	// провайдера. Для провайдера с id "facebook" игнорируется (false).
	TrustEmailForLinking bool
	// SubjectAsLocalSub задаёт sub нового OAuth-аккаунта равным subject
	// upstream-провайдера (вместо случайного). Конфликт subject'а с
	// существующим sub всплывает как обычная ошибка CreateUser (wrapped).
	SubjectAsLocalSub bool
	// AllowSignupWithoutEmail разрешает создать новый аккаунт без email
	// при первом входе, если провайдер email не отдаёт (Telegram). Такой
	// аккаунт не линкуется по email и не может быть угнан через pre-hijacking:
	// единственный ключ — (provider, subject).
	AllowSignupWithoutEmail bool
	// DisableSignup запрещает создание нового аккаунта через провайдера
	// (провайдер не в OAUTH_SIGNUP_PROVIDER_IDS). Вход в существующий
	// аккаунт (уже привязанный или через линковку по email) не затрагивается.
	DisableSignup bool
	// Sign in with Apple: client_secret — это JWT ES256 (iss=AppleTeamID,
	// sub=ClientID, aud=Issuer), подписанный ключом .p8 (AppleKeyID,
	// ApplePrivateKey); authorize запрашивается с response_mode=form_post,
	// а callback приходит POST-ом.
	AppleTeamID     string
	AppleKeyID      string
	ApplePrivateKey *ecdsa.PrivateKey
}

// FederatedIdentityStore — алиас store.FederatedIdentityStore для обратной совместимости.
type FederatedIdentityStore = store.FederatedIdentityStore

func (s *AuthService) provider(id string) (OAuthProvider, error) {
	p, ok := s.cfg.Providers[id]
	if !ok {
		return OAuthProvider{}, fmt.Errorf("%w: %w: unknown provider %q", ErrOAuthFailed, ErrInvalidConfig, id)
	}
	if p.AuthURL == "" || p.TokenURL == "" || p.ClientID == "" {
		return OAuthProvider{}, fmt.Errorf("%w: provider %q misconfigured", ErrOAuthFailed, id)
	}
	if p.OIDC && strings.TrimSpace(p.Issuer) == "" {
		return OAuthProvider{}, fmt.Errorf("%w: %w: provider %q requires issuer for OIDC", ErrOAuthFailed, ErrInvalidConfig, id)
	}
	return p, nil
}

func (s *AuthService) oauthConfig(p OAuthProvider) oauth2.Config {
	return oauth2.Config{
		ClientID:     p.ClientID,
		ClientSecret: p.ClientSecret,
		RedirectURL:  p.RedirectURL,
		Scopes:       p.Scopes,
		Endpoint:     oauth2.Endpoint{AuthURL: p.AuthURL, TokenURL: p.TokenURL},
	}
}

// isAppleSignIn сообщает, что провайдер — Sign in with Apple с
// генерируемым client_secret-JWT (AppleKeyID + ключ .p8).
func isAppleSignIn(p OAuthProvider) bool {
	return p.AppleKeyID != ""
}

// signAppleClientSecret собирает client_secret-JWT для Sign in with Apple:
// header {alg: ES256, kid: AppleKeyID}, claims {iss: AppleTeamID, iat, exp,
// aud: Issuer, sub: ClientID}; подпись ECDSA P-256 (r||s, 64 байта).
// Срок жизни — 5 минут (Apple допускает до 6 месяцев; короткий срок
// безопаснее и не требует кэширования).
func (s *AuthService) signAppleClientSecret(p OAuthProvider) (string, error) {
	if p.ApplePrivateKey == nil || p.AppleKeyID == "" || p.AppleTeamID == "" {
		return "", fmt.Errorf("%w: apple sign-in key not configured", ErrInvalidConfig)
	}
	now := s.now()
	header := fmt.Sprintf(`{"alg":"ES256","kid":%q}`, p.AppleKeyID)
	claims := fmt.Sprintf(`{"iss":%q,"iat":%d,"exp":%d,"aud":%q,"sub":%q}`,
		p.AppleTeamID, now.Unix(), now.Add(5*time.Minute).Unix(), p.Issuer, p.ClientID)
	enc := base64.RawURLEncoding.EncodeToString
	signing := enc([]byte(header)) + "." + enc([]byte(claims))
	sum := sha256.Sum256([]byte(signing))
	r, ss, err := ecdsa.Sign(rand.Reader, p.ApplePrivateKey, sum[:])
	if err != nil {
		return "", fmt.Errorf("apple client secret: sign: %w", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	return signing + "." + enc(sig), nil
}

// oauthStatePayload — содержимое зашифрованной state-cookie.
type oauthStatePayload struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Provider string `json:"provider"`
	// RequestID — непрозрачный ID запроса входа (BeginOAuthFlowForRequest),
	// возвращается в LoginResult.OIDCRequestID после callback.
	RequestID string `json:"request_id,omitempty"`
	// LinkSub — sub локального пользователя для self-service привязки
	// внешнего провайдера из /profile (BeginOAuthLinkFlow).
	LinkSub string `json:"link_sub,omitempty"`
	Exp     int64  `json:"exp"` // unix seconds
}

// NewOAuthStateCookie собирает __Host-cookie с обязательными атрибутами.
func NewOAuthStateCookie(value string, maxAge time.Duration) *http.Cookie {
	maxAgeSec := int(maxAge / time.Second)
	if maxAgeSec < 1 {
		maxAgeSec = 1
	}
	return &http.Cookie{
		Name:     OAuthStateCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAgeSec,
	}
}

func (s *AuthService) encryptState(payload oauthStatePayload) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("broker: marshal oauth state: %w", err)
	}
	aad, err := crypto.NewPurposeAAD(PurposeOAuthState)
	if err != nil {
		return "", err
	}
	enc, err := s.cfg.Keyring.Encrypt(PurposeOAuthState, AAD(aad), raw)
	if err != nil {
		return "", fmt.Errorf("broker: encrypt oauth state: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(enc), nil
}

func (s *AuthService) decryptState(value string) (oauthStatePayload, error) {
	enc, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return oauthStatePayload{}, fmt.Errorf("%w: bad encoding", ErrOAuthStateInvalid)
	}
	aad, err := crypto.NewPurposeAAD(PurposeOAuthState)
	if err != nil {
		return oauthStatePayload{}, err
	}
	pt, err := s.cfg.Keyring.Decrypt(PurposeOAuthState, AAD(aad), enc)
	if err != nil {
		return oauthStatePayload{}, fmt.Errorf("%w: %w", ErrOAuthStateInvalid, err)
	}
	var payload oauthStatePayload
	if err := json.Unmarshal(pt, &payload); err != nil {
		return oauthStatePayload{}, fmt.Errorf("%w: bad payload", ErrOAuthStateInvalid)
	}
	if payload.State == "" || payload.Verifier == "" || payload.Provider == "" {
		return oauthStatePayload{}, fmt.Errorf("%w: incomplete payload", ErrOAuthStateInvalid)
	}
	if s.now().Unix() > payload.Exp {
		return oauthStatePayload{}, fmt.Errorf("%w: expired", ErrOAuthStateInvalid)
	}
	return payload, nil
}

func (s *AuthService) beginOAuthState(providerID, requestID, linkSub string) (authURL, stateCookieValue string, err error) {
	p, err := s.provider(providerID)
	if err != nil {
		return "", "", err
	}
	state, err := crypto.RandomToken(32)
	if err != nil {
		return "", "", fmt.Errorf("broker: oauth state: %w", err)
	}
	nonce, err := crypto.RandomToken(32)
	if err != nil {
		return "", "", fmt.Errorf("broker: oauth nonce: %w", err)
	}
	verifier := oauth2.GenerateVerifier()
	payload := oauthStatePayload{
		State:     state,
		Nonce:     nonce,
		Verifier:  verifier,
		Provider:  providerID,
		RequestID: requestID,
		LinkSub:   linkSub,
		Exp:       s.now().Add(s.cfg.StateCookieTTL).Unix(),
	}
	cookieValue, err := s.encryptState(payload)
	if err != nil {
		return "", "", err
	}
	cfg := s.oauthConfig(p)
	opts := []oauth2.AuthCodeOption{
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("nonce", nonce),
	}
	if isAppleSignIn(p) {
		// Apple с scope name/email требует ответ формой (POST на callback).
		opts = append(opts, oauth2.SetAuthURLParam("response_mode", "form_post"))
	}
	u := cfg.AuthCodeURL(state, opts...)
	return u, cookieValue, nil
}

// BeginOAuthFlow стартует authorize-флоу без привязки к OIDC-запросу:
// генерирует state/nonce/PKCE verifier, шифрует их в state-cookie
// значение и возвращает URL редиректа провайдеру. Cookie ставит
// HTTP-слой через NewOAuthStateCookie.
func (s *AuthService) BeginOAuthFlow(_ context.Context, providerID string) (authURL, stateCookieValue string, err error) {
	return s.beginOAuthState(providerID, "", "")
}

// BeginOAuthFlowForRequest — то же, что BeginOAuthFlow, но payload
// state-cookie дополнительно несёт requestID: он вернётся в
// LoginResult.OIDCRequestID после HandleOAuthCallback (сквозная связка
// OAuth-флоу с pending auth request на этапе 5).
func (s *AuthService) BeginOAuthFlowForRequest(_ context.Context, providerID, requestID string) (authURL, stateCookieValue string, err error) {
	return s.beginOAuthState(providerID, requestID, "")
}

// BeginOAuthLinkFlow стартует authorize-флоу привязки внешнего провайдера
// к текущему аутентифицированному пользователю (из /profile). Доступно
// только активным пользователям с подтверждённым email.
func (s *AuthService) BeginOAuthLinkFlow(ctx context.Context, providerID, userSub string) (authURL, cookieValue string, err error) {
	if s.cfg.Federated == nil {
		return "", "", ErrFederatedStoreUnavailable
	}
	if _, err := s.verifiedActiveUserBySub(ctx, userSub); err != nil {
		return "", "", err
	}
	return s.beginOAuthState(providerID, "", userSub)
}

// upstreamClaims — email/subject у провайдера (id_token и/или userinfo).
type upstreamClaims struct {
	Subject       string
	Email         string // нормализованный, может быть пуст
	EmailVerified bool
}

// flexibleBool принимает true/false и "true"/"false" (Google отдаёт bool,
// часть провайдеров — строку).
type flexibleBool bool

func (b *flexibleBool) UnmarshalJSON(data []byte) error {
	s := strings.Trim(string(data), `"`)
	switch strings.ToLower(s) {
	case "true":
		*b = true
	case "false":
		*b = false
	default:
		return fmt.Errorf("bad bool %q", string(data))
	}
	return nil
}

// audience принимает строку или массив строк (стандарт OIDC).
type audience []string

func (a *audience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = []string{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

type idTokenClaims struct {
	Issuer        string       `json:"iss"`
	Audience      audience     `json:"aud"`
	AZP           string       `json:"azp"`
	Subject       string       `json:"sub"`
	Email         string       `json:"email"`
	EmailVerified flexibleBool `json:"email_verified"`
	Nonce         string       `json:"nonce"`
	ExpiresAt     int64        `json:"exp"`
	IssuedAt      int64        `json:"iat"`
}

// flexibleID принимает JSON-строку и целое JSON-число (GitHub/Facebook
// отдают числовой id), отклоняя пустые значения, null, булевы, объекты,
// массивы и нецелые числа.
type flexibleID string

func (id *flexibleID) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return fmt.Errorf("empty id")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return fmt.Errorf("bad string id: %w", err)
		}
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("empty string id")
		}
		*id = flexibleID(s)
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("bad id %q: %w", trimmed, err)
	}
	num, ok := tok.(json.Number)
	if !ok {
		return fmt.Errorf("bad id type %q", trimmed)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing tokens in id %q", trimmed)
	}
	s := num.String()
	if strings.ContainsAny(s, ".eE") {
		return fmt.Errorf("non-integer id %q", s)
	}
	*id = flexibleID(s)
	return nil
}

type userInfoClaims struct {
	Subject       flexibleID   `json:"sub"`
	ID            flexibleID   `json:"id"` // facebook/github-style subject
	Email         string       `json:"email"`
	DefaultEmail  string       `json:"default_email"` // fallback (например Yandex /info); никогда не считается verified
	EmailVerified flexibleBool `json:"email_verified"`
}

func (c userInfoClaims) subject() string {
	if c.Subject != "" {
		return string(c.Subject)
	}
	return string(c.ID)
}

func (c userInfoClaims) emailAndVerified() (string, bool) {
	if strings.TrimSpace(c.Email) != "" {
		return c.Email, bool(c.EmailVerified)
	}
	if strings.TrimSpace(c.DefaultEmail) != "" {
		// Fallback без признака подтверждения: pre-hijacking защита запрещает авто-линковку.
		return c.DefaultEmail, false
	}
	return "", false
}

// upstreamClient возвращает клиент для userinfo/JWKS/token exchange:
// экземпляр из AuthService.httpClient (или новый &http.Client{}, если
// AuthService создан без NewAuthService).
func (s *AuthService) upstreamClient() *http.Client {
	if s.httpClient != nil {
		return s.httpClient
	}
	return &http.Client{}
}

// exchangeCtx кладёт выбранный HTTP-клиент в ctx для oauth2 (token exchange).
func (s *AuthService) exchangeCtx(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, s.upstreamClient())
}

// upstreamCtx ограничивает один upstream-сетевой вызов cfg.UpstreamTimeout.
func (s *AuthService) upstreamCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, s.cfg.UpstreamTimeout)
}

func constantTimeStringEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *AuthService) verifiedActiveUserBySub(ctx context.Context, userSub string) (store.User, error) {
	if strings.TrimSpace(userSub) == "" {
		return store.User{}, fmt.Errorf("%w: empty user sub", ErrOAuthLinkingDenied)
	}
	u, err := s.cfg.Users.UserBySub(ctx, userSub)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.User{}, fmt.Errorf("%w: user not found", ErrOAuthLinkingDenied)
		}
		return store.User{}, fmt.Errorf("broker: oauth link user lookup: %w", err)
	}
	if u.DeletedAt != nil || !u.EmailVerified {
		return store.User{}, fmt.Errorf("%w: email verification required", ErrOAuthLinkingDenied)
	}
	return u, nil
}

func (s *AuthService) validateOAuthState(providerID, code, stateParam, stateCookieValue string) (OAuthProvider, oauthStatePayload, error) {
	p, err := s.provider(providerID)
	if err != nil {
		return OAuthProvider{}, oauthStatePayload{}, err
	}
	if strings.TrimSpace(code) == "" {
		return OAuthProvider{}, oauthStatePayload{}, fmt.Errorf("%w: missing code", ErrOAuthFailed)
	}
	if stateCookieValue == "" {
		return OAuthProvider{}, oauthStatePayload{}, fmt.Errorf("%w: missing state cookie", ErrOAuthStateInvalid)
	}
	payload, err := s.decryptState(stateCookieValue)
	if err != nil {
		return OAuthProvider{}, oauthStatePayload{}, err
	}
	if payload.Provider != providerID || !constantTimeStringEqual(payload.State, stateParam) {
		return OAuthProvider{}, oauthStatePayload{}, fmt.Errorf("%w: state mismatch", ErrOAuthStateInvalid)
	}
	return p, payload, nil
}

func (s *AuthService) exchangeOAuthClaims(ctx context.Context, providerID string, p OAuthProvider, code string, payload oauthStatePayload) (upstreamClaims, error) {
	cfg := s.oauthConfig(p)
	if isAppleSignIn(p) {
		secret, err := s.signAppleClientSecret(p)
		if err != nil {
			return upstreamClaims{}, fmt.Errorf("%w: %w", ErrOAuthFailed, err)
		}
		cfg.ClientSecret = secret
	}
	exCtx, cancel := s.upstreamCtx(ctx)
	defer cancel()
	token, err := cfg.Exchange(s.exchangeCtx(exCtx), code, oauth2.VerifierOption(payload.Verifier))
	if err != nil {
		return upstreamClaims{}, fmt.Errorf("%w: token exchange: %w", ErrOAuthFailed, err)
	}
	return s.upstreamIdentity(ctx, providerID, p, token, payload.Nonce)
}

// HandleOAuthCallback завершает authorize-флоу:
//  1. state-cookie расшифровывается и сверяется constant-time с state из
//     callback (login-CSRF); при несовпадении провайдер даже не дёргается;
//  2. code обменивается с PKCE verifier из cookie;
//  3. OIDC: id_token проверяется по JWKS (RS256, kid) + iss/aud/exp/nonce;
//     plain OAuth2: идентичность из userinfo;
//  4. строгая линковка (см. resolveFederatedLogin) + 2FA-прерывание.
func (s *AuthService) HandleOAuthCallback(ctx context.Context, providerID, code, stateParam, stateCookieValue string) (LoginResult, error) {
	p, payload, err := s.validateOAuthState(providerID, code, stateParam, stateCookieValue)
	if err != nil {
		return LoginResult{}, err
	}
	if payload.LinkSub != "" {
		return LoginResult{}, fmt.Errorf("%w: link state cannot be used for login", ErrOAuthFailed)
	}
	claims, err := s.exchangeOAuthClaims(ctx, providerID, p, code, payload)
	if err != nil {
		return LoginResult{}, err
	}
	res, err := s.resolveFederatedLogin(ctx, providerID, p, claims, payload.RequestID)
	if err != nil {
		return LoginResult{}, err
	}
	// В том числе TOTP-ветка: результат finishLogin приходит отсюда.
	res.OIDCRequestID = payload.RequestID
	return res, nil
}

// HandleOAuthLinkCallback завершает self-service привязку внешнего провайдера
// к текущему аутентифицированному пользователю: сверяет LinkSub в state-cookie
// с currentUserSub constant-time, подтверждает активность и email_verified
// пользователя и сохраняет привязку (работает и для email-less провайдеров
// вроде Telegram).
func (s *AuthService) HandleOAuthLinkCallback(ctx context.Context, providerID, code, state, stateCookie, currentUserSub string) error {
	if s.cfg.Federated == nil {
		return ErrFederatedStoreUnavailable
	}
	p, payload, err := s.validateOAuthState(providerID, code, state, stateCookie)
	if err != nil {
		return err
	}
	if payload.LinkSub == "" {
		return fmt.Errorf("%w: missing link subject", ErrOAuthStateInvalid)
	}
	if currentUserSub == "" || !constantTimeStringEqual(payload.LinkSub, currentUserSub) {
		return fmt.Errorf("%w: link session mismatch", ErrOAuthLinkingDenied)
	}
	local, err := s.verifiedActiveUserBySub(ctx, currentUserSub)
	if err != nil {
		return err
	}
	claims, err := s.exchangeOAuthClaims(ctx, providerID, p, code, payload)
	if err != nil {
		return err
	}
	if existing, err := s.cfg.Federated.UserByFederatedIdentity(ctx, providerID, claims.Subject); err == nil {
		if existing.ID != local.ID {
			return fmt.Errorf("broker: external identity already linked: %w", store.ErrConflict)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("broker: federated lookup: %w", err)
	}
	if err := s.cfg.Federated.LinkFederatedIdentity(ctx, local.ID, providerID, claims.Subject); err != nil {
		return fmt.Errorf("broker: link federated identity: %w", err)
	}
	return nil
}

func (s *AuthService) upstreamIdentity(ctx context.Context, providerID string, p OAuthProvider, token *oauth2.Token, expectedNonce string) (upstreamClaims, error) {
	var claims upstreamClaims
	if p.OIDC {
		rawID, _ := token.Extra("id_token").(string)
		if rawID == "" {
			return upstreamClaims{}, fmt.Errorf("%w: missing id_token", ErrOAuthFailed)
		}
		idc, err := s.verifyIDToken(ctx, p, rawID, expectedNonce)
		if err != nil {
			return upstreamClaims{}, err
		}
		claims.Subject = idc.Subject
		claims.Email = idc.Email
		claims.EmailVerified = bool(idc.EmailVerified)
		if p.UserInfoURL != "" {
			// Userinfo с access token: сверяем subject, дозаполняем email.
			ui, err := s.fetchUserInfo(ctx, p, token)
			if err != nil {
				return upstreamClaims{}, err
			}
			if ui.subject() != "" && claims.Subject != "" && ui.subject() != claims.Subject {
				return upstreamClaims{}, fmt.Errorf("%w: userinfo sub mismatch", ErrOAuthFailed)
			}
			if claims.Email == "" {
				claims.Email, claims.EmailVerified = ui.emailAndVerified()
			}
		}
	} else {
		if p.UserInfoURL == "" {
			return upstreamClaims{}, fmt.Errorf("%w: provider %q has no userinfo URL", ErrOAuthFailed, providerID)
		}
		ui, err := s.fetchUserInfo(ctx, p, token)
		if err != nil {
			return upstreamClaims{}, err
		}
		claims.Subject = ui.subject()
		claims.Email, claims.EmailVerified = ui.emailAndVerified()
	}
	if claims.Subject == "" {
		return upstreamClaims{}, fmt.Errorf("%w: empty subject", ErrOAuthFailed)
	}
	if p.EmailsURL != "" && (claims.Email == "" || !claims.EmailVerified) {
		verifiedEmail, err := s.fetchVerifiedEmail(ctx, p, token)
		if err != nil {
			return upstreamClaims{}, err
		}
		if verifiedEmail != "" {
			claims.Email = verifiedEmail
			claims.EmailVerified = true
		}
	}
	if claims.Email != "" {
		normalized, err := NormalizeEmail(claims.Email)
		if err != nil {
			// Провайдер отдал странный email: без него линковка/создание
			// невозможны (returned-user путь по subject от email не зависит).
			claims.Email = ""
			claims.EmailVerified = false
		} else {
			claims.Email = normalized
		}
	}
	return claims, nil
}

func (s *AuthService) fetchJSONWithToken(ctx context.Context, label, rawURL string, token *oauth2.Token, dst any) error {
	reqCtx, cancel := s.upstreamCtx(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("%w: %s request: %w", ErrOAuthFailed, label, err)
	}
	req.Header.Set("Accept", "application/json")
	token.SetAuthHeader(req)
	resp, err := s.upstreamClient().Do(req)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrOAuthFailed, label, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%w: %s status %d", ErrOAuthFailed, label, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(dst); err != nil {
		return fmt.Errorf("%w: %s decode: %w", ErrOAuthFailed, label, err)
	}
	return nil
}

func (s *AuthService) fetchUserInfo(ctx context.Context, p OAuthProvider, token *oauth2.Token) (userInfoClaims, error) {
	var ui userInfoClaims
	if err := s.fetchJSONWithToken(ctx, "userinfo", p.UserInfoURL, token, &ui); err != nil {
		return userInfoClaims{}, err
	}
	return ui, nil
}

// fetchVerifiedEmail запрашивает дополнительный endpoint списка email (GitHub
// /user/emails) и возвращает primary && verified адрес, либо первый verified;
// неподтверждённые адреса игнорируются.
func (s *AuthService) fetchVerifiedEmail(ctx context.Context, p OAuthProvider, token *oauth2.Token) (string, error) {
	var entries []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := s.fetchJSONWithToken(ctx, "emails", p.EmailsURL, token, &entries); err != nil {
		return "", err
	}
	var fallback string
	for _, entry := range entries {
		if !entry.Verified || strings.TrimSpace(entry.Email) == "" {
			continue
		}
		if entry.Primary {
			return entry.Email, nil
		}
		if fallback == "" {
			fallback = entry.Email
		}
	}
	return fallback, nil
}

// --- Проверка id_token (stdlib RSA/JWKS, без публичных крипто-примитивов
// в broker: публичная поверхность пакета — только broker-логика, проверка
// подписи upstream не является выпуском/хранением наших ключей). ----------

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	KID string `json:"kid"`
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (s *AuthService) verifyIDToken(ctx context.Context, p OAuthProvider, raw string, expectedNonce string) (idTokenClaims, error) {
	fail := func(format string, args ...any) (idTokenClaims, error) {
		return idTokenClaims{}, fmt.Errorf("%w: id_token: %s", ErrOAuthFailed, fmt.Sprintf(format, args...))
	}
	// Заголовок/полезная нагрузка без доверия до проверки подписи.
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return fail("malformed jwt")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fail("bad header encoding")
	}
	var header struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return fail("bad header")
	}
	if header.Alg != "RS256" {
		return fail("unexpected alg %q (pinned RS256)", header.Alg)
	}
	if header.KID == "" {
		return fail("missing kid")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fail("bad signature encoding")
	}
	pub, err := s.publicKeyForKID(ctx, p, header.KID)
	if err != nil {
		return idTokenClaims{}, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, stdcrypto.SHA256, sum[:], sig); err != nil {
		return fail("signature verify: %v", err)
	}
	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fail("bad claims encoding")
	}
	var claims idTokenClaims
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return fail("bad claims")
	}
	if strings.TrimSpace(p.Issuer) == "" || claims.Issuer != p.Issuer {
		return fail("iss mismatch")
	}
	audOK := false
	for _, a := range claims.Audience {
		if a == p.ClientID {
			audOK = true
		}
	}
	if !audOK {
		return fail("aud mismatch")
	}
	if len(claims.Audience) > 1 && claims.AZP != p.ClientID {
		return fail("azp mismatch")
	}
	if claims.ExpiresAt <= s.now().Unix() {
		return fail("expired")
	}
	if claims.IssuedAt > s.now().Unix()+60 {
		return fail("iat in the future")
	}
	if !constantTimeStringEqual(claims.Nonce, expectedNonce) {
		return fail("nonce mismatch")
	}
	if claims.Subject == "" {
		return fail("empty sub")
	}
	return claims, nil
}

// jwksEntry — закэшированные JWKS одного провайдера.
type jwksEntry struct {
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

// jwksFlight — состояние активного fetchJWKS для coalescing параллельных запросов per URL.
type jwksFlight struct {
	done chan struct{}
	keys map[string]*rsa.PublicKey
	err  error
}

// jwksURLFor — JWKS-URL провайдера (JWKSURL или Issuer + well-known путь).
// Также служит стабильным ключом кэша per-provider.
func jwksURLFor(p OAuthProvider) (string, error) {
	jwksURL := p.JWKSURL
	if jwksURL == "" && p.Issuer != "" {
		jwksURL = strings.TrimRight(p.Issuer, "/") + "/.well-known/jwks.json"
	}
	if jwksURL == "" {
		return "", fmt.Errorf("%w: no JWKS URL for provider", ErrOAuthFailed)
	}
	return jwksURL, nil
}

// fetchJWKS — один сетевой fetch JWKS (ctx-таймаут из upstreamCtx).
func (s *AuthService) fetchJWKS(ctx context.Context, jwksURL string) (map[string]*rsa.PublicKey, error) {
	jwksCtx, cancel := s.upstreamCtx(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(jwksCtx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: jwks request: %w", ErrOAuthFailed, err)
	}
	resp, err := s.upstreamClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: jwks: %w", ErrOAuthFailed, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: jwks status %d", ErrOAuthFailed, resp.StatusCode)
	}
	var doc jwksDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: jwks decode: %w", ErrOAuthFailed, err)
	}
	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 | int(b)
		}
		if e == 0 {
			continue
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < 2048 {
			continue
		}
		keys[k.KID] = &rsa.PublicKey{N: n, E: e}
	}
	return keys, nil
}

// publicKeyForKID возвращает публичный ключ по kid с per-provider кэшем
// (TTL cfg.JWKSCacheTTL, дефолт 15 мин) и kid-miss refetch: ротация ключей
// покрывается refetch'ем при промахе, но не чаще jwksRefetchMinInterval
// (анти-herd от молотилки unknown-kid; между окнами — сразу miss-ошибка).
// Параллельные промахи по одному jwksURL объединяются (singleflight).
// Из-за TTL выведенный из ротации ключ остаётся валидным до TTL (см. SECURITY.md).
// Никаких тикеров: свежесть проверяется при доступе. Неудачный refetch
// существующий entry не инвалилирует.
func (s *AuthService) publicKeyForKID(ctx context.Context, p OAuthProvider, kid string) (*rsa.PublicKey, error) {
	jwksURL, err := jwksURLFor(p)
	if err != nil {
		return nil, err
	}
	notFound := func() (*rsa.PublicKey, error) {
		return nil, fmt.Errorf("%w: kid %q not in JWKS", ErrOAuthFailed, kid)
	}

	s.jwksMu.Lock()
	entry, ok := s.jwksCache[jwksURL]
	now := s.now()
	if ok {
		if pub, hit := entry.keys[kid]; hit && now.Sub(entry.fetchedAt) < s.cfg.JWKSCacheTTL {
			s.jwksMu.Unlock()
			return pub, nil
		}
		// kid не найден или TTL истёк: refetch не чаще jwksRefetchMinInterval.
		if now.Sub(entry.fetchedAt) < jwksRefetchMinInterval {
			s.jwksMu.Unlock()
			return notFound()
		}
	}
	if flight, inFlight := s.jwksInFlight[jwksURL]; inFlight {
		s.jwksMu.Unlock()
		select {
		case <-flight.done:
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: jwks: %w", ErrOAuthFailed, ctx.Err())
		}
		if flight.err != nil {
			return nil, flight.err
		}
		if pub, hit := flight.keys[kid]; hit {
			return pub, nil
		}
		return notFound()
	}
	if s.jwksInFlight == nil {
		s.jwksInFlight = make(map[string]*jwksFlight)
	}
	flight := &jwksFlight{done: make(chan struct{})}
	s.jwksInFlight[jwksURL] = flight
	s.jwksMu.Unlock()

	keys, err := s.fetchJWKS(ctx, jwksURL)

	s.jwksMu.Lock()
	delete(s.jwksInFlight, jwksURL)
	if err == nil {
		if s.jwksCache == nil {
			s.jwksCache = make(map[string]jwksEntry)
		}
		s.jwksCache[jwksURL] = jwksEntry{keys: keys, fetchedAt: s.now()}
	}
	s.jwksMu.Unlock()

	flight.keys = keys
	flight.err = err
	close(flight.done)

	if err != nil {
		// Существующий entry не инвалилируем; наружу — ошибка вызова.
		return nil, err
	}
	if pub, hit := keys[kid]; hit {
		return pub, nil
	}
	return notFound()
}

// --- Строгая линковка ------------------------------------------------------

// trustedForLinking: провайдер разрешён конфигом И это не facebook.
// Facebook email для линковки не доверяем никогда (plain OAuth2, email
// может быть неподтверждённым/чужим) — только новый аккаунт.
// providerID нормализуется (trim + lower): регистровая вариация "Facebook"
// или " FACEBOOK " не должна обойти исключение.
func trustedForLinking(providerID string, p OAuthProvider) bool {
	if strings.ToLower(strings.TrimSpace(providerID)) == "facebook" {
		return false
	}
	return p.TrustEmailForLinking
}

// resolveFederatedLogin — матрица линковки:
//
//  1. привязка (provider,subject) уже есть -> тот пользователь (email не нужен);
//  2. нет привязки, email есть и локальный пользователь существует:
//     линковка только при providerVerified && trustedForLinking (см.
//     linkLocalAccount; локальный email_verified не требуется, но тогда
//     пароль сбрасывается, а сессии отзываются); иначе ErrOAuthLinkingDenied;
//  3. нет привязки и нет локального: новый аккаунт (email обязателен),
//     email_verified локально := providerVerified && trustedForLinking.
//
// Во всех успешных ветках — finishLogin (2FA-прерывание при включённом TOTP).
func (s *AuthService) resolveFederatedLogin(ctx context.Context, providerID string, p OAuthProvider, claims upstreamClaims, requestID string) (LoginResult, error) {
	if s.cfg.Federated == nil {
		return LoginResult{}, ErrFederatedStoreUnavailable
	}
	if u, err := s.cfg.Federated.UserByFederatedIdentity(ctx, providerID, claims.Subject); err == nil {
		return s.finishLogin(ctx, authUserFromStore(u), requestID)
	} else if !errors.Is(err, store.ErrNotFound) {
		return LoginResult{}, fmt.Errorf("broker: federated lookup: %w", err)
	}

	trusted := trustedForLinking(providerID, p)
	if claims.Email != "" {
		if local, err := s.cfg.Users.UserByEmail(ctx, claims.Email); err == nil {
			return s.linkLocalAccount(ctx, local, providerID, claims, trusted, requestID)
		} else if !errors.Is(err, store.ErrNotFound) {
			return LoginResult{}, fmt.Errorf("broker: lookup local user: %w", err)
		}
	}

	// Новый аккаунт: запрещён политикой для провайдеров вне
	// OAUTH_SIGNUP_PROVIDER_IDS (например facebook/github/telegram, когда
	// регистрация разрешена только через Google).
	if p.DisableSignup {
		return LoginResult{}, fmt.Errorf("%w: provider %q is not allowed to create accounts", ErrOAuthSignupDenied, providerID)
	}
	// Новый аккаунт: без email — только для провайдеров с
	// AllowSignupWithoutEmail (Telegram); email_normalized тогда NULL.
	if claims.Email == "" && !p.AllowSignupWithoutEmail {
		return LoginResult{}, ErrOAuthEmailRequired
	}
	// Placeholder-пароль: случайный секрет, хэшируется и выбрасывается —
	// парольный логин для OAuth-созданного аккаунта недоступен, пока
	// пользователь не задаст пароль через reset (подтверждает ящик).
	placeholder, err := crypto.RandomToken(32)
	if err != nil {
		return LoginResult{}, fmt.Errorf("broker: oauth placeholder password: %w", err)
	}
	phc, err := s.hasher.Hash(ctx, placeholder)
	if err != nil {
		return LoginResult{}, fmt.Errorf("broker: oauth placeholder password: %w", err)
	}
	newUser := store.NewUser{EmailNormalized: claims.Email, PasswordHash: phc}
	if p.SubjectAsLocalSub {
		newUser.Sub = claims.Subject
	}
	user, err := s.cfg.Users.CreateUser(ctx, newUser)
	if err != nil {
		if claims.Email != "" && errors.Is(err, store.ErrEmailExists) {
			// Гонка создания: перепроверяем линковку однократно.
			if local, lerr := s.cfg.Users.UserByEmail(ctx, claims.Email); lerr == nil {
				return s.linkLocalAccount(ctx, local, providerID, claims, trusted, requestID)
			}
		}
		return LoginResult{}, fmt.Errorf("broker: create oauth user: %w", err)
	}
	// Сначала привязка: при сбое SetEmailVerified повторный callback
	// пойдёт по returning-user пути, а не упрётся в denied-линковку.
	if err := s.cfg.Federated.LinkFederatedIdentity(ctx, user.ID, providerID, claims.Subject); err != nil {
		return LoginResult{}, fmt.Errorf("broker: link federated identity: %w", err)
	}
	if claims.EmailVerified && trusted {
		if err := s.cfg.Users.SetEmailVerified(ctx, user.ID); err != nil {
			return LoginResult{}, fmt.Errorf("broker: mark oauth email verified: %w", err)
		}
		user.EmailVerified = true
	}
	return s.finishLogin(ctx, authUserFromStore(user), requestID)
}

// linkLocalAccount привязывает внешнюю идентичность к существующему
// локальному аккаунту с тем же email. Владение email доказывает
// доверенный провайдер (email_verified=true). Если локальный email НЕ
// подтверждён, аккаунт мог быть заведён злоумышленником заранее (pre-hijacking):
// перед привязкой пароль заменяется неизвестным случайным, а сессии и
// refresh-семьи отзываются — доступ остаётся только у владельца ящика.
// Парольный вход упразднён, поэтому для честных пользователей это ничего не ломает.
func (s *AuthService) linkLocalAccount(ctx context.Context, local store.User, providerID string, claims upstreamClaims, trusted bool, requestID string) (LoginResult, error) {
	if !claims.EmailVerified || !trusted {
		return LoginResult{}, fmt.Errorf("%w: local_verified=%v provider_verified=%v trusted=%v",
			ErrOAuthLinkingDenied, local.EmailVerified, claims.EmailVerified, trusted)
	}
	if !local.EmailVerified {
		placeholder, err := crypto.RandomToken(32)
		if err != nil {
			return LoginResult{}, fmt.Errorf("broker: reset unverified account password: %w", err)
		}
		phc, err := s.hasher.Hash(ctx, placeholder)
		if err != nil {
			return LoginResult{}, fmt.Errorf("broker: reset unverified account password: %w", err)
		}
		if err := s.cfg.Users.UpdatePasswordHash(ctx, local.ID, phc); err != nil {
			return LoginResult{}, fmt.Errorf("broker: reset unverified account password: %w", err)
		}
		if err := s.revokeAll(ctx, local.ID); err != nil {
			return LoginResult{}, err
		}
	}
	if err := s.cfg.Federated.LinkFederatedIdentity(ctx, local.ID, providerID, claims.Subject); err != nil {
		return LoginResult{}, fmt.Errorf("broker: link federated identity: %w", err)
	}
	if !local.EmailVerified {
		if err := s.cfg.Users.SetEmailVerified(ctx, local.ID); err != nil {
			return LoginResult{}, fmt.Errorf("broker: mark linked email verified: %w", err)
		}
		local.EmailVerified = true
	}
	return s.finishLogin(ctx, authUserFromStore(local), requestID)
}

// OAuthStateCookieFromRequest достаёт значение state-cookie из запроса
// (удобство HTTP-слоя этапа 6; пустая строка, если cookie нет).
func OAuthStateCookieFromRequest(r *http.Request) string {
	c, err := r.Cookie(OAuthStateCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}
