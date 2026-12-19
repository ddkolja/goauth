// Разбор встроенных шаблонов. Данные страницы — pageData; все шаблоны
// разделяют head/foot из base.html. Без inline-скриптов и CDN (CSP
// default-src 'none', style-src 'self').
package web

import (
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
)

type templates struct {
	tpl *template.Template
}

type linkedIdentityView struct {
	Provider string
	Label    string
}

type pageData struct {
	Title      string
	Flash      string
	FlashClass string

	// PasswordOpen — регистрация/сброс/смена пароля доступны;
	// PasswordLogin — показывать форму входа по паролю.
	PasswordOpen  bool
	PasswordLogin bool

	// login
	RequestID      string
	ClientID       string
	Scopes         string
	OAuthProviders []string
	// SignupProviders — провайдеры, через которых можно создать новый
	// аккаунт (регистрация только через Google; остальные — только вход).
	SignupProviders []string

	// 2FA
	Challenge string

	// reset confirm
	Token string

	// message
	Text string
	Next string

	// data-deletion
	ContactDomain string

	// profile
	Email            string
	EmailVerified    bool
	TotpEnabled      bool
	LinkedIdentities []linkedIdentityView
	LinkedMap        map[string]bool

	// totp
	Secret      string
	OTPAuthURL  string
	BackupCodes []string
}

func providerLabel(id string) string {
	switch id {
	case "google":
		return "Google"
	case "github":
		return "GitHub"
	case "telegram":
		return "Telegram"
	case "facebook":
		return "Facebook"
	case "apple":
		return "Apple"
	default:
		return id
	}
}

func providerClass(id string) string {
	switch id {
	case "google", "github", "telegram":
		return id
	default:
		return "default"
	}
}

func parseTemplates() (*templates, error) {
	tpl, err := template.New("").Funcs(template.FuncMap{
		"providerLabel": providerLabel,
		"providerClass": providerClass,
		"pathEscape":    url.PathEscape,
		"queryEscape":   url.QueryEscape,
	}).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	return &templates{tpl: tpl}, nil
}

// render пишет страницу шаблоном name.
func (t *templates) render(w io.Writer, name string, data pageData) error {
	return t.tpl.ExecuteTemplate(w, name, data)
}

func (s *Server) renderPage(w http.ResponseWriter, status int, name string, data pageData) {
	data.PasswordOpen = !s.cfg.cfg.PasswordAuthDisabled
	data.PasswordLogin = !s.cfg.cfg.PasswordAuthDisabled || len(s.cfg.cfg.PasswordLoginEmails) > 0
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tpl.render(w, name, data); err != nil {
		// Заголовок уже отправлен: логируем и прекращаем запись.
		slog.Error("web: render template failed", "template", name, "err", err)
	}
}

func (s *Server) assetStylesheet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	b, err := templateFS.ReadFile("assets/style.css")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(b)
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, http.StatusNotFound, "message.html", pageData{
		Title: "Не найдено", Text: "Страница не найдена.", Next: "/login",
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok"))
}
