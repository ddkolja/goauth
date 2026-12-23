// Тесты loadConfig: обязательные переменные, дефолты, форматы master-key,
// невалидные значения (fail-fast), upstream OAuth-провайдеры из env.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	icrypto "github.com/mastererik/goauth/internal/crypto"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func validEnv() map[string]string {
	return map[string]string{
		"DATABASE_URL":   "postgres://u:p@localhost:5432/goauth?sslmode=disable",
		"ISSUER":         "https://auth.example.com",
		"BASE_URL":       "https://auth.example.com",
		"APP_MASTER_KEY": strings.Repeat("ab", 32),
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig(envMap(validEnv()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AccessTTL != 15*time.Minute {
		t.Fatalf("access ttl = %s", cfg.AccessTTL)
	}
	if cfg.RefreshTTL != 30*24*time.Hour {
		t.Fatalf("refresh ttl = %s", cfg.RefreshTTL)
	}
	if cfg.RefreshGrace != 10*time.Second {
		t.Fatalf("grace = %s", cfg.RefreshGrace)
	}
	if cfg.SessionAbsoluteTTL != 24*time.Hour || cfg.SessionIdleTTL != 12*time.Hour {
		t.Fatalf("session ttl = %s/%s", cfg.SessionAbsoluteTTL, cfg.SessionIdleTTL)
	}
	if cfg.UpstreamTimeout != 10*time.Second {
		t.Fatalf("upstream timeout = %s", cfg.UpstreamTimeout)
	}
	if cfg.MasterKeyID != "master" || len(cfg.MasterKey) != 32 {
		t.Fatalf("master key: id=%q len=%d", cfg.MasterKeyID, len(cfg.MasterKey))
	}
	if len(cfg.TrustedProxies) != 0 {
		t.Fatalf("trusted proxies not empty")
	}
	if cfg.PasswordSemaphore != 2 {
		t.Fatalf("semaphore = %d", cfg.PasswordSemaphore)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Fatalf("http addr = %q, want :8080", cfg.HTTPAddr)
	}
}

func TestLoadConfigMissingRequired(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "ISSUER", "BASE_URL", "APP_MASTER_KEY"} {
		env := validEnv()
		delete(env, name)
		_, err := loadConfig(envMap(env))
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("missing %s: err = %v", name, err)
		}
	}
}

func TestLoadConfigInvalidValues(t *testing.T) {
	cases := []struct {
		name string
		set  func(map[string]string)
		want string
	}{
		{"bad scheme issuer", func(e map[string]string) { e["ISSUER"] = "ftp://auth.example.com" }, "ISSUER"},
		{"issuer without host", func(e map[string]string) { e["ISSUER"] = "https://" }, "ISSUER"},
		{"relative issuer", func(e map[string]string) { e["ISSUER"] = "/auth" }, "ISSUER"},
		{"relative base url", func(e map[string]string) { e["BASE_URL"] = "/auth" }, "BASE_URL"},
		{"short master key", func(e map[string]string) { e["APP_MASTER_KEY"] = "abcd" }, "APP_MASTER_KEY"},
		{"bad master key", func(e map[string]string) { e["APP_MASTER_KEY"] = "!!not-hex!!" }, "APP_MASTER_KEY"},
		{"bad ttl", func(e map[string]string) { e["ACCESS_TTL"] = "notaduration" }, "ACCESS_TTL"},
		{"negative argon", func(e map[string]string) { e["ARGON_ITERATIONS"] = "-3" }, "ARGON_ITERATIONS"},
		{"argon parallelism overflow", func(e map[string]string) { e["ARGON_PARALLELISM"] = "256" }, "ARGON_PARALLELISM"},
		{"argon memory above max", func(e map[string]string) { e["ARGON_MEMORY_KIB"] = "1048577" }, "ARGON_MEMORY_KIB"},
		{"argon iterations above max", func(e map[string]string) { e["ARGON_ITERATIONS"] = "65" }, "ARGON_ITERATIONS"},
		{"zero semaphore cap", func(e map[string]string) { e["PASSWORD_SEMAPHORE_CAP"] = "0" }, "PASSWORD_SEMAPHORE_CAP"},
		{
			"idle above absolute",
			func(e map[string]string) {
				e["SESSION_IDLE_TTL"] = "48h"
			},
			"SESSION_IDLE_TTL",
		},
	}
	for _, tc := range cases {
		env := validEnv()
		tc.set(env)
		_, err := loadConfig(envMap(env))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
	}
}

func TestLoadConfigOverrides(t *testing.T) {
	env := validEnv()
	env["APP_MASTER_KEY_ID"] = "k2026"
	env["ACCESS_TTL"] = "10m"
	env["SESSION_IDLE_TTL"] = "1h"
	env["SESSION_ABSOLUTE_TTL"] = "2h"
	env["TRUSTED_PROXIES"] = "10.0.0.1, 10.0.0.0/8"
	env["ARGON_MEMORY_KIB"] = "131072"
	env["HTTP_ADDR"] = "127.0.0.1:9090"
	env["TELEGRAM_BOT_TOKEN"] = "123456:abc"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.HTTPAddr != "127.0.0.1:9090" {
		t.Fatalf("http addr = %q", cfg.HTTPAddr)
	}
	if cfg.MasterKeyID != "k2026" {
		t.Fatalf("key id = %q", cfg.MasterKeyID)
	}
	if cfg.AccessTTL != 10*time.Minute || cfg.SessionIdleTTL != time.Hour || cfg.SessionAbsoluteTTL != 2*time.Hour {
		t.Fatalf("ttl override failed")
	}
	if !cfg.TrustedProxies["10.0.0.1"] || !cfg.TrustedProxies["10.0.0.0/8"] || len(cfg.TrustedProxies) != 2 {
		t.Fatalf("trusted proxies = %v", cfg.TrustedProxies)
	}
	if cfg.Argon.Memory != 131072 {
		t.Fatalf("argon memory = %d", cfg.Argon.Memory)
	}
	if cfg.TelegramBotToken != "123456:abc" {
		t.Fatalf("telegram token not parsed")
	}
}

func TestLoadConfigTrustedProxies(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		valid bool
		want  int
	}{
		{"single ip", "10.0.0.1", true, 1},
		{"ip and cidr", "10.0.0.1, 10.0.0.0/8", true, 2},
		{"ipv6 cidr", "fd00::/64", true, 1},
		{"garbage", "proxy.example.com", false, 0},
		{"empty item", "10.0.0.1,,10.0.0.2", false, 0},
		{"whitespace only", "  ,  ", false, 0},
	}
	for _, tc := range cases {
		env := validEnv()
		env["TRUSTED_PROXIES"] = tc.raw
		cfg, err := loadConfig(envMap(env))
		if tc.valid {
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if len(cfg.TrustedProxies) != tc.want {
				t.Fatalf("%s: proxies = %d, want %d", tc.name, len(cfg.TrustedProxies), tc.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXIES") {
			t.Fatalf("%s: err = %v, want TRUSTED_PROXIES error", tc.name, err)
		}
	}
}

func TestLoadConfigIssuerHostMismatch(t *testing.T) {
	cases := []struct {
		name    string
		issuer  string
		baseURL string
		wantErr string
	}{
		{
			name:    "exact match",
			issuer:  "https://auth.example.com",
			baseURL: "https://auth.example.com",
		},
		{
			name:    "trailing slash and host case",
			issuer:  "HTTPS://Auth.Example.com",
			baseURL: "https://auth.example.com/",
		},
		{
			name:    "explicit default https port",
			issuer:  "https://auth.example.com",
			baseURL: "https://auth.example.com:443",
		},
		{
			name:    "explicit default http port",
			issuer:  "http://localhost:80",
			baseURL: "http://localhost",
		},
		{
			name:    "matching custom port",
			issuer:  "http://localhost:8080",
			baseURL: "http://localhost:8080",
		},
		{
			name:    "matching ipv6 host and port",
			issuer:  "https://[::1]:8443",
			baseURL: "https://[::1]:8443",
		},
		{
			name:    "host mismatch",
			issuer:  "https://auth.example.com",
			baseURL: "https://other.example.com",
			wantErr: "ISSUER",
		},
		{
			name:    "scheme mismatch",
			issuer:  "https://auth.example.com",
			baseURL: "http://auth.example.com",
			wantErr: "ISSUER",
		},
		{
			name:    "https non-default port mismatch",
			issuer:  "https://auth.example.com",
			baseURL: "https://auth.example.com:8443",
			wantErr: "ISSUER",
		},
		{
			name:    "http port mismatch",
			issuer:  "http://localhost:8080",
			baseURL: "http://localhost",
			wantErr: "ISSUER",
		},
		{
			name:    "scheme and port mismatch",
			issuer:  "https://localhost:8443",
			baseURL: "http://localhost:8080",
			wantErr: "ISSUER",
		},
		{
			name:    "ipv6 port mismatch",
			issuer:  "https://[::1]:8443",
			baseURL: "https://[::1]:8080",
			wantErr: "ISSUER",
		},
		{
			name:    "bad scheme base url",
			issuer:  "https://auth.example.com",
			baseURL: "ftp://auth.example.com",
			wantErr: "BASE_URL",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnv()
			env["ISSUER"] = tc.issuer
			env["BASE_URL"] = tc.baseURL
			_, err := loadConfig(envMap(env))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadConfigDuplicateProviderPrefix(t *testing.T) {
	env := validEnv()
	env["OAUTH_PROVIDER_IDS"] = "Google,google"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "g"
	env["OAUTH_GOOGLE_AUTH_URL"] = "https://g/auth"
	env["OAUTH_GOOGLE_TOKEN_URL"] = "https://g/token"
	_, err := loadConfig(envMap(env))
	if err == nil || !strings.Contains(err.Error(), "duplicate provider prefix") {
		t.Fatalf("err = %v, want duplicate provider prefix", err)
	}
	if !strings.Contains(err.Error(), `"GOOGLE"`) {
		t.Fatalf("err = %v, want GOOGLE prefix in message", err)
	}
}

func TestLoadConfigValidProviders(t *testing.T) {
	env := validEnv()
	env["TRUSTED_PROXIES"] = "10.0.0.1, fd00::/64"
	env["OAUTH_PROVIDER_IDS"] = "google,google-eu"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "g1"
	env["OAUTH_GOOGLE_AUTH_URL"] = "https://g/auth"
	env["OAUTH_GOOGLE_TOKEN_URL"] = "https://g/token"
	env["OAUTH_GOOGLE_EU_CLIENT_ID"] = "g2"
	env["OAUTH_GOOGLE_EU_AUTH_URL"] = "https://g-eu/auth"
	env["OAUTH_GOOGLE_EU_TOKEN_URL"] = "https://g-eu/token"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.OAuthProviders) != 2 {
		t.Fatalf("providers = %d, want 2", len(cfg.OAuthProviders))
	}
	if len(cfg.TrustedProxies) != 2 {
		t.Fatalf("proxies = %d, want 2", len(cfg.TrustedProxies))
	}
}

func TestDecodeMasterKeyBase64(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i) + 1 // не hex-алфавит в сыром виде
	}
	enc := base64.StdEncoding.EncodeToString(key)
	got, err := decodeMasterKey(enc)
	if err != nil {
		t.Fatalf("base64 key: %v", err)
	}
	if len(got) != 32 {
		t.Fatalf("len = %d", len(got))
	}
	if _, err := decodeMasterKey("zz"); err == nil {
		t.Fatalf("expected error")
	}
}

func TestLoadConfigMasterKeyPreviousValidAndBuildKeyring(t *testing.T) {
	raw1 := make([]byte, 32)
	raw2 := make([]byte, 32)
	for i := range raw1 {
		raw1[i] = byte(i) + 1
		raw2[i] = byte(i) + 40
	}
	b64Key1 := base64.StdEncoding.EncodeToString(raw1)
	hexKey2 := strings.Repeat("cd", 32)

	cases := []struct {
		name         string
		activeID     string
		previousRaw  string
		wantPrevIDs  []string
		wantActiveID string
	}{
		{
			name:         "unset previous",
			activeID:     "k2026",
			wantActiveID: "k2026",
		},
		{
			name:         "single hex previous with default active",
			previousRaw:  "k2025:" + hexKey2,
			wantPrevIDs:  []string{"k2025"},
			wantActiveID: "master",
		},
		{
			name:         "multiple mixed base64 and hex previous",
			activeID:     "k2026",
			previousRaw:  "k2024:" + b64Key1 + ", k2025:" + hexKey2,
			wantPrevIDs:  []string{"k2024", "k2025"},
			wantActiveID: "k2026",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnv()
			if tc.activeID != "" {
				env["APP_MASTER_KEY_ID"] = tc.activeID
			}
			if tc.previousRaw != "" {
				env["APP_MASTER_KEY_PREVIOUS"] = tc.previousRaw
			}
			cfg, err := loadConfig(envMap(env))
			if err != nil {
				t.Fatalf("loadConfig: %v", err)
			}
			if len(cfg.PreviousMasterKeys) != len(tc.wantPrevIDs) {
				t.Fatalf("previous keys count = %d, want %d", len(cfg.PreviousMasterKeys), len(tc.wantPrevIDs))
			}
			for _, id := range tc.wantPrevIDs {
				if _, ok := cfg.PreviousMasterKeys[id]; !ok {
					t.Fatalf("missing previous key id %q", id)
				}
			}

			kr, err := buildKeyring(cfg)
			if err != nil {
				t.Fatalf("buildKeyring: %v", err)
			}
			if kr.ActiveKeyID() != tc.wantActiveID {
				t.Fatalf("ActiveKeyID = %q, want %q", kr.ActiveKeyID(), tc.wantActiveID)
			}

			// Конверт, зашифрованный предыдущим ключом, расшифровывается новым keyring;
			// новые шифрования идут под активным ключом.
			aad, err := icrypto.NewPurposeAAD(icrypto.PurposeSigningKey)
			if err != nil {
				t.Fatalf("aad: %v", err)
			}
			for _, id := range tc.wantPrevIDs {
				oldKR, err := icrypto.NewKeyring(map[string][]byte{id: cfg.PreviousMasterKeys[id]}, id)
				if err != nil {
					t.Fatalf("old keyring %q: %v", id, err)
				}
				envBytes, err := oldKR.Encrypt(icrypto.PurposeSigningKey, aad, []byte("secret-signing-key"))
				if err != nil {
					t.Fatalf("old encrypt %q: %v", id, err)
				}
				pt, err := kr.Decrypt(icrypto.PurposeSigningKey, aad, envBytes)
				if err != nil {
					t.Fatalf("decrypt previous %q: %v", id, err)
				}
				if !bytes.Equal(pt, []byte("secret-signing-key")) {
					t.Fatalf("decrypted mismatch for %q", id)
				}
			}
		})
	}
}

func TestLoadConfigMasterKeyPreviousInvalid(t *testing.T) {
	hexValid := strings.Repeat("cd", 32)
	hexOther := strings.Repeat("ef", 32)
	shortB64 := base64.StdEncoding.EncodeToString(make([]byte, 16))
	secretLeakSentinel := "!!SUPERSECRETKEYMATERIAL99999999999999999999999999999999999999!!"

	cases := []struct {
		name     string
		activeID string
		raw      string
		wantSub  string
	}{
		{
			name:    "missing colon",
			raw:     secretLeakSentinel,
			wantSub: "APP_MASTER_KEY_PREVIOUS",
		},
		{
			name:    "empty key_id",
			raw:     ":" + hexValid,
			wantSub: "empty key_id",
		},
		{
			name:    "empty key material",
			raw:     "k1:",
			wantSub: "APP_MASTER_KEY_PREVIOUS",
		},
		{
			name:    "short hex key",
			raw:     "k1:abcd",
			wantSub: "APP_MASTER_KEY_PREVIOUS",
		},
		{
			name:    "short base64 key",
			raw:     "k1:" + shortB64,
			wantSub: "APP_MASTER_KEY_PREVIOUS",
		},
		{
			name:    "malformed key does not leak raw value",
			raw:     "k1:" + secretLeakSentinel,
			wantSub: "APP_MASTER_KEY_PREVIOUS",
		},
		{
			name:    "empty entry in comma list",
			raw:     "k1:" + hexValid + ",,k2:" + hexOther,
			wantSub: "empty entry",
		},
		{
			name:    "trailing comma",
			raw:     "k1:" + hexValid + ",",
			wantSub: "empty entry",
		},
		{
			name:    "duplicate previous key_id",
			raw:     "k1:" + hexValid + ",k1:" + hexOther,
			wantSub: "duplicate key_id",
		},
		{
			name:     "collides with explicit active key_id",
			activeID: "k2026",
			raw:      "k2026:" + hexValid,
			wantSub:  "APP_MASTER_KEY_ID",
		},
		{
			name:    "collides with default active key_id",
			raw:     "master:" + hexValid,
			wantSub: "APP_MASTER_KEY_ID",
		},
		{
			name:    "invalid key_id delimiter",
			raw:     "k|1:" + hexValid,
			wantSub: "invalid key_id",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnv()
			if tc.activeID != "" {
				env["APP_MASTER_KEY_ID"] = tc.activeID
			}
			env["APP_MASTER_KEY_PREVIOUS"] = tc.raw
			_, err := loadConfig(envMap(env))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantSub)
			}
			if strings.Contains(err.Error(), secretLeakSentinel) {
				t.Fatalf("error leaked raw key material: %v", err)
			}
		})
	}
}

func TestLoadConfigMailerDefaultsAndSMTP(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want MailerConfig
	}{
		{
			name: "default unset mailer is log",
			want: MailerConfig{Kind: "log"},
		},
		{
			name: "explicit uppercase LOG",
			env:  map[string]string{"MAILER": " LOG "},
			want: MailerConfig{Kind: "log"},
		},
		{
			name: "smtp minimal defaults port 587 and starttls",
			env: map[string]string{
				"MAILER":    "smtp",
				"SMTP_HOST": "smtp.example.com",
				"SMTP_FROM": "noreply@example.com",
			},
			want: MailerConfig{
				Kind:    "smtp",
				Host:    "smtp.example.com",
				Port:    587,
				From:    "noreply@example.com",
				TLSMode: "starttls",
			},
		},
		{
			name: "smtp full smtps with auth and display name",
			env: map[string]string{
				"MAILER":        "SMTP",
				"SMTP_HOST":     "mail.example.com",
				"SMTP_PORT":     "465",
				"SMTP_FROM":     "GoAuth <auth@example.com>",
				"SMTP_USER":     "mailer-user",
				"SMTP_PASS":     "mailer-pass",
				"SMTP_TLS_MODE": "SMTPS",
			},
			want: MailerConfig{
				Kind:    "smtp",
				Host:    "mail.example.com",
				Port:    465,
				From:    "GoAuth <auth@example.com>",
				User:    "mailer-user",
				Pass:    "mailer-pass",
				TLSMode: "smtps",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			cfg, err := loadConfig(envMap(env))
			if err != nil {
				t.Fatalf("loadConfig: %v", err)
			}
			if !reflect.DeepEqual(cfg.Mailer, tc.want) {
				t.Fatalf("Mailer = %+v, want %+v", cfg.Mailer, tc.want)
			}
			m, err := buildMailer(cfg)
			if err != nil {
				t.Fatalf("buildMailer: %v", err)
			}
			if cfg.Mailer.Kind == "log" {
				if _, ok := m.(logMailer); !ok {
					t.Fatalf("expected logMailer, got %T", m)
				}
			} else if _, ok := m.(*smtpMailer); !ok {
				t.Fatalf("expected *smtpMailer, got %T", m)
			}
		})
	}
}

func TestLoadConfigMailerFailFast(t *testing.T) {
	const passSentinel = "SMTP_SECRET_PASSWORD_DO_NOT_LOG"
	baseSMTP := func() map[string]string {
		e := validEnv()
		e["MAILER"] = "smtp"
		e["SMTP_HOST"] = "smtp.example.com"
		e["SMTP_FROM"] = "noreply@example.com"
		return e
	}

	cases := []struct {
		name    string
		mutate  func(map[string]string)
		wantErr string
	}{
		{
			name:    "unknown MAILER",
			mutate:  func(e map[string]string) { e["MAILER"] = "sendmail" },
			wantErr: "MAILER",
		},
		{
			name:    "missing SMTP_HOST",
			mutate:  func(e map[string]string) { delete(e, "SMTP_HOST") },
			wantErr: "SMTP_HOST",
		},
		{
			name:    "SMTP_HOST includes port",
			mutate:  func(e map[string]string) { e["SMTP_HOST"] = "smtp.example.com:587" },
			wantErr: "SMTP_HOST",
		},
		{
			name:    "missing SMTP_FROM",
			mutate:  func(e map[string]string) { delete(e, "SMTP_FROM") },
			wantErr: "SMTP_FROM",
		},
		{
			name:    "invalid SMTP_FROM",
			mutate:  func(e map[string]string) { e["SMTP_FROM"] = "not-an-email" },
			wantErr: "SMTP_FROM",
		},
		{
			name:    "SMTP_FROM CRLF injection",
			mutate:  func(e map[string]string) { e["SMTP_FROM"] = "a@b.com\r\nBcc: evil@c.com" },
			wantErr: "SMTP_FROM",
		},
		{
			name:    "SMTP_PORT zero",
			mutate:  func(e map[string]string) { e["SMTP_PORT"] = "0" },
			wantErr: "SMTP_PORT",
		},
		{
			name:    "SMTP_PORT above 65535",
			mutate:  func(e map[string]string) { e["SMTP_PORT"] = "65536" },
			wantErr: "SMTP_PORT",
		},
		{
			name:    "SMTP_PORT non-numeric",
			mutate:  func(e map[string]string) { e["SMTP_PORT"] = "abc" },
			wantErr: "SMTP_PORT",
		},
		{
			name:    "SMTP_USER without SMTP_PASS",
			mutate:  func(e map[string]string) { e["SMTP_USER"] = "user-only" },
			wantErr: "SMTP_USER",
		},
		{
			name:    "SMTP_PASS without SMTP_USER",
			mutate:  func(e map[string]string) { e["SMTP_PASS"] = passSentinel },
			wantErr: "SMTP_PASS",
		},
		{
			name: "SMTP_PASS with CRLF does not leak password",
			mutate: func(e map[string]string) {
				e["SMTP_USER"] = "user"
				e["SMTP_PASS"] = passSentinel + "\n"
			},
			wantErr: "SMTP_PASS",
		},
		{
			name:    "unknown SMTP_TLS_MODE",
			mutate:  func(e map[string]string) { e["SMTP_TLS_MODE"] = "plain" },
			wantErr: "SMTP_TLS_MODE",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := baseSMTP()
			tc.mutate(env)
			_, err := loadConfig(envMap(env))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), passSentinel) {
				t.Fatalf("error leaked SMTP_PASS: %v", err)
			}
		})
	}
}

func TestLoadConfigMailerLogRejectsSMTPVars(t *testing.T) {
	const (
		userSentinel = "SMTP_SECRET_USER_DO_NOT_LOG"
		passSentinel = "SMTP_SECRET_PASS_DO_NOT_LOG"
	)

	cases := []struct {
		name     string
		mailer   string // "" означает MAILER не задан
		smtpEnv  map[string]string
		wantVars []string
	}{
		{
			name:     "unset MAILER with SMTP_HOST only",
			smtpEnv:  map[string]string{"SMTP_HOST": "smtp.example.com"},
			wantVars: []string{"SMTP_HOST"},
		},
		{
			name:     "unset MAILER with SMTP_PORT only",
			smtpEnv:  map[string]string{"SMTP_PORT": "587"},
			wantVars: []string{"SMTP_PORT"},
		},
		{
			name:     "unset MAILER with SMTP_FROM only",
			smtpEnv:  map[string]string{"SMTP_FROM": "noreply@example.com"},
			wantVars: []string{"SMTP_FROM"},
		},
		{
			name:     "unset MAILER with SMTP_USER only",
			smtpEnv:  map[string]string{"SMTP_USER": userSentinel},
			wantVars: []string{"SMTP_USER"},
		},
		{
			name:     "unset MAILER with SMTP_PASS only",
			smtpEnv:  map[string]string{"SMTP_PASS": passSentinel},
			wantVars: []string{"SMTP_PASS"},
		},
		{
			name:     "unset MAILER with whitespace SMTP_PASS",
			smtpEnv:  map[string]string{"SMTP_PASS": " "},
			wantVars: []string{"SMTP_PASS"},
		},
		{
			name:     "unset MAILER with SMTP_TLS_MODE only",
			smtpEnv:  map[string]string{"SMTP_TLS_MODE": "smtps"},
			wantVars: []string{"SMTP_TLS_MODE"},
		},
		{
			name: "unset MAILER with full SMTP config",
			smtpEnv: map[string]string{
				"SMTP_HOST":     "smtp.example.com",
				"SMTP_PORT":     "465",
				"SMTP_FROM":     "noreply@example.com",
				"SMTP_USER":     userSentinel,
				"SMTP_PASS":     passSentinel,
				"SMTP_TLS_MODE": "smtps",
			},
			wantVars: []string{"SMTP_HOST", "SMTP_PORT", "SMTP_FROM", "SMTP_USER", "SMTP_PASS", "SMTP_TLS_MODE"},
		},
		{
			name:     "explicit MAILER=log with partial SMTP vars",
			mailer:   "log",
			smtpEnv:  map[string]string{"SMTP_HOST": "smtp.example.com", "SMTP_USER": userSentinel},
			wantVars: []string{"SMTP_HOST", "SMTP_USER"},
		},
		{
			name:   "explicit uppercase MAILER=LOG with full SMTP config",
			mailer: " LOG ",
			smtpEnv: map[string]string{
				"SMTP_HOST":     "smtp.example.com",
				"SMTP_PORT":     "587",
				"SMTP_FROM":     "noreply@example.com",
				"SMTP_USER":     userSentinel,
				"SMTP_PASS":     passSentinel,
				"SMTP_TLS_MODE": "starttls",
			},
			wantVars: []string{"SMTP_HOST", "SMTP_PORT", "SMTP_FROM", "SMTP_USER", "SMTP_PASS", "SMTP_TLS_MODE"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnv()
			if tc.mailer != "" {
				env["MAILER"] = tc.mailer
			}
			for k, v := range tc.smtpEnv {
				env[k] = v
			}
			_, err := loadConfig(envMap(env))
			if err == nil {
				t.Fatal("expected fail-fast error when SMTP_* is set with MAILER=log")
			}
			msg := err.Error()
			for _, sub := range append([]string{"MAILER=log", "MAILER=smtp", "SMTP_*"}, tc.wantVars...) {
				if !strings.Contains(msg, sub) {
					t.Errorf("err = %q, want substring %q", msg, sub)
				}
			}
			if strings.Contains(msg, userSentinel) || strings.Contains(msg, passSentinel) {
				t.Fatalf("error leaked SMTP credentials: %v", err)
			}
		})
	}

	t.Run("whitespace non-password SMTP vars allowed with MAILER=log", func(t *testing.T) {
		env := validEnv()
		env["MAILER"] = "log"
		env["SMTP_HOST"] = "   "
		env["SMTP_PORT"] = "\t"
		env["SMTP_FROM"] = " "
		env["SMTP_USER"] = " "
		env["SMTP_TLS_MODE"] = " "
		cfg, err := loadConfig(envMap(env))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Mailer.Kind != "log" {
			t.Fatalf("Mailer.Kind = %q, want log", cfg.Mailer.Kind)
		}
	})
}

func TestProviderIDPrefix(t *testing.T) {
	cases := []struct{ in, want string }{
		{"google", "GOOGLE"},
		{"Google", "GOOGLE"},
		{"yandex-ru", "YANDEX_RU"},
		{"my.id2", "MY_ID2"},
		{"a  b", "A__B"}, // каждый не-алфанумерный символ -> '_'
		{"", ""},
	}
	for _, tc := range cases {
		if got := providerIDPrefix(tc.in); got != tc.want {
			t.Fatalf("providerIDPrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLoadConfigOAuthSignupProviders(t *testing.T) {
	env := validEnv()
	env["OAUTH_PROVIDER_IDS"] = "google, yandex-ru"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "g-client"
	env["OAUTH_YANDEX_RU_CLIENT_ID"] = "y-client"
	env["OAUTH_YANDEX_RU_AUTH_URL"] = "https://oauth.yandex.ru/authorize"
	env["OAUTH_YANDEX_RU_TOKEN_URL"] = "https://oauth.yandex.ru/token"
	env["OAUTH_SIGNUP_PROVIDER_IDS"] = "google"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.OAuthProviders) != 2 {
		t.Fatalf("providers = %d, want 2", len(cfg.OAuthProviders))
	}
	if cfg.OAuthProviders[0].SignupDisabled {
		t.Fatalf("google signup must stay enabled")
	}
	if !cfg.OAuthProviders[1].SignupDisabled {
		t.Fatalf("yandex-ru signup must be disabled")
	}

	// Без OAUTH_SIGNUP_PROVIDER_IDS политика не применяется: signup разрешён всем.
	env = validEnv()
	env["OAUTH_PROVIDER_IDS"] = "google"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "g-client"
	cfg, err = loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.OAuthProviders[0].SignupDisabled {
		t.Fatalf("signup must be enabled when policy is unset")
	}

	// Неизвестный id в списке — fail-fast.
	env = validEnv()
	env["OAUTH_PROVIDER_IDS"] = "google"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "g-client"
	env["OAUTH_SIGNUP_PROVIDER_IDS"] = "google,typo"
	if _, err := loadConfig(envMap(env)); err == nil || !strings.Contains(err.Error(), "OAUTH_SIGNUP_PROVIDER_IDS") {
		t.Fatalf("unknown signup provider id must fail, err = %v", err)
	}
}

func TestLoadConfigOAuthProviders(t *testing.T) {
	env := validEnv()
	env["OAUTH_PROVIDER_IDS"] = "google, yandex-ru"
	env["OAUTH_TRUST_EMAIL_PROVIDER_IDS"] = "google"
	env["OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS"] = "google"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "g-client"
	env["OAUTH_YANDEX_RU_CLIENT_ID"] = "y-client"
	env["OAUTH_YANDEX_RU_CLIENT_SECRET"] = "y-secret"
	env["OAUTH_YANDEX_RU_AUTH_URL"] = "https://oauth.yandex.ru/authorize"
	env["OAUTH_YANDEX_RU_TOKEN_URL"] = "https://oauth.yandex.ru/token"
	env["OAUTH_YANDEX_RU_JWKS_URL"] = "https://oauth.yandex.ru/jwks"
	env["OAUTH_YANDEX_RU_USERINFO_URL"] = "https://login.yandex.ru/info"
	env["OAUTH_YANDEX_RU_SCOPES"] = "login:email,login:info"
	// Устаревший OAUTH_<ID>_REDIRECT_URL игнорируется: callback всегда строится от BASE_URL.
	env["OAUTH_YANDEX_RU_REDIRECT_URL"] = "https://evil.example.com/cb"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.OAuthProviders) != 2 {
		t.Fatalf("providers = %d, want 2", len(cfg.OAuthProviders))
	}
	g := cfg.OAuthProviders[0]
	if g.ID != "google" || g.Kind != "google" || g.ClientID != "g-client" || g.ClientSecret != "" {
		t.Fatalf("google basic = %+v", g)
	}
	if g.Issuer != "https://accounts.google.com" || !g.OIDC {
		t.Fatalf("google oidc = %+v", g)
	}
	if g.AuthURL != "https://accounts.google.com/o/oauth2/v2/auth" || g.TokenURL != "https://oauth2.googleapis.com/token" {
		t.Fatalf("google preset endpoints = %q/%q", g.AuthURL, g.TokenURL)
	}
	if g.JWKSURL != "https://www.googleapis.com/oauth2/v3/certs" || g.UserInfoURL != "https://openidconnect.googleapis.com/v1/userinfo" {
		t.Fatalf("google urls = %q/%q", g.JWKSURL, g.UserInfoURL)
	}
	if !reflect.DeepEqual(g.Scopes, []string{"openid", "profile", "email"}) {
		t.Fatalf("google scopes = %v", g.Scopes)
	}
	if g.RedirectURL != "https://auth.example.com/oauth/google/callback" {
		t.Fatalf("google redirect = %q", g.RedirectURL)
	}
	if !g.TrustEmailForLinking || !g.SubjectAsSub {
		t.Fatalf("google flags = %+v", g)
	}
	y := cfg.OAuthProviders[1]
	if y.ID != "yandex-ru" || y.Kind != "oauth2" || y.ClientID != "y-client" || y.ClientSecret != "y-secret" {
		t.Fatalf("yandex basic = %+v", y)
	}
	if y.OIDC {
		t.Fatalf("yandex oidc without issuer = true")
	}
	if !reflect.DeepEqual(y.Scopes, []string{"login:email", "login:info"}) {
		t.Fatalf("yandex scopes = %v", y.Scopes)
	}
	if y.RedirectURL != "https://auth.example.com/oauth/yandex-ru/callback" {
		t.Fatalf("yandex redirect = %q", y.RedirectURL)
	}
	if y.JWKSURL != "https://oauth.yandex.ru/jwks" || y.UserInfoURL != "https://login.yandex.ru/info" {
		t.Fatalf("yandex urls = %q/%q", y.JWKSURL, y.UserInfoURL)
	}
	if y.TrustEmailForLinking || y.SubjectAsSub {
		t.Fatalf("yandex flags = %+v", y)
	}
}

func TestLoadConfigOAuthFailFast(t *testing.T) {
	cases := []struct {
		name string
		set  func(map[string]string)
		want string
	}{
		{"missing client id", func(e map[string]string) { delete(e, "OAUTH_GOOGLE_CLIENT_ID") }, "OAUTH_GOOGLE_CLIENT_ID"},
		{"missing auth url non-oidc", func(e map[string]string) { delete(e, "OAUTH_YANDEX_RU_AUTH_URL") }, "OAUTH_YANDEX_RU_AUTH_URL"},
		{"missing token url non-oidc", func(e map[string]string) { delete(e, "OAUTH_YANDEX_RU_TOKEN_URL") }, "OAUTH_YANDEX_RU_TOKEN_URL"},
		{"broken bool", func(e map[string]string) { e["OAUTH_GOOGLE_OIDC"] = "maybe" }, "OAUTH_GOOGLE_OIDC"},
		{"bad kind", func(e map[string]string) { e["OAUTH_YANDEX_RU_KIND"] = "saml" }, "OAUTH_YANDEX_RU_KIND"},
		{"oidc kind without issuer", func(e map[string]string) { e["OAUTH_YANDEX_RU_KIND"] = "oidc" }, "OAUTH_YANDEX_RU_ISSUER"},
		{"invalid trust policy id", func(e map[string]string) { e["OAUTH_TRUST_EMAIL_PROVIDER_IDS"] = "google,typo" }, "OAUTH_TRUST_EMAIL_PROVIDER_IDS"},
		{"empty trust policy item", func(e map[string]string) { e["OAUTH_TRUST_EMAIL_PROVIDER_IDS"] = "google,,yandex-ru" }, "OAUTH_TRUST_EMAIL_PROVIDER_IDS"},
		{"invalid subject policy id", func(e map[string]string) { e["OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS"] = "unknown" }, "OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS"},
		{"invalid emails url", func(e map[string]string) { e["OAUTH_YANDEX_RU_EMAILS_URL"] = "/relative" }, "OAUTH_YANDEX_RU_EMAILS_URL"},
		{"invalid issuer url", func(e map[string]string) { e["OAUTH_YANDEX_RU_ISSUER"] = "ftp://bad" }, "OAUTH_YANDEX_RU_ISSUER"},
	}
	base := func(e map[string]string) {
		e["OAUTH_PROVIDER_IDS"] = "google,yandex-ru"
		e["OAUTH_GOOGLE_CLIENT_ID"] = "g"
		e["OAUTH_YANDEX_RU_CLIENT_ID"] = "y"
		e["OAUTH_YANDEX_RU_AUTH_URL"] = "https://y/auth"
		e["OAUTH_YANDEX_RU_TOKEN_URL"] = "https://y/token"
	}
	for _, tc := range cases {
		env := validEnv()
		base(env)
		tc.set(env)
		_, err := loadConfig(envMap(env))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
	}
}

func TestLoadConfigOAuthPresets(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want OAuthProviderConfig
	}{
		{
			name: "google auto preset",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":     "google",
				"OAUTH_GOOGLE_CLIENT_ID": "g-client",
			},
			want: OAuthProviderConfig{
				ID:          "google",
				Kind:        "google",
				ClientID:    "g-client",
				Issuer:      "https://accounts.google.com",
				AuthURL:     "https://accounts.google.com/o/oauth2/v2/auth",
				TokenURL:    "https://oauth2.googleapis.com/token",
				JWKSURL:     "https://www.googleapis.com/oauth2/v3/certs",
				UserInfoURL: "https://openidconnect.googleapis.com/v1/userinfo",
				RedirectURL: "https://auth.example.com/oauth/google/callback",
				Scopes:      []string{"openid", "profile", "email"},
				OIDC:        true,
			},
		},
		{
			name: "google preset overrides",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":        "google",
				"OAUTH_GOOGLE_CLIENT_ID":    "g-client",
				"OAUTH_GOOGLE_JWKS_URL":     "https://custom.example.com/certs",
				"OAUTH_GOOGLE_USERINFO_URL": "https://custom.example.com/userinfo",
				"OAUTH_GOOGLE_SCOPES":       "openid,email",
			},
			want: OAuthProviderConfig{
				ID:          "google",
				Kind:        "google",
				ClientID:    "g-client",
				Issuer:      "https://accounts.google.com",
				AuthURL:     "https://accounts.google.com/o/oauth2/v2/auth",
				TokenURL:    "https://oauth2.googleapis.com/token",
				JWKSURL:     "https://custom.example.com/certs",
				UserInfoURL: "https://custom.example.com/userinfo",
				RedirectURL: "https://auth.example.com/oauth/google/callback",
				Scopes:      []string{"openid", "email"},
				OIDC:        true,
			},
		},
		{
			name: "github auto preset",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":     "github",
				"OAUTH_GITHUB_CLIENT_ID": "gh-client",
			},
			want: OAuthProviderConfig{
				ID:          "github",
				Kind:        "github",
				ClientID:    "gh-client",
				AuthURL:     "https://github.com/login/oauth/authorize",
				TokenURL:    "https://github.com/login/oauth/access_token",
				UserInfoURL: "https://api.github.com/user",
				EmailsURL:   "https://api.github.com/user/emails",
				RedirectURL: "https://auth.example.com/oauth/github/callback",
				Scopes:      []string{"read:user", "user:email"},
				OIDC:        false,
			},
		},
		{
			name: "telegram auto preset",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":                "telegram",
				"OAUTH_TELEGRAM_CLIENT_ID":          "tg-bot-id",
				"OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS": "telegram",
			},
			want: OAuthProviderConfig{
				ID:           "telegram",
				Kind:         "telegram",
				ClientID:     "tg-bot-id",
				Issuer:       "https://oauth.telegram.org",
				AuthURL:      "https://oauth.telegram.org/auth",
				TokenURL:     "https://oauth.telegram.org/token",
				JWKSURL:      "https://oauth.telegram.org/.well-known/jwks.json",
				RedirectURL:  "https://auth.example.com/oauth/telegram/callback",
				Scopes:       []string{"openid", "profile"},
				OIDC:         true,
				SubjectAsSub: true,

				SignupWithoutEmail: true,
			},
		},
		{
			name: "telegram explicit kind on custom id",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":     "tg",
				"OAUTH_TG_KIND":          "telegram",
				"OAUTH_TG_CLIENT_ID":     "tg-bot-id",
				"OAUTH_TG_CLIENT_SECRET": "tg-secret",
			},
			want: OAuthProviderConfig{
				ID:           "tg",
				Kind:         "telegram",
				ClientID:     "tg-bot-id",
				ClientSecret: "tg-secret",
				Issuer:       "https://oauth.telegram.org",
				AuthURL:      "https://oauth.telegram.org/auth",
				TokenURL:     "https://oauth.telegram.org/token",
				JWKSURL:      "https://oauth.telegram.org/.well-known/jwks.json",
				RedirectURL:  "https://auth.example.com/oauth/tg/callback",
				Scopes:       []string{"openid", "profile"},
				OIDC:         true,

				SignupWithoutEmail: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			cfg, err := loadConfig(envMap(env))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(cfg.OAuthProviders) != 1 {
				t.Fatalf("providers = %d, want 1", len(cfg.OAuthProviders))
			}
			if got := cfg.OAuthProviders[0]; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestLoadConfigTelegramTrustEmailRejected(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "lowercase telegram",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":             "telegram",
				"OAUTH_TELEGRAM_CLIENT_ID":       "tg-id",
				"OAUTH_TRUST_EMAIL_PROVIDER_IDS": "telegram",
			},
		},
		{
			name: "mixed case Telegram in trust list",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":             "telegram",
				"OAUTH_TELEGRAM_CLIENT_ID":       "tg-id",
				"OAUTH_TRUST_EMAIL_PROVIDER_IDS": "Telegram",
			},
		},
		{
			name: "uppercase TELEGRAM in provider and trust list",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":             "TELEGRAM",
				"OAUTH_TELEGRAM_KIND":            "telegram",
				"OAUTH_TELEGRAM_CLIENT_ID":       "tg-id",
				"OAUTH_TRUST_EMAIL_PROVIDER_IDS": "TELEGRAM",
			},
		},
		{
			name: "telegram mixed with google in trust list",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":             "google,telegram",
				"OAUTH_GOOGLE_CLIENT_ID":         "g-id",
				"OAUTH_TELEGRAM_CLIENT_ID":       "tg-id",
				"OAUTH_TRUST_EMAIL_PROVIDER_IDS": "google, tElEgRaM",
			},
		},
		{
			name: "custom id with KIND=telegram in trust list",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":             "tg-main",
				"OAUTH_TG_MAIN_KIND":             "telegram",
				"OAUTH_TG_MAIN_CLIENT_ID":        "tg-id",
				"OAUTH_TRUST_EMAIL_PROVIDER_IDS": "tg-main",
			},
		},
		{
			name: "telegram in trust list without telegram provider",
			env: map[string]string{
				"OAUTH_PROVIDER_IDS":             "google",
				"OAUTH_GOOGLE_CLIENT_ID":         "g-id",
				"OAUTH_TRUST_EMAIL_PROVIDER_IDS": "telegram",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			_, err := loadConfig(envMap(env))
			if err == nil {
				t.Fatalf("expected error rejecting telegram in OAUTH_TRUST_EMAIL_PROVIDER_IDS")
			}
			if !strings.Contains(err.Error(), "OAUTH_TRUST_EMAIL_PROVIDER_IDS") || !strings.Contains(strings.ToLower(err.Error()), "telegram") {
				t.Fatalf("err = %v, want OAUTH_TRUST_EMAIL_PROVIDER_IDS + telegram error", err)
			}
		})
	}
}

func TestLoadConfigPolicyWithoutProviders(t *testing.T) {
	for _, key := range []string{"OAUTH_TRUST_EMAIL_PROVIDER_IDS", "OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS"} {
		env := validEnv()
		env[key] = "google"
		_, err := loadConfig(envMap(env))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("%s without OAUTH_PROVIDER_IDS: err = %v", key, err)
		}
	}
}

func TestLoadConfigPresetsAndFiveProviders(t *testing.T) {
	env := validEnv()
	env["BASE_URL"] = "https://auth.example.com/"
	env["OAUTH_PROVIDER_IDS"] = "google,github,keycloak,gitlab,yandex"
	env["OAUTH_TRUST_EMAIL_PROVIDER_IDS"] = "google, github, keycloak"
	env["OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS"] = "keycloak"

	env["OAUTH_GOOGLE_CLIENT_ID"] = "g-id"
	env["OAUTH_GOOGLE_CLIENT_SECRET"] = "g-sec"

	env["OAUTH_GITHUB_CLIENT_ID"] = "gh-id"
	env["OAUTH_GITHUB_CLIENT_SECRET"] = "gh-sec"

	// OIDC с ISSUER без AUTH_URL/TOKEN_URL (заполняются discovery в main.go).
	env["OAUTH_KEYCLOAK_ISSUER"] = "https://sso.corp.example/realms/main"
	env["OAUTH_KEYCLOAK_CLIENT_ID"] = "kc-id"
	env["OAUTH_KEYCLOAK_CLIENT_SECRET"] = "kc-sec"

	// Явный KIND=oidc с кастомными scopes.
	env["OAUTH_GITLAB_KIND"] = "oidc"
	env["OAUTH_GITLAB_ISSUER"] = "https://gitlab.example.com"
	env["OAUTH_GITLAB_CLIENT_ID"] = "gl-id"
	env["OAUTH_GITLAB_SCOPES"] = "openid,read_user,email"

	// Обычный OAuth2 с EMAILS_URL.
	env["OAUTH_YANDEX_CLIENT_ID"] = "ya-id"
	env["OAUTH_YANDEX_CLIENT_SECRET"] = "ya-sec"
	env["OAUTH_YANDEX_AUTH_URL"] = "https://oauth.yandex.ru/authorize"
	env["OAUTH_YANDEX_TOKEN_URL"] = "https://oauth.yandex.ru/token"
	env["OAUTH_YANDEX_USERINFO_URL"] = "https://login.yandex.ru/info"
	env["OAUTH_YANDEX_EMAILS_URL"] = "https://login.yandex.ru/emails"
	env["OAUTH_YANDEX_SCOPES"] = "login:email,login:info"

	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.OAuthProviders) != 5 {
		t.Fatalf("providers = %d, want 5", len(cfg.OAuthProviders))
	}

	gh := cfg.OAuthProviders[1]
	if gh.ID != "github" || gh.Kind != "github" || gh.OIDC {
		t.Fatalf("github = %+v", gh)
	}
	if gh.AuthURL != "https://github.com/login/oauth/authorize" ||
		gh.TokenURL != "https://github.com/login/oauth/access_token" ||
		gh.UserInfoURL != "https://api.github.com/user" ||
		gh.EmailsURL != "https://api.github.com/user/emails" {
		t.Fatalf("github urls = %+v", gh)
	}
	if !reflect.DeepEqual(gh.Scopes, []string{"read:user", "user:email"}) {
		t.Fatalf("github scopes = %v", gh.Scopes)
	}
	if !gh.TrustEmailForLinking || gh.SubjectAsSub {
		t.Fatalf("github policy = %+v", gh)
	}
	if gh.RedirectURL != "https://auth.example.com/oauth/github/callback" {
		t.Fatalf("github redirect = %q", gh.RedirectURL)
	}

	kc := cfg.OAuthProviders[2]
	if kc.Kind != "oidc" || !kc.OIDC || kc.AuthURL != "" || kc.TokenURL != "" {
		t.Fatalf("keycloak = %+v", kc)
	}
	if !kc.TrustEmailForLinking || !kc.SubjectAsSub {
		t.Fatalf("keycloak policy = %+v", kc)
	}

	gl := cfg.OAuthProviders[3]
	if gl.Kind != "oidc" || !gl.OIDC || !reflect.DeepEqual(gl.Scopes, []string{"openid", "read_user", "email"}) {
		t.Fatalf("gitlab = %+v", gl)
	}
	if gl.TrustEmailForLinking || gl.SubjectAsSub {
		t.Fatalf("gitlab policy = %+v", gl)
	}

	ya := cfg.OAuthProviders[4]
	if ya.Kind != "oauth2" || ya.OIDC || ya.EmailsURL != "https://login.yandex.ru/emails" {
		t.Fatalf("yandex = %+v", ya)
	}
}

func TestLoadConfigPresetKindOverride(t *testing.T) {
	env := validEnv()
	env["OAUTH_PROVIDER_IDS"] = "gh-ent"
	env["OAUTH_GH_ENT_KIND"] = "github"
	env["OAUTH_GH_ENT_CLIENT_ID"] = "ent-id"
	env["OAUTH_GH_ENT_AUTH_URL"] = "https://ghe.corp/login/oauth/authorize"
	env["OAUTH_GH_ENT_TOKEN_URL"] = "https://ghe.corp/login/oauth/access_token"
	env["OAUTH_GH_ENT_USERINFO_URL"] = "https://ghe.corp/api/v3/user"
	env["OAUTH_GH_ENT_EMAILS_URL"] = "https://ghe.corp/api/v3/user/emails"

	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	p := cfg.OAuthProviders[0]
	if p.Kind != "github" || p.OIDC || p.AuthURL != "https://ghe.corp/login/oauth/authorize" ||
		p.EmailsURL != "https://ghe.corp/api/v3/user/emails" {
		t.Fatalf("gh-ent = %+v", p)
	}
	if !reflect.DeepEqual(p.Scopes, []string{"read:user", "user:email"}) {
		t.Fatalf("gh-ent scopes = %v", p.Scopes)
	}
}

func TestLoadConfigHTTPIssuer(t *testing.T) {
	env := validEnv()
	env["ISSUER"] = "http://localhost:8080"
	env["BASE_URL"] = "http://localhost:8080"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("http issuer: %v", err)
	}
	if cfg.Issuer != "http://localhost:8080" {
		t.Fatalf("issuer = %q", cfg.Issuer)
	}
}

func TestLoadConfigArgonBounds(t *testing.T) {
	cases := []struct {
		name  string
		key   string
		val   string
		valid bool
	}{
		{"memory min", "ARGON_MEMORY_KIB", "1", true},
		{"memory max", "ARGON_MEMORY_KIB", "1048576", true},
		{"memory zero", "ARGON_MEMORY_KIB", "0", false},
		{"memory over", "ARGON_MEMORY_KIB", "1048577", false},
		{"iter min", "ARGON_ITERATIONS", "1", true},
		{"iter max", "ARGON_ITERATIONS", "64", true},
		{"iter zero", "ARGON_ITERATIONS", "0", false},
		{"iter over", "ARGON_ITERATIONS", "65", false},
		{"par min", "ARGON_PARALLELISM", "1", true},
		{"par max", "ARGON_PARALLELISM", "255", true},
		{"par zero", "ARGON_PARALLELISM", "0", false},
		{"par over", "ARGON_PARALLELISM", "256", false},
	}
	for _, tc := range cases {
		env := validEnv()
		env[tc.key] = tc.val
		_, err := loadConfig(envMap(env))
		if tc.valid && err != nil {
			t.Fatalf("%s: unexpected err: %v", tc.name, err)
		}
		if !tc.valid && (err == nil || !strings.Contains(err.Error(), tc.key)) {
			t.Fatalf("%s: err = %v, want %s error", tc.name, err, tc.key)
		}
	}
}

func TestLoadConfigOAuthAggregateErrors(t *testing.T) {
	env := validEnv()
	env["OAUTH_PROVIDER_IDS"] = "custom"
	env["OAUTH_CUSTOM_OIDC"] = "notabool"
	_, err := loadConfig(envMap(env))
	if err == nil {
		t.Fatalf("expected aggregated error")
	}
	for _, want := range []string{"OAUTH_CUSTOM_CLIENT_ID", "OAUTH_CUSTOM_AUTH_URL", "OAUTH_CUSTOM_TOKEN_URL", "OAUTH_CUSTOM_OIDC"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error missing %s: %v", want, err)
		}
	}
}

func TestResolveOIDCDiscoverySuccessAndPreserveExisting(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realms/main/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		hits++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 "http://" + r.Host + "/realms/main",
			"authorization_endpoint": "https://idp.example.com/auth",
			"token_endpoint":         "https://idp.example.com/token",
			"jwks_uri":               "https://idp.example.com/jwks",
			"userinfo_endpoint":      "https://idp.example.com/userinfo",
		})
	}))
	defer srv.Close()

	issuer := srv.URL + "/realms/main"
	cfg := Config{
		UpstreamTimeout: 2 * time.Second,
		OAuthProviders: []OAuthProviderConfig{
			{
				ID:          "keycloak",
				OIDC:        true,
				Issuer:      issuer,
				UserInfoURL: "https://override.example.com/userinfo", // уже задан — не перезаписывается
			},
			{
				ID:       "google-explicit",
				OIDC:     true,
				Issuer:   "https://accounts.google.com",
				AuthURL:  "https://accounts.google.com/o/oauth2/v2/auth",
				TokenURL: "https://oauth2.googleapis.com/token",
				JWKSURL:  "https://www.googleapis.com/oauth2/v3/certs",
			},
			{
				ID:       "github",
				OIDC:     false,
				AuthURL:  "https://github.com/login/oauth/authorize",
				TokenURL: "https://github.com/login/oauth/access_token",
			},
		},
	}

	if err := resolveOIDCDiscovery(context.Background(), &cfg); err != nil {
		t.Fatalf("resolveOIDCDiscovery: %v", err)
	}
	if hits != 1 {
		t.Fatalf("discovery hits = %d, want 1", hits)
	}
	kc := cfg.OAuthProviders[0]
	if kc.AuthURL != "https://idp.example.com/auth" ||
		kc.TokenURL != "https://idp.example.com/token" ||
		kc.JWKSURL != "https://idp.example.com/jwks" ||
		kc.UserInfoURL != "https://override.example.com/userinfo" {
		t.Fatalf("discovered keycloak = %+v", kc)
	}
}

func TestResolveOIDCDiscoveryTriggerMatrix(t *testing.T) {
	cases := []struct {
		name         string
		provider     func(srvURL string) OAuthProviderConfig
		wantHits     int
		wantErr      string
		wantAuth     string
		wantToken    string
		wantJWKS     string
		wantUserInfo string
	}{
		{
			name: "missing JWKSURL triggers discovery and preserves explicit auth/token",
			provider: func(srvURL string) OAuthProviderConfig {
				return OAuthProviderConfig{
					ID:       "oidc-no-jwks",
					OIDC:     true,
					Issuer:   srvURL,
					AuthURL:  "https://explicit.example.com/auth",
					TokenURL: "https://explicit.example.com/token",
				}
			},
			wantHits:     1,
			wantAuth:     "https://explicit.example.com/auth",
			wantToken:    "https://explicit.example.com/token",
			wantJWKS:     "https://discovered.example.com/jwks",
			wantUserInfo: "https://discovered.example.com/userinfo",
		},
		{
			name: "missing AuthURL triggers discovery and preserves token/jwks",
			provider: func(srvURL string) OAuthProviderConfig {
				return OAuthProviderConfig{
					ID:       "oidc-no-auth",
					OIDC:     true,
					Issuer:   srvURL,
					TokenURL: "https://explicit.example.com/token",
					JWKSURL:  "https://explicit.example.com/jwks",
				}
			},
			wantHits:     1,
			wantAuth:     "https://discovered.example.com/auth",
			wantToken:    "https://explicit.example.com/token",
			wantJWKS:     "https://explicit.example.com/jwks",
			wantUserInfo: "https://discovered.example.com/userinfo",
		},
		{
			name: "missing TokenURL triggers discovery and preserves auth/jwks",
			provider: func(srvURL string) OAuthProviderConfig {
				return OAuthProviderConfig{
					ID:      "oidc-no-token",
					OIDC:    true,
					Issuer:  srvURL,
					AuthURL: "https://explicit.example.com/auth",
					JWKSURL: "https://explicit.example.com/jwks",
				}
			},
			wantHits:     1,
			wantAuth:     "https://explicit.example.com/auth",
			wantToken:    "https://discovered.example.com/token",
			wantJWKS:     "https://explicit.example.com/jwks",
			wantUserInfo: "https://discovered.example.com/userinfo",
		},
		{
			name: "all three present skips discovery even without userinfo",
			provider: func(srvURL string) OAuthProviderConfig {
				return OAuthProviderConfig{
					ID:       "oidc-complete",
					OIDC:     true,
					Issuer:   srvURL,
					AuthURL:  "https://explicit.example.com/auth",
					TokenURL: "https://explicit.example.com/token",
					JWKSURL:  "https://explicit.example.com/jwks",
				}
			},
			wantHits:  0,
			wantAuth:  "https://explicit.example.com/auth",
			wantToken: "https://explicit.example.com/token",
			wantJWKS:  "https://explicit.example.com/jwks",
		},
		{
			name: "non-OIDC skips discovery",
			provider: func(srvURL string) OAuthProviderConfig {
				return OAuthProviderConfig{
					ID:       "plain-oauth2",
					OIDC:     false,
					Issuer:   srvURL,
					AuthURL:  "https://explicit.example.com/auth",
					TokenURL: "https://explicit.example.com/token",
				}
			},
			wantHits:  0,
			wantAuth:  "https://explicit.example.com/auth",
			wantToken: "https://explicit.example.com/token",
		},
		{
			name: "OIDC missing issuer returns error",
			provider: func(_ string) OAuthProviderConfig {
				return OAuthProviderConfig{
					ID:       "oidc-no-issuer",
					OIDC:     true,
					AuthURL:  "https://explicit.example.com/auth",
					TokenURL: "https://explicit.example.com/token",
				}
			},
			wantErr: "issuer is required",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hits int
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/openid-configuration" {
					http.NotFound(w, r)
					return
				}
				hits++
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"issuer":                 "http://" + r.Host,
					"authorization_endpoint": "https://discovered.example.com/auth",
					"token_endpoint":         "https://discovered.example.com/token",
					"jwks_uri":               "https://discovered.example.com/jwks",
					"userinfo_endpoint":      "https://discovered.example.com/userinfo",
				})
			}))
			defer srv.Close()

			cfg := Config{
				UpstreamTimeout: 2 * time.Second,
				OAuthProviders:  []OAuthProviderConfig{tc.provider(srv.URL)},
			}
			err := resolveOIDCDiscovery(context.Background(), &cfg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveOIDCDiscovery: %v", err)
			}
			if hits != tc.wantHits {
				t.Fatalf("discovery hits = %d, want %d", hits, tc.wantHits)
			}
			got := cfg.OAuthProviders[0]
			if got.AuthURL != tc.wantAuth || got.TokenURL != tc.wantToken ||
				got.JWKSURL != tc.wantJWKS || got.UserInfoURL != tc.wantUserInfo {
				t.Fatalf("provider = %+v", got)
			}
		})
	}
}

func TestResolveOIDCDiscoveryErrors(t *testing.T) {
	cases := []struct {
		name    string
		timeout time.Duration
		handler func(srvURL string) http.HandlerFunc
		want    string
	}{
		{
			name:    "issuer mismatch",
			timeout: 2 * time.Second,
			handler: func(_ string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":                 "https://evil.example.com",
						"authorization_endpoint": "https://idp.example.com/auth",
						"token_endpoint":         "https://idp.example.com/token",
					})
				}
			},
			want: "issuer mismatch",
		},
		{
			name:    "invalid authorization_endpoint",
			timeout: 2 * time.Second,
			handler: func(srvURL string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":                 srvURL,
						"authorization_endpoint": "javascript:alert(1)",
						"token_endpoint":         "https://idp.example.com/token",
					})
				}
			},
			want: "authorization_endpoint",
		},
		{
			name:    "invalid jwks_uri",
			timeout: 2 * time.Second,
			handler: func(srvURL string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":                 srvURL,
						"authorization_endpoint": "https://idp.example.com/auth",
						"token_endpoint":         "https://idp.example.com/token",
						"jwks_uri":               "/relative/jwks",
					})
				}
			},
			want: "jwks_uri",
		},
		{
			name:    "non-200 status",
			timeout: 2 * time.Second,
			handler: func(_ string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					http.Error(w, "unavailable", http.StatusBadGateway)
				}
			},
			want: "status 502",
		},
		{
			name:    "oversized response",
			timeout: 2 * time.Second,
			handler: func(srvURL string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					_, _ = w.Write([]byte(`{"issuer":"` + srvURL + `","padding":"` + strings.Repeat("a", 260<<10) + `"}`))
				}
			},
			want: "discovery decode",
		},
		{
			name:    "timeout",
			timeout: 50 * time.Millisecond,
			handler: func(_ string) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					select {
					case <-r.Context().Done():
					case <-time.After(500 * time.Millisecond):
					}
				}
			},
			want: "discovery request",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srvURL string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tc.handler(srvURL)(w, r)
			}))
			srvURL = srv.URL
			defer srv.Close()

			cfg := Config{
				UpstreamTimeout: tc.timeout,
				OAuthProviders: []OAuthProviderConfig{
					{ID: "kc", OIDC: true, Issuer: srv.URL},
				},
			}
			err := resolveOIDCDiscovery(context.Background(), &cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoadConfigAppleSignIn(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "AuthKey_TEST.p8")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	env := validEnv()
	env["OAUTH_PROVIDER_IDS"] = "apple"
	env["OAUTH_APPLE_CLIENT_ID"] = "net.dieza.goauth"
	env["OAUTH_APPLE_TEAM_ID"] = "3849YNV3QZ"
	env["OAUTH_APPLE_KEY_ID"] = "HHKPXJRYFT"
	env["OAUTH_APPLE_PRIVATE_KEY_FILE"] = keyPath
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.OAuthProviders) != 1 {
		t.Fatalf("providers = %d, want 1", len(cfg.OAuthProviders))
	}
	p := cfg.OAuthProviders[0]
	if p.Kind != "apple" || p.Issuer != "https://appleid.apple.com" || !p.OIDC {
		t.Fatalf("apple preset = %+v", p)
	}
	if p.AuthURL != "https://appleid.apple.com/auth/authorize" || p.TokenURL != "https://appleid.apple.com/auth/token" || p.JWKSURL != "https://appleid.apple.com/auth/keys" {
		t.Fatalf("apple endpoints = %q %q %q", p.AuthURL, p.TokenURL, p.JWKSURL)
	}
	if !reflect.DeepEqual(p.Scopes, []string{"name", "email"}) {
		t.Fatalf("apple scopes = %v", p.Scopes)
	}
	if p.AppleTeamID != "3849YNV3QZ" || p.AppleKeyID != "HHKPXJRYFT" || p.ApplePrivateKey == nil {
		t.Fatalf("apple key fields = %+v", p)
	}
	if p.RedirectURL != "https://auth.example.com/oauth/apple/callback" {
		t.Fatalf("redirect = %q", p.RedirectURL)
	}

	// Без TEAM_ID/KEY_ID/KEY_FILE — fail-fast.
	env2 := validEnv()
	env2["OAUTH_PROVIDER_IDS"] = "apple"
	env2["OAUTH_APPLE_CLIENT_ID"] = "net.dieza.goauth"
	if _, err := loadConfig(envMap(env2)); err == nil || !strings.Contains(err.Error(), "OAUTH_APPLE_") {
		t.Fatalf("missing apple key env must fail, err = %v", err)
	}
}
