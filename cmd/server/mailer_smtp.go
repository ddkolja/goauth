// SMTP-реализация broker.Mailer (MAILER=smtp): STARTTLS по умолчанию или
// SMTPS (implicit TLS), TLS >= 1.2 с проверкой имени хоста, таймауты по ctx,
// защита от CR/LF header injection; токены и пароли в логи не попадают.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/mastererik/goauth/broker"
)

const defaultSMTPTimeout = 10 * time.Second

type smtpMailer struct {
	host       string
	port       int
	user       string
	pass       string
	from       mail.Address
	tlsMode    string
	timeout    time.Duration
	tlsConfig  *tls.Config // nil в продакшене; переопределяется в тестах для RootCAs
	randReader io.Reader   // nil в продакшене; переопределяется в тестах для ошибок rand.Read
}

var _ broker.Mailer = (*smtpMailer)(nil)

func newSMTPMailer(cfg MailerConfig, timeout time.Duration) (*smtpMailer, error) {
	if cfg.Host == "" || hasHeaderControl(cfg.Host) {
		return nil, errors.New("smtp: invalid host")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("smtp: invalid port %d", cfg.Port)
	}
	if hasHeaderControl(cfg.From) {
		return nil, errors.New("smtp: invalid from header")
	}
	fromAddr, err := mail.ParseAddress(cfg.From)
	if err != nil || fromAddr.Address == "" {
		return nil, fmt.Errorf("smtp: invalid from address: %w", err)
	}
	if (cfg.User == "") != (cfg.Pass == "") {
		return nil, errors.New("smtp: user and pass must both be set or empty")
	}
	if hasHeaderControl(cfg.User) || hasHeaderControl(cfg.Pass) {
		return nil, errors.New("smtp: invalid credentials")
	}
	mode := cfg.TLSMode
	if mode == "" {
		mode = "starttls"
	}
	if mode != "starttls" && mode != "smtps" {
		return nil, fmt.Errorf("smtp: unsupported tls mode %q", mode)
	}
	if timeout <= 0 {
		timeout = defaultSMTPTimeout
	}
	return &smtpMailer{
		host:    cfg.Host,
		port:    cfg.Port,
		user:    cfg.User,
		pass:    cfg.Pass,
		from:    *fromAddr,
		tlsMode: mode,
		timeout: timeout,
	}, nil
}

func hasHeaderControl(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func (m *smtpMailer) SendEmailConfirmation(ctx context.Context, to, actionURL string) error {
	if hasHeaderControl(actionURL) {
		return errors.New("smtp: invalid action URL")
	}
	body := "Confirm your email address by opening the link below:\r\n\r\n" + actionURL + "\r\n"
	return m.send(ctx, to, "Confirm your email", body)
}

func (m *smtpMailer) SendPasswordReset(ctx context.Context, to, actionURL string) error {
	if hasHeaderControl(actionURL) {
		return errors.New("smtp: invalid action URL")
	}
	body := "Reset your password by opening the link below:\r\n\r\n" + actionURL + "\r\n"
	return m.send(ctx, to, "Reset your password", body)
}

func (m *smtpMailer) tlsConfigForHost() *tls.Config {
	if m.tlsConfig == nil {
		return &tls.Config{
			ServerName: m.host,
			MinVersion: tls.VersionTLS12,
		}
	}
	cfg := m.tlsConfig.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = m.host
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	return cfg
}

func (m *smtpMailer) generateMessageID() (string, error) {
	at := strings.LastIndexByte(m.from.Address, '@')
	if at < 0 || at == len(m.from.Address)-1 {
		return "", errors.New("smtp: invalid from domain")
	}
	domain := m.from.Address[at+1:]
	if hasHeaderControl(domain) || strings.ContainsAny(domain, " \t<>") {
		return "", errors.New("smtp: invalid from domain")
	}
	var b [16]byte
	if m.randReader != nil {
		if _, err := io.ReadFull(m.randReader, b[:]); err != nil {
			return "", fmt.Errorf("smtp: message-id entropy: %w", err)
		}
	} else if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("smtp: message-id entropy: %w", err)
	}
	msgID := "<" + hex.EncodeToString(b[:]) + "@" + domain + ">"
	if hasHeaderControl(msgID) {
		return "", errors.New("smtp: CR/LF not allowed in headers")
	}
	return msgID, nil
}

func (m *smtpMailer) send(ctx context.Context, to, subject, body string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	if hasHeaderControl(to) || hasHeaderControl(subject) || hasHeaderControl(m.from.String()) {
		return errors.New("smtp: CR/LF not allowed in headers")
	}
	toAddr, err := mail.ParseAddress(strings.TrimSpace(to))
	if err != nil || toAddr.Address == "" || hasHeaderControl(toAddr.Address) {
		return errors.New("smtp: invalid recipient address")
	}
	messageID, err := m.generateMessageID()
	if err != nil {
		return err
	}

	sendCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		sendCtx, cancel = context.WithTimeout(ctx, m.timeout)
		defer cancel()
	}

	addr := net.JoinHostPort(m.host, strconv.Itoa(m.port))
	tlsCfg := m.tlsConfigForHost()

	var dialer net.Dialer
	var conn net.Conn
	if m.tlsMode == "smtps" {
		tlsDialer := &tls.Dialer{NetDialer: &dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(sendCtx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(sendCtx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial: %w", err)
	}
	if deadline, ok := sendCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(sendCtx, func() {
		// Прерываем блокирующее чтение/запись при отмене контекста.
		_ = conn.SetDeadline(time.Now())
	})
	defer stop()

	client, err := smtp.NewClient(conn, m.host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp handshake: %w", err)
	}
	defer func() { _ = client.Close() }()

	if m.tlsMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("smtp: server does not support STARTTLS")
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if m.user != "" {
		auth := smtp.PlainAuth("", m.user, m.pass, m.host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	if err := client.Mail(m.from.Address); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}
	if err := client.Rcpt(toAddr.Address); err != nil {
		return fmt.Errorf("smtp rcpt to: %w", err)
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}

	dateHeader := time.Now().UTC().Format(time.RFC1123Z)
	if hasHeaderControl(dateHeader) {
		return errors.New("smtp: CR/LF not allowed in headers")
	}
	fromHeader := m.from.Address
	if m.from.Name != "" {
		fromHeader = m.from.String()
	}
	msg := "From: " + fromHeader + "\r\n" +
		"To: " + toAddr.Address + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"Date: " + dateHeader + "\r\n" +
		"Message-ID: " + messageID + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"\r\n" +
		body

	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp finish data: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("smtp quit: %w", err)
	}
	return nil
}
