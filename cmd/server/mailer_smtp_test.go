// Тесты smtpMailer: STARTTLS/SMTPS с реальным TLS >= 1.2 и AUTH PLAIN,
// отказ при CR/LF header injection, отмена/таймаут по ctx и ошибки TLS.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/mail"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func testSMTPTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS12,
	}
	return srvTLS, pool
}

type mockSMTPServer struct {
	addr         string
	pool         *x509.CertPool
	allowTLS     bool
	requireAuth  bool
	wantAuthUser string
	wantAuthPass string

	mu   sync.Mutex
	msgs []capturedSMTPMsg
}

type capturedSMTPMsg struct {
	mailFrom string
	rcptTo   string
	data     string
	usedTLS  bool
	authed   bool
}

func startMockSMTP(t *testing.T, implicitTLS, advertiseStartTLS, requireAuth bool, user, pass string) *mockSMTPServer {
	t.Helper()
	srvTLS, pool := testSMTPTLS(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if implicitTLS {
		ln = tls.NewListener(ln, srvTLS)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := &mockSMTPServer{
		addr:         ln.Addr().String(),
		pool:         pool,
		allowTLS:     advertiseStartTLS,
		requireAuth:  requireAuth,
		wantAuthUser: user,
		wantAuthPass: pass,
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.serveConn(conn, srvTLS, implicitTLS)
		}
	}()
	return srv
}

func (s *mockSMTPServer) serveConn(conn net.Conn, srvTLS *tls.Config, alreadyTLS bool) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) bool {
		if _, err := rw.WriteString(line + "\r\n"); err != nil {
			return false
		}
		return rw.Flush() == nil
	}
	if !writeLine("220 localhost ESMTP mock") {
		return
	}

	var cur capturedSMTPMsg
	cur.usedTLS = alreadyTLS

	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO ") || upper == "EHLO":
			writeLine("250-localhost")
			if s.allowTLS && !cur.usedTLS {
				writeLine("250-STARTTLS")
			}
			if cur.usedTLS {
				writeLine("250-AUTH PLAIN")
			}
			writeLine("250 OK")
		case upper == "STARTTLS":
			if !s.allowTLS || cur.usedTLS {
				writeLine("502 unavailable")
				continue
			}
			if !writeLine("220 Ready to start TLS") {
				return
			}
			tlsConn := tls.Server(conn, srvTLS)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			rw = bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
			cur.usedTLS = true
		case strings.HasPrefix(upper, "AUTH PLAIN "):
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN "):]))
			if err != nil {
				writeLine("535 bad auth")
				continue
			}
			parts := bytes.Split(raw, []byte{0})
			if len(parts) != 3 || string(parts[1]) != s.wantAuthUser || string(parts[2]) != s.wantAuthPass {
				writeLine("535 auth failed")
				continue
			}
			cur.authed = true
			writeLine("235 Authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			if s.requireAuth && !cur.authed {
				writeLine("530 auth required")
				continue
			}
			cur.mailFrom = strings.TrimSpace(line[len("MAIL FROM:"):])
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			cur.rcptTo = strings.TrimSpace(line[len("RCPT TO:"):])
			writeLine("250 OK")
		case upper == "DATA":
			if !writeLine("354 End data with <CR><LF>.<CR><LF>") {
				return
			}
			tp := textproto.NewReader(rw.Reader)
			dataBytes, err := tp.ReadDotBytes()
			if err != nil {
				return
			}
			cur.data = string(dataBytes)
			s.mu.Lock()
			s.msgs = append(s.msgs, cur)
			s.mu.Unlock()
			writeLine("250 Queued")
		case upper == "QUIT":
			writeLine("221 Bye")
			return
		default:
			writeLine("502 unknown")
		}
	}
}

func splitHostPortInt(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split addr %q: %v", addr, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("port %q: %v", pStr, err)
	}
	return h, p
}

var smtpMsgIDPattern = regexp.MustCompile(`^<[0-9a-f]{32}@example\.com>$`)

func assertValidSMTPHeaders(t *testing.T, data, secretToken string) string {
	t.Helper()
	parsed, err := mail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v\nDATA:\n%s", err, data)
	}
	dateVal := parsed.Header.Get("Date")
	if dateVal == "" {
		t.Fatalf("missing Date header in DATA:\n%s", data)
	}
	parsedDate, err := time.Parse(time.RFC1123Z, dateVal)
	if err != nil {
		t.Fatalf("Date header %q is not valid RFC1123Z: %v", dateVal, err)
	}
	if !strings.HasSuffix(dateVal, " +0000") {
		t.Fatalf("Date header %q must be UTC (+0000)", dateVal)
	}
	if _, err := parsed.Header.Date(); err != nil {
		t.Fatalf("Header.Date parse %q: %v", dateVal, err)
	}
	if diff := time.Since(parsedDate); diff < -2*time.Minute || diff > 2*time.Minute {
		t.Fatalf("Date header %q too far from now (%v)", dateVal, diff)
	}
	msgID := parsed.Header.Get("Message-ID")
	if !smtpMsgIDPattern.MatchString(msgID) {
		t.Fatalf("Message-ID %q does not match RFC 5322 <32-hex@example.com>", msgID)
	}
	for name, vals := range parsed.Header {
		for _, v := range vals {
			if secretToken != "" && strings.Contains(v, secretToken) {
				t.Fatalf("header %s leaked token: %q", name, v)
			}
		}
	}
	return msgID
}

func TestSMTPMailerSTARTTLSAndSMTPS(t *testing.T) {
	seenMsgIDs := map[string]bool{}
	cases := []struct {
		name        string
		tlsMode     string
		implicitTLS bool
		user        string
		pass        string
		reset       bool
	}{
		{
			name:        "starttls with auth confirmation",
			tlsMode:     "starttls",
			implicitTLS: false,
			user:        "smtp-u",
			pass:        "smtp-p",
		},
		{
			name:        "starttls without auth password reset",
			tlsMode:     "starttls",
			implicitTLS: false,
			reset:       true,
		},
		{
			name:        "smtps implicit TLS with auth confirmation",
			tlsMode:     "smtps",
			implicitTLS: true,
			user:        "smtp-u",
			pass:        "smtp-p",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startMockSMTP(t, tc.implicitTLS, !tc.implicitTLS, tc.user != "", tc.user, tc.pass)
			host, port := splitHostPortInt(t, srv.addr)

			m, err := newSMTPMailer(MailerConfig{
				Kind:    "smtp",
				Host:    host,
				Port:    port,
				User:    tc.user,
				Pass:    tc.pass,
				From:    "GoAuth <noreply@example.com>",
				TLSMode: tc.tlsMode,
			}, 5*time.Second)
			if err != nil {
				t.Fatalf("newSMTPMailer: %v", err)
			}
			m.tlsConfig = &tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
				RootCAs:    srv.pool,
			}

			actionURL := "https://auth.example.com/confirm-email?token=secret-tok-123"
			secretToken := "secret-tok-123"
			if tc.reset {
				actionURL = "https://auth.example.com/reset-password?token=secret-rst-456"
				secretToken = "secret-rst-456"
				err = m.SendPasswordReset(context.Background(), "user@example.com", actionURL)
			} else {
				err = m.SendEmailConfirmation(context.Background(), "user@example.com", actionURL)
			}
			if err != nil {
				t.Fatalf("send: %v", err)
			}

			srv.mu.Lock()
			defer srv.mu.Unlock()
			if len(srv.msgs) != 1 {
				t.Fatalf("captured messages = %d, want 1", len(srv.msgs))
			}
			got := srv.msgs[0]
			if !got.usedTLS {
				t.Fatal("expected TLS session")
			}
			if (tc.user != "") != got.authed {
				t.Fatalf("authed = %v, want %v", got.authed, tc.user != "")
			}
			if got.mailFrom != "<noreply@example.com>" || got.rcptTo != "<user@example.com>" {
				t.Fatalf("envelope = %q -> %q", got.mailFrom, got.rcptTo)
			}
			wantSubject := "Subject: Confirm your email\n"
			if tc.reset {
				wantSubject = "Subject: Reset your password\n"
			}
			if !strings.Contains(got.data, "From: \"GoAuth\" <noreply@example.com>\n") ||
				!strings.Contains(got.data, "To: user@example.com\n") ||
				!strings.Contains(got.data, wantSubject) ||
				!strings.Contains(got.data, actionURL) {
				t.Fatalf("unexpected DATA:\n%s", got.data)
			}
			msgID := assertValidSMTPHeaders(t, got.data, secretToken)
			if seenMsgIDs[msgID] {
				t.Fatalf("duplicate Message-ID %q across emails", msgID)
			}
			seenMsgIDs[msgID] = true
		})
	}
}

type failingEntropyReader struct{}

func (failingEntropyReader) Read([]byte) (int, error) {
	return 0, errors.New("entropy unavailable")
}

func TestSMTPMailerUniqueMessageIDAndEntropyError(t *testing.T) {
	t.Run("consecutive emails have unique Message-ID and valid Date", func(t *testing.T) {
		srv := startMockSMTP(t, false, true, false, "", "")
		host, port := splitHostPortInt(t, srv.addr)
		m, err := newSMTPMailer(MailerConfig{
			Kind:    "smtp",
			Host:    host,
			Port:    port,
			From:    "noreply@example.com",
			TLSMode: "starttls",
		}, 5*time.Second)
		if err != nil {
			t.Fatalf("newSMTPMailer: %v", err)
		}
		m.tlsConfig = &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
			RootCAs:    srv.pool,
		}

		const tok1, tok2 = "confirm-secret-1", "reset-secret-2"
		if err := m.SendEmailConfirmation(context.Background(), "user@example.com", "https://auth.example.com/confirm-email?token="+tok1); err != nil {
			t.Fatalf("send 1: %v", err)
		}
		if err := m.SendPasswordReset(context.Background(), "user@example.com", "https://auth.example.com/reset-password?token="+tok2); err != nil {
			t.Fatalf("send 2: %v", err)
		}

		srv.mu.Lock()
		defer srv.mu.Unlock()
		if len(srv.msgs) != 2 {
			t.Fatalf("captured messages = %d, want 2", len(srv.msgs))
		}
		id1 := assertValidSMTPHeaders(t, srv.msgs[0].data, tok1)
		id2 := assertValidSMTPHeaders(t, srv.msgs[1].data, tok2)
		if id1 == id2 {
			t.Fatalf("expected unique Message-ID headers, both were %q", id1)
		}
	})

	t.Run("entropy read error fails send without leaking token", func(t *testing.T) {
		m, err := newSMTPMailer(MailerConfig{
			Kind:    "smtp",
			Host:    "127.0.0.1",
			Port:    587,
			From:    "noreply@example.com",
			TLSMode: "starttls",
		}, time.Second)
		if err != nil {
			t.Fatalf("newSMTPMailer: %v", err)
		}
		m.randReader = failingEntropyReader{}

		const tok = "secret-entropy-tok"
		err = m.SendEmailConfirmation(context.Background(), "user@example.com", "https://auth.example.com/confirm-email?token="+tok)
		if err == nil {
			t.Fatal("expected error when entropy read fails")
		}
		if strings.Contains(err.Error(), tok) {
			t.Fatalf("error leaked action token: %v", err)
		}
	})
}

func TestSMTPMailerHeaderInjectionRejected(t *testing.T) {
	m, err := newSMTPMailer(MailerConfig{
		Kind:    "smtp",
		Host:    "127.0.0.1",
		Port:    587,
		From:    "noreply@example.com",
		TLSMode: "starttls",
	}, time.Second)
	if err != nil {
		t.Fatalf("newSMTPMailer: %v", err)
	}

	cases := []struct {
		name      string
		to        string
		actionURL string
		subject   string
	}{
		{
			name:      "CR in recipient",
			to:        "user@example.com\rBcc: evil@example.com",
			actionURL: "https://auth.example.com/confirm-email?token=abc",
		},
		{
			name:      "CRLF in recipient",
			to:        "user@example.com\r\nBcc: evil@example.com",
			actionURL: "https://auth.example.com/confirm-email?token=abc",
		},
		{
			name:      "LF in recipient display name",
			to:        "User\nBcc: evil@example.com <user@example.com>",
			actionURL: "https://auth.example.com/confirm-email?token=abc",
		},
		{
			name:      "multiple recipients",
			to:        "user@example.com, evil@example.com",
			actionURL: "https://auth.example.com/confirm-email?token=abc",
		},
		{
			name:      "CRLF in actionURL",
			to:        "user@example.com",
			actionURL: "https://auth.example.com/confirm-email?token=abc\r\nX-Inject: 1",
		},
		{
			name:      "CRLF in subject",
			to:        "user@example.com",
			actionURL: "https://auth.example.com/confirm-email?token=abc",
			subject:   "Confirm\r\nBcc: evil@example.com",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sendErr error
			if tc.subject != "" {
				sendErr = m.send(context.Background(), tc.to, tc.subject, "body")
			} else {
				sendErr = m.SendEmailConfirmation(context.Background(), tc.to, tc.actionURL)
			}
			if sendErr == nil {
				t.Fatal("expected header injection rejection")
			}
		})
	}
}

func TestSMTPMailerContextTimeoutAndErrors(t *testing.T) {
	t.Run("stalled server hits ctx timeout", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = ln.Close() }()

		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				accepted <- c
			}
		}()

		host, port := splitHostPortInt(t, ln.Addr().String())
		m, err := newSMTPMailer(MailerConfig{
			Kind: "smtp", Host: host, Port: port, From: "noreply@example.com", TLSMode: "starttls",
		}, time.Second)
		if err != nil {
			t.Fatalf("newSMTPMailer: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()

		start := time.Now()
		err = m.SendPasswordReset(ctx, "user@example.com", "https://auth.example.com/reset-password?token=tok-secret")
		if err == nil {
			t.Fatal("expected timeout error")
		}
		if strings.Contains(err.Error(), "tok-secret") {
			t.Fatalf("error leaked action token: %v", err)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("timeout took too long: %s", time.Since(start))
		}
		select {
		case c := <-accepted:
			_ = c.Close()
		default:
		}
	})

	t.Run("server without STARTTLS rejected", func(t *testing.T) {
		srv := startMockSMTP(t, false, false, false, "", "")
		host, port := splitHostPortInt(t, srv.addr)
		m, err := newSMTPMailer(MailerConfig{
			Kind: "smtp", Host: host, Port: port, From: "noreply@example.com", TLSMode: "starttls",
		}, time.Second)
		if err != nil {
			t.Fatalf("newSMTPMailer: %v", err)
		}
		if err := m.SendEmailConfirmation(context.Background(), "user@example.com", "https://auth.example.com/confirm-email?token=abc"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
			t.Fatalf("err = %v, want STARTTLS error", err)
		}
	})

	t.Run("untrusted TLS certificate rejected", func(t *testing.T) {
		srv := startMockSMTP(t, true, false, false, "", "")
		host, port := splitHostPortInt(t, srv.addr)
		m, err := newSMTPMailer(MailerConfig{
			Kind: "smtp", Host: host, Port: port, From: "noreply@example.com", TLSMode: "smtps",
		}, time.Second)
		if err != nil {
			t.Fatalf("newSMTPMailer: %v", err)
		}
		// m.tlsConfig nil => системные CA не доверяют тестовому self-signed cert.
		if err := m.SendEmailConfirmation(context.Background(), "user@example.com", "https://auth.example.com/confirm-email?token=abc"); err == nil {
			t.Fatal("expected TLS certificate verification error")
		}
	})

	t.Run("already canceled context", func(t *testing.T) {
		m, err := newSMTPMailer(MailerConfig{
			Kind: "smtp", Host: "127.0.0.1", Port: 587, From: "noreply@example.com", TLSMode: "starttls",
		}, time.Second)
		if err != nil {
			t.Fatalf("newSMTPMailer: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := m.SendEmailConfirmation(ctx, "user@example.com", "https://auth.example.com/confirm-email?token=abc"); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}
