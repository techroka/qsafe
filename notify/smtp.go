// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package notify

// SMTP channel: one plain-text e-mail per event to the configured
// recipients. STARTTLS (or implicit TLS) is required unless the relay is a
// loopback address; credentials are only sent over TLS or to loopback
// (net/smtp PlainAuth enforces this too).

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

type smtpSender struct {
	cfg     SMTPConfig
	timeout time.Duration
	tls     *tls.Config
	now     func() time.Time
	// loopback decides whether plaintext is acceptable (a seam for tests).
	loopback func(host string) bool
}

func newSMTP(sc SMTPConfig, cfg Config) *smtpSender {
	host, _, _ := net.SplitHostPort(sc.Addr)
	return &smtpSender{cfg: sc, timeout: cfg.Timeout, now: time.Now, loopback: IsLoopbackHost,
		tls: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs}}
}

func (s *smtpSender) Name() string { return "smtp " + s.cfg.Addr }

func (s *smtpSender) Send(ctx context.Context, p Payload) error {
	host, _, err := net.SplitHostPort(s.cfg.Addr)
	if err != nil {
		return &permanentError{err}
	}
	loopback := s.loopback(host)
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(s.timeout)
	}
	var conn net.Conn
	if s.cfg.TLS == SMTPTLS {
		d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: s.timeout}, Config: s.tls}
		conn, err = d.DialContext(ctx, "tcp", s.cfg.Addr)
	} else {
		d := &net.Dialer{Timeout: s.timeout}
		conn, err = d.DialContext(ctx, "tcp", s.cfg.Addr)
	}
	if err != nil {
		return fmt.Errorf("connect %s: %w", s.cfg.Addr, err)
	}
	_ = conn.SetDeadline(deadline)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp %s: %w", s.cfg.Addr, err)
	}
	defer c.Close()
	if err := c.Hello("qsafe.localhost"); err != nil {
		return fmt.Errorf("smtp EHLO: %w", err)
	}
	if s.cfg.TLS == SMTPStartTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(s.tls); err != nil {
				return fmt.Errorf("smtp STARTTLS: %w", err)
			}
		} else if !loopback {
			return &permanentError{fmt.Errorf("smtp %s does not offer STARTTLS; refusing to send in plaintext (set %s=tls for SMTPS)", s.cfg.Addr, EnvSMTPTLS)}
		}
	}
	if s.cfg.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, host)); err != nil {
			return &permanentError{fmt.Errorf("smtp AUTH: %w", err)}
		}
	}
	from, err := mail.ParseAddress(s.cfg.From)
	if err != nil {
		return &permanentError{err}
	}
	if err := c.Mail(from.Address); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	for _, to := range s.cfg.To {
		if err := c.Rcpt(to); err != nil {
			return &permanentError{fmt.Errorf("smtp RCPT TO %s: %w", to, err)}
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	if _, err := w.Write(s.message(p, from)); err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	_ = c.Quit() // the message was accepted; a failed QUIT does not matter
	return nil
}

// message is the RFC 5322 message with CRLF line endings.
func (s *smtpSender) message(p Payload, from *mail.Address) []byte {
	var b strings.Builder
	hdr := func(k, v string) { b.WriteString(k + ": " + clean(v) + "\r\n") }
	hdr("From", from.String())
	hdr("To", strings.Join(s.cfg.To, ", "))
	hdr("Subject", mime(subject(p)))
	hdr("Date", s.now().Format(time.RFC1123Z))
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", "text/plain; charset=utf-8")
	hdr("Content-Transfer-Encoding", "8bit")
	hdr("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	b.WriteString(strings.ReplaceAll(textBody(p), "\n", "\r\n"))
	return []byte(b.String())
}

// mime encodes a non-ASCII header value (RFC 2047).
func mime(s string) string {
	for _, r := range s {
		if r > 0x7e {
			return "=?utf-8?q?" + qEncode(s) + "?="
		}
	}
	return s
}

func qEncode(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c == ' ':
			b.WriteByte('_')
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "=%02X", c)
		}
	}
	return b.String()
}
