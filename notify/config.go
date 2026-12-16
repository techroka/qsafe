// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package notify

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Environment variables. Notifications are off unless EnvEnabled is true;
// nothing is sent anywhere that is not listed here.
const (
	EnvEnabled         = "QSAFE_NOTIFY_ENABLED"
	EnvMinRisk         = "QSAFE_NOTIFY_MIN_RISK"
	EnvTopN            = "QSAFE_NOTIFY_TOP_N"
	EnvTimeout         = "QSAFE_NOTIFY_TIMEOUT"
	EnvCACert          = "QSAFE_NOTIFY_CACERT"
	EnvWebhookURLs     = "QSAFE_NOTIFY_WEBHOOK_URLS"
	EnvWebhookURLsFile = "QSAFE_NOTIFY_WEBHOOK_URLS_FILE"
	EnvWebhookSecret   = "QSAFE_NOTIFY_WEBHOOK_SECRET"
	EnvWebhookSecretF  = "QSAFE_NOTIFY_WEBHOOK_SECRET_FILE"
	EnvSMTPAddr        = "QSAFE_NOTIFY_SMTP_ADDR"
	EnvSMTPFrom        = "QSAFE_NOTIFY_SMTP_FROM"
	EnvSMTPTo          = "QSAFE_NOTIFY_SMTP_TO"
	EnvSMTPUsername    = "QSAFE_NOTIFY_SMTP_USERNAME"
	EnvSMTPPassword    = "QSAFE_NOTIFY_SMTP_PASSWORD"
	EnvSMTPPasswordF   = "QSAFE_NOTIFY_SMTP_PASSWORD_FILE"
	EnvSMTPTLS         = "QSAFE_NOTIFY_SMTP_TLS"
)

// SMTP transport security modes.
const (
	SMTPStartTLS = "starttls" // default: STARTTLS required (except to a loopback relay)
	SMTPTLS      = "tls"      // implicit TLS (SMTPS, usually port 465)
	SMTPNone     = "none"     // plain SMTP, loopback relay only
)

// Defaults.
const (
	DefaultMinRisk = "quantum-vulnerable"
	DefaultTopN    = 10
	DefaultTimeout = 10 * time.Second
	maxTopN        = 50
)

// riskRank orders quantum-risk classes, worst first (same order as the
// dashboard and store.ListAssets).
var riskRank = map[string]int{
	"quantum-vulnerable": 5,
	"quantum-weakened":   4,
	"unknown":            3,
	"pqc-hybrid":         2,
	"quantum-resistant":  1,
	"pqc":                0,
}

// AtOrAbove reports whether risk is at least as severe as min.
func AtOrAbove(risk, min string) bool {
	r, ok := riskRank[risk]
	if !ok {
		r = riskRank["unknown"]
	}
	return r >= riskRank[min]
}

// Config is the notification configuration. The zero value is disabled.
type Config struct {
	Enabled  bool
	MinRisk  string
	TopN     int
	Timeout  time.Duration
	RootCAs  *x509.CertPool // nil: system roots
	Webhooks []*url.URL
	// WebhookSecret, when set, signs each webhook body:
	// X-QSafe-Signature: sha256=<hex HMAC-SHA256(secret, body)>.
	WebhookSecret string
	SMTP          *SMTPConfig
}

// SMTPConfig is the e-mail channel.
type SMTPConfig struct {
	Addr     string // host:port
	From     string
	To       []string
	Username string
	Password string
	TLS      string // SMTPStartTLS (default), SMTPTLS or SMTPNone
}

// IsLoopbackHost reports whether host is "localhost" or a loopback IP.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// CheckWebhookURL requires https, or plain http to a loopback address.
func CheckWebhookURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid webhook URL %s", Redact(raw))
	}
	if u.User != nil {
		return nil, fmt.Errorf("webhook URL %s must not contain user:password@ (use %s to sign requests)", Redact(raw), EnvWebhookSecret)
	}
	switch u.Scheme {
	case "https":
		return u, nil
	case "http":
		if IsLoopbackHost(u.Hostname()) {
			return u, nil
		}
		return nil, fmt.Errorf("refusing plain http webhook %s: use https (http is allowed only for loopback)", Redact(raw))
	}
	return nil, fmt.Errorf("webhook URL %s: scheme must be https", Redact(raw))
}

// Redact shows only scheme and host of a URL: paths and queries of webhook
// URLs often carry tokens, so they never reach logs or errors.
func Redact(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "<invalid URL>"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

func readSecret(getenv func(string) string, env, fileEnv string) (string, error) {
	v, f := getenv(env), getenv(fileEnv)
	if v != "" && f != "" {
		return "", fmt.Errorf("set only one of %s and %s", env, fileEnv)
	}
	if f == "" {
		return v, nil
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return "", fmt.Errorf("%s: %w", fileEnv, err)
	}
	return strings.TrimSpace(string(b)), nil
}

func splitList(s string, sep func(rune) bool) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, sep) {
		if p = strings.TrimSpace(p); p != "" && !strings.HasPrefix(p, "#") {
			out = append(out, p)
		}
	}
	return out
}

// ConfigFromEnv reads the notification settings. With EnvEnabled unset or
// false it returns a disabled Config and ignores the other variables.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	var c Config
	switch v := strings.ToLower(strings.TrimSpace(getenv(EnvEnabled))); v {
	case "", "0", "false", "no", "off":
		return c, nil
	case "1", "true", "yes", "on":
		c.Enabled = true
	default:
		return c, fmt.Errorf("%s must be true or false, got %q", EnvEnabled, v)
	}
	c.MinRisk = strings.TrimSpace(getenv(EnvMinRisk))
	if c.MinRisk == "" {
		c.MinRisk = DefaultMinRisk
	}
	if _, ok := riskRank[c.MinRisk]; !ok {
		return c, fmt.Errorf("%s: unknown risk class %q (want quantum-vulnerable, quantum-weakened, unknown, pqc-hybrid, quantum-resistant or pqc)", EnvMinRisk, c.MinRisk)
	}
	c.TopN = DefaultTopN
	if v := strings.TrimSpace(getenv(EnvTopN)); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxTopN {
			return c, fmt.Errorf("%s must be a number from 1 to %d", EnvTopN, maxTopN)
		}
		c.TopN = n
	}
	c.Timeout = DefaultTimeout
	if v := strings.TrimSpace(getenv(EnvTimeout)); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 || d > 2*time.Minute {
			return c, fmt.Errorf("%s must be a duration up to 2m, e.g. 10s", EnvTimeout)
		}
		c.Timeout = d
	}
	if f := getenv(EnvCACert); f != "" {
		pem, err := os.ReadFile(f)
		if err != nil {
			return c, fmt.Errorf("%s: %w", EnvCACert, err)
		}
		c.RootCAs = x509.NewCertPool()
		if !c.RootCAs.AppendCertsFromPEM(pem) {
			return c, fmt.Errorf("%s: no PEM certificates in %s", EnvCACert, f)
		}
	}
	urls, err := readSecret(getenv, EnvWebhookURLs, EnvWebhookURLsFile)
	if err != nil {
		return c, err
	}
	for _, raw := range splitList(urls, func(r rune) bool { return r == ',' || r == '\n' }) {
		u, err := CheckWebhookURL(raw)
		if err != nil {
			return c, err
		}
		c.Webhooks = append(c.Webhooks, u)
	}
	if c.WebhookSecret, err = readSecret(getenv, EnvWebhookSecret, EnvWebhookSecretF); err != nil {
		return c, err
	}
	if addr := strings.TrimSpace(getenv(EnvSMTPAddr)); addr != "" {
		sc := &SMTPConfig{Addr: addr, From: strings.TrimSpace(getenv(EnvSMTPFrom)), Username: getenv(EnvSMTPUsername),
			TLS: strings.ToLower(strings.TrimSpace(getenv(EnvSMTPTLS)))}
		sc.To = splitList(getenv(EnvSMTPTo), func(r rune) bool { return r == ',' })
		if sc.Password, err = readSecret(getenv, EnvSMTPPassword, EnvSMTPPasswordF); err != nil {
			return c, err
		}
		if err := sc.check(); err != nil {
			return c, err
		}
		c.SMTP = sc
	}
	if len(c.Webhooks) == 0 && c.SMTP == nil {
		return c, fmt.Errorf("%s=true but no channel is configured: set %s (or %s) and/or %s", EnvEnabled, EnvWebhookURLs, EnvWebhookURLsFile, EnvSMTPAddr)
	}
	return c, nil
}

func (sc *SMTPConfig) check() error {
	host, port, err := net.SplitHostPort(sc.Addr)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("%s must be host:port, got %q", EnvSMTPAddr, sc.Addr)
	}
	if sc.TLS == "" {
		sc.TLS = SMTPStartTLS
	}
	switch sc.TLS {
	case SMTPStartTLS, SMTPTLS:
	case SMTPNone:
		if !IsLoopbackHost(host) {
			return fmt.Errorf("%s=none is allowed only for a loopback relay, not %s", EnvSMTPTLS, host)
		}
	default:
		return fmt.Errorf("%s must be starttls, tls or none", EnvSMTPTLS)
	}
	if _, err := mail.ParseAddress(sc.From); err != nil || sc.From == "" {
		return fmt.Errorf("%s must be an e-mail address", EnvSMTPFrom)
	}
	if len(sc.To) == 0 {
		return fmt.Errorf("%s needs at least one recipient", EnvSMTPTo)
	}
	for _, to := range sc.To {
		if a, err := mail.ParseAddress(to); err != nil || a.Name != "" {
			return fmt.Errorf("%s: %q is not a plain e-mail address", EnvSMTPTo, to)
		}
	}
	if (sc.Username == "") != (sc.Password == "") {
		return errors.New("set both QSAFE_NOTIFY_SMTP_USERNAME and a password (QSAFE_NOTIFY_SMTP_PASSWORD_FILE or QSAFE_NOTIFY_SMTP_PASSWORD), or neither")
	}
	return nil
}
