// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package openbao is a minimal OpenBao (Vault-compatible) Transit client used
// as QSafe's envelope.KeyService. It speaks the HTTP API directly (no SDK):
// AppRole login with renewal, Transit datakey/decrypt/rewrap/hmac for the
// runtime, and key rotate/config for operator commands.
package openbao

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Auth methods.
const (
	// AuthAppRole is the runtime auth method: role_id + secret_id.
	AuthAppRole = "approle"
	// AuthToken uses a static token. DEV/TEST ONLY: allowed against a
	// loopback address only, and never with a root token.
	AuthToken = "token"
)

// Defaults.
const (
	DefaultTransitMount = "transit"
	DefaultKEKName      = "qsafe-kek"
	DefaultHMACKeyName  = "qsafe-hmac"
	DefaultTimeout      = 10 * time.Second
)

// Config is how QSafe reaches OpenBao. See ConfigFromEnv for the variables.
type Config struct {
	Addr         string // e.g. https://bao.example.test:8200, or http://127.0.0.1:58200 in dev
	Auth         string // approle (default) | token (dev/test only)
	RoleID       string
	SecretID     string
	SecretIDFile string // preferred over SecretID: re-read at every login
	Token        string // only with Auth=token (dev/test only)
	TransitMount string
	KEKName      string
	HMACKeyName  string
	CACertFile   string // PEM bundle for a private CA (optional)
	Timeout      time.Duration
}

// Environment variable names.
const (
	EnvAddr          = "QSAFE_OPENBAO_ADDR"
	EnvAuth          = "QSAFE_OPENBAO_AUTH"
	EnvRoleID        = "QSAFE_OPENBAO_ROLE_ID"
	EnvSecretID      = "QSAFE_OPENBAO_SECRET_ID"
	EnvSecretIDFile  = "QSAFE_OPENBAO_SECRET_ID_FILE"
	EnvToken         = "QSAFE_OPENBAO_TOKEN"
	EnvTransitMount  = "QSAFE_OPENBAO_TRANSIT_MOUNT"
	EnvKEKName       = "QSAFE_OPENBAO_KEK_NAME"
	EnvHMACKeyName   = "QSAFE_OPENBAO_HMAC_KEY_NAME"
	EnvCACert        = "QSAFE_OPENBAO_CACERT"
	EnvOperatorToken = "QSAFE_OPENBAO_OPERATOR_TOKEN"
	EnvOperatorFile  = "QSAFE_OPENBAO_OPERATOR_TOKEN_FILE"
)

// ConfigFromEnv reads the QSAFE_OPENBAO_* variables through getenv
// (os.Getenv in production) and applies defaults.
func ConfigFromEnv(getenv func(string) string) Config {
	c := Config{
		Addr:         strings.TrimSpace(getenv(EnvAddr)),
		Auth:         strings.TrimSpace(getenv(EnvAuth)),
		RoleID:       strings.TrimSpace(getenv(EnvRoleID)),
		SecretID:     strings.TrimSpace(getenv(EnvSecretID)),
		SecretIDFile: strings.TrimSpace(getenv(EnvSecretIDFile)),
		Token:        strings.TrimSpace(getenv(EnvToken)),
		TransitMount: strings.TrimSpace(getenv(EnvTransitMount)),
		KEKName:      strings.TrimSpace(getenv(EnvKEKName)),
		HMACKeyName:  strings.TrimSpace(getenv(EnvHMACKeyName)),
		CACertFile:   strings.TrimSpace(getenv(EnvCACert)),
	}
	return c.WithDefaults()
}

// WithDefaults fills empty fields with their defaults.
func (c Config) WithDefaults() Config {
	if c.Auth == "" {
		c.Auth = AuthAppRole
	}
	if c.TransitMount == "" {
		c.TransitMount = DefaultTransitMount
	}
	c.TransitMount = strings.Trim(c.TransitMount, "/")
	if c.KEKName == "" {
		c.KEKName = DefaultKEKName
	}
	if c.HMACKeyName == "" {
		c.HMACKeyName = DefaultHMACKeyName
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	return c
}

var (
	mountRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
	keyRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

// Validate checks the address and the auth settings.
func (c Config) Validate() error {
	if err := CheckAddr(c.Addr); err != nil {
		return err
	}
	switch c.Auth {
	case AuthAppRole:
		if c.RoleID == "" {
			return fmt.Errorf("%s is required for AppRole auth", EnvRoleID)
		}
		if (c.SecretID == "") == (c.SecretIDFile == "") {
			return fmt.Errorf("set exactly one of %s or %s for AppRole auth", EnvSecretIDFile, EnvSecretID)
		}
		if c.Token != "" {
			return fmt.Errorf("%s is only used with %s=token (dev/test); the runtime uses AppRole", EnvToken, EnvAuth)
		}
	case AuthToken:
		if c.Token == "" {
			return fmt.Errorf("%s=token needs %s", EnvAuth, EnvToken)
		}
		if !isLoopbackURL(c.Addr) {
			return fmt.Errorf("static token auth is for local dev/tests only and needs a loopback %s; use AppRole for %s", EnvAddr, c.Addr)
		}
	default:
		return fmt.Errorf("unknown %s %q (approle | token)", EnvAuth, c.Auth)
	}
	if !mountRe.MatchString(c.TransitMount) {
		return fmt.Errorf("invalid transit mount %q", c.TransitMount)
	}
	if !keyRe.MatchString(c.KEKName) || !keyRe.MatchString(c.HMACKeyName) {
		return fmt.Errorf("invalid transit key name %q / %q", c.KEKName, c.HMACKeyName)
	}
	if c.KEKName == c.HMACKeyName {
		return errors.New("the KEK and the blind-index HMAC key must be different Transit keys")
	}
	return nil
}

// CheckAddr requires https, except plain http to a loopback address (dev).
func CheckAddr(addr string) error {
	if addr == "" {
		return fmt.Errorf("%s is required when encryption is enabled", EnvAddr)
	}
	u, err := url.Parse(addr)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %v", EnvAddr, addr, err)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("invalid %s %q: want scheme://host:port", EnvAddr, addr)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackURL(addr) {
			return nil
		}
		return fmt.Errorf("refusing plain http to non-loopback OpenBao %s: use https", addr)
	}
	return fmt.Errorf("invalid %s %q: scheme must be https (or http for loopback dev)", EnvAddr, addr)
}

func isLoopbackURL(addr string) bool {
	u, err := url.Parse(addr)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
