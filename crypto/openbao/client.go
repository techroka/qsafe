// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package openbao

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"qsafe/crypto/envelope"
)

// MaxBatch caps items per Transit batch request; larger batches are split.
const MaxBatch = 1000

const maxResponseBytes = 64 << 20

// APIError is a non-2xx answer from OpenBao.
type APIError struct {
	Addr   string
	Path   string
	Status int
	Errors []string
}

func (e *APIError) Error() string {
	msg := strings.Join(e.Errors, "; ")
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("openbao %s: %s: HTTP %d: %s", e.Addr, e.Path, e.Status, msg)
}

// IsPermissionDenied reports a 403 from OpenBao.
func IsPermissionDenied(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusForbidden
}

// Client is an envelope.KeyService backed by OpenBao Transit.
type Client struct {
	cfg Config
	hc  *http.Client
	now func() time.Time

	mu        sync.Mutex
	token     string
	renewAt   time.Time // zero: token does not expire
	expiresAt time.Time
	renewable bool
}

var _ envelope.KeyService = (*Client)(nil)

// New validates cfg and builds a client. It does not contact OpenBao; call
// Check for that.
func New(cfg Config) (*Client, error) {
	cfg = cfg.WithDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	hc, err := httpClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{cfg: cfg, hc: hc, now: time.Now}, nil
}

func httpClient(cfg Config) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACertFile != "" {
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", EnvCACert, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no PEM certificates in %s", EnvCACert, cfg.CACertFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr := &http.Transport{
		Proxy:               nil, // never send tokens through an environment proxy
		TLSClientConfig:     tlsCfg,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	return &http.Client{
		Timeout:   cfg.Timeout,
		Transport: tr,
		// Never follow redirects: a redirect could carry the token elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// Addr is the configured OpenBao address.
func (c *Client) Addr() string { return c.cfg.Addr }

// KEKName implements envelope.KeyService.
func (c *Client) KEKName() string { return c.cfg.KEKName }

// raw sends one request with token (may be empty) and returns the body.
func (c *Client) raw(ctx context.Context, method, path, token string, in any) (int, []byte, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.cfg.Addr, "/")+"/v1/"+path, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Vault-Request", "true")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("openbao %s: %s: %w", c.cfg.Addr, path, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("openbao %s: %s: read response: %w", c.cfg.Addr, path, err)
	}
	return resp.StatusCode, out, nil
}

func (c *Client) apiError(path string, status int, body []byte) error {
	var e struct {
		Errors []string `json:"errors"`
	}
	_ = json.Unmarshal(body, &e)
	for i, m := range e.Errors {
		e.Errors[i] = strings.Join(strings.Fields(m), " ")
	}
	return &APIError{Addr: c.cfg.Addr, Path: path, Status: status, Errors: e.Errors}
}

// call does an authenticated request and decodes the JSON answer into out.
// okStatus lists extra statuses whose body is still decoded (Transit answers
// 400 when a batch item fails, with per-item errors in the body). With
// AppRole, a 403 (token revoked or expired early) triggers one re-login.
func (c *Client) call(ctx context.Context, method, path string, in, out any, okStatus ...int) (int, error) {
	for attempt := 0; ; attempt++ {
		token, err := c.authToken(ctx)
		if err != nil {
			return 0, err
		}
		status, body, err := c.raw(ctx, method, path, token, in)
		if err != nil {
			return 0, err
		}
		if status == http.StatusForbidden && c.cfg.Auth == AuthAppRole && attempt == 0 {
			c.dropToken(token)
			continue
		}
		if status/100 != 2 && !slices.Contains(okStatus, status) {
			err := c.apiError(path, status, body) // error bodies carry no key material
			clear(body)
			return status, err
		}
		if out != nil && len(body) > 0 {
			err = json.Unmarshal(body, out)
		}
		clear(body) // may hold plaintext DEKs
		if err != nil {
			return status, fmt.Errorf("openbao %s: %s: bad response: %w", c.cfg.Addr, path, err)
		}
		return status, nil
	}
}

type authResponse struct {
	Auth *struct {
		ClientToken   string `json:"client_token"`
		LeaseDuration int    `json:"lease_duration"`
		Renewable     bool   `json:"renewable"`
	} `json:"auth"`
}

func (c *Client) dropToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == token {
		c.token = ""
	}
}

// authToken returns a usable token, renewing or logging in again as needed.
func (c *Client) authToken(ctx context.Context) (string, error) {
	if c.cfg.Auth == AuthToken {
		return c.cfg.Token, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.token != "" && (c.renewAt.IsZero() || now.Before(c.renewAt)) {
		return c.token, nil
	}
	if c.token != "" && c.renewable && now.Before(c.expiresAt) {
		if err := c.renewLocked(ctx); err == nil {
			return c.token, nil
		}
	}
	if err := c.loginLocked(ctx); err != nil {
		return "", err
	}
	return c.token, nil
}

func (c *Client) setLease(a authResponse) {
	now := c.now()
	c.token, c.renewable = a.Auth.ClientToken, a.Auth.Renewable
	if a.Auth.LeaseDuration <= 0 {
		c.renewAt, c.expiresAt = time.Time{}, time.Time{}
		return
	}
	ttl := time.Duration(a.Auth.LeaseDuration) * time.Second
	c.expiresAt = now.Add(ttl)
	c.renewAt = now.Add(ttl * 2 / 3)
}

func (c *Client) loginLocked(ctx context.Context) error {
	secretID := c.cfg.SecretID
	if c.cfg.SecretIDFile != "" {
		b, err := os.ReadFile(c.cfg.SecretIDFile)
		if err != nil {
			return fmt.Errorf("read %s: %w", EnvSecretIDFile, err)
		}
		secretID = strings.TrimSpace(string(b))
	}
	const path = "auth/approle/login"
	status, body, err := c.raw(ctx, http.MethodPost, path, "", map[string]string{"role_id": c.cfg.RoleID, "secret_id": secretID})
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return c.apiError(path, status, body)
	}
	var a authResponse
	if err := json.Unmarshal(body, &a); err != nil || a.Auth == nil || a.Auth.ClientToken == "" {
		return fmt.Errorf("openbao %s: %s: no client token in response", c.cfg.Addr, path)
	}
	c.setLease(a)
	return nil
}

func (c *Client) renewLocked(ctx context.Context) error {
	const path = "auth/token/renew-self"
	status, body, err := c.raw(ctx, http.MethodPost, path, c.token, map[string]string{})
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return c.apiError(path, status, body)
	}
	var a authResponse
	if err := json.Unmarshal(body, &a); err != nil || a.Auth == nil {
		return fmt.Errorf("openbao %s: %s: bad response", c.cfg.Addr, path)
	}
	if a.Auth.ClientToken == "" {
		a.Auth.ClientToken = c.token
	}
	// Close to max TTL the renewal comes back short; log in again instead.
	if a.Auth.LeaseDuration > 0 && a.Auth.LeaseDuration < 30 {
		return errors.New("token near max TTL")
	}
	c.setLease(a)
	return nil
}

// TokenInfo is the subset of auth/token/lookup-self QSafe checks.
type TokenInfo struct {
	Policies []string `json:"policies"`
	TTL      int      `json:"ttl"`
}

// LookupSelf returns the current token's policies.
func (c *Client) LookupSelf(ctx context.Context) (TokenInfo, error) {
	var r struct {
		Data TokenInfo `json:"data"`
	}
	_, err := c.call(ctx, http.MethodGet, "auth/token/lookup-self", nil, &r)
	return r.Data, err
}

// Check logs in, refuses a root token, and proves the runtime permissions
// with a datakey/decrypt round trip and an HMAC. ingest serve runs it at
// startup when encryption is enabled.
func (c *Client) Check(ctx context.Context) error {
	if _, err := c.authToken(ctx); err != nil {
		return fmt.Errorf("login: %w", err)
	}
	info, err := c.LookupSelf(ctx)
	if err != nil {
		return fmt.Errorf("token lookup: %w", err)
	}
	if slices.Contains(info.Policies, "root") {
		return fmt.Errorf("openbao %s: refusing to run with a root token; use the qsafe-runtime AppRole", c.cfg.Addr)
	}
	dk, err := c.DataKey(ctx)
	if err != nil {
		return fmt.Errorf("datakey with %s/%s: %w", c.cfg.TransitMount, c.cfg.KEKName, err)
	}
	defer clear(dk.Plaintext)
	back, err := c.UnwrapBatch(ctx, []string{dk.Wrapped})
	if err != nil {
		return fmt.Errorf("decrypt with %s/%s: %w", c.cfg.TransitMount, c.cfg.KEKName, err)
	}
	same := bytes.Equal(back[0], dk.Plaintext)
	clear(back[0])
	if !same {
		return fmt.Errorf("openbao %s: datakey round trip returned a different key", c.cfg.Addr)
	}
	if _, err := c.HMAC(ctx, [][]byte{[]byte("qsafe-startup-check")}); err != nil {
		return fmt.Errorf("hmac with %s/%s: %w", c.cfg.TransitMount, c.cfg.HMACKeyName, err)
	}
	return nil
}

func (c *Client) transit(op, key string) string { return c.cfg.TransitMount + "/" + op + "/" + key }

// DataKey implements envelope.KeyService (transit/datakey/plaintext/<kek>).
func (c *Client) DataKey(ctx context.Context) (envelope.DataKey, error) {
	var r struct {
		Data struct {
			Plaintext  []byte `json:"plaintext"` // base64 in JSON
			Ciphertext string `json:"ciphertext"`
			KeyVersion int    `json:"key_version"`
		} `json:"data"`
	}
	if _, err := c.call(ctx, http.MethodPost, c.transit("datakey/plaintext", c.cfg.KEKName), map[string]int{"bits": 256}, &r); err != nil {
		return envelope.DataKey{}, err
	}
	if len(r.Data.Plaintext) != envelope.DEKBytes || r.Data.Ciphertext == "" || r.Data.KeyVersion < 1 {
		clear(r.Data.Plaintext)
		return envelope.DataKey{}, fmt.Errorf("openbao %s: datakey: unexpected response", c.cfg.Addr)
	}
	return envelope.DataKey{Plaintext: r.Data.Plaintext, Wrapped: r.Data.Ciphertext, Version: r.Data.KeyVersion}, nil
}

type batchItem struct {
	Plaintext  []byte `json:"plaintext,omitempty"`
	Ciphertext string `json:"ciphertext,omitempty"`
	KeyVersion int    `json:"key_version,omitempty"`
	HMAC       string `json:"hmac,omitempty"`
	Error      string `json:"error,omitempty"`
}

// batch sends inputs in chunks of MaxBatch and returns all results in order.
// Any per-item error fails the whole call.
func (c *Client) batch(ctx context.Context, path string, inputs []map[string]string) ([]batchItem, error) {
	out := make([]batchItem, 0, len(inputs))
	fail := func(err error) ([]batchItem, error) {
		for i := range out {
			clear(out[i].Plaintext)
		}
		return nil, err
	}
	for start := 0; start < len(inputs); start += MaxBatch {
		chunk := inputs[start:min(start+MaxBatch, len(inputs))]
		var r struct {
			Data struct {
				BatchResults []batchItem `json:"batch_results"`
			} `json:"data"`
			Errors []string `json:"errors"`
		}
		status, err := c.call(ctx, http.MethodPost, path, map[string]any{"batch_input": chunk}, &r, http.StatusBadRequest)
		res := r.Data.BatchResults
		switch {
		case err != nil:
		case status != http.StatusOK && len(res) == 0:
			err = &APIError{Addr: c.cfg.Addr, Path: path, Status: status, Errors: r.Errors}
		case len(res) != len(chunk):
			err = fmt.Errorf("openbao %s: %s: HTTP %d: got %d batch results for %d inputs", c.cfg.Addr, path, status, len(res), len(chunk))
		}
		if err == nil {
			for i, it := range res {
				if it.Error != "" && err == nil {
					err = fmt.Errorf("openbao %s: %s: batch item %d: %s", c.cfg.Addr, path, start+i, it.Error)
				}
			}
		}
		if err != nil {
			for i := range res {
				clear(res[i].Plaintext)
			}
			return fail(err)
		}
		out = append(out, res...)
	}
	return out, nil
}

// UnwrapBatch implements envelope.KeyService (transit/decrypt/<kek>, batch).
func (c *Client) UnwrapBatch(ctx context.Context, wrapped []string) ([][]byte, error) {
	in := make([]map[string]string, len(wrapped))
	for i, w := range wrapped {
		in[i] = map[string]string{"ciphertext": w}
	}
	res, err := c.batch(ctx, c.transit("decrypt", c.cfg.KEKName), in)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, len(res))
	for i, r := range res {
		out[i] = r.Plaintext
	}
	return out, nil
}

// Rewrap implements envelope.KeyService (transit/rewrap/<kek>, batch).
func (c *Client) Rewrap(ctx context.Context, wrapped []string) ([]envelope.Rewrapped, error) {
	in := make([]map[string]string, len(wrapped))
	for i, w := range wrapped {
		in[i] = map[string]string{"ciphertext": w}
	}
	res, err := c.batch(ctx, c.transit("rewrap", c.cfg.KEKName), in)
	if err != nil {
		return nil, err
	}
	out := make([]envelope.Rewrapped, len(res))
	for i, r := range res {
		out[i] = envelope.Rewrapped{Wrapped: r.Ciphertext, Version: r.KeyVersion}
	}
	return out, nil
}

// HMAC implements envelope.KeyService (transit/hmac/<hmac key>, batch, sha2-256).
func (c *Client) HMAC(ctx context.Context, inputs [][]byte) ([]string, error) {
	in := make([]map[string]string, len(inputs))
	for i, b := range inputs {
		in[i] = map[string]string{"input": base64.StdEncoding.EncodeToString(b)}
	}
	res, err := c.batch(ctx, c.transit("hmac", c.cfg.HMACKeyName), in)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(res))
	for i, r := range res {
		if r.HMAC == "" {
			return nil, fmt.Errorf("openbao %s: hmac: empty result for item %d", c.cfg.Addr, i)
		}
		out[i] = r.HMAC
	}
	return out, nil
}

// ---- Operator (privileged) -------------------------------------------------

// Operator performs key management that the runtime AppRole may not:
// rotating the KEK and setting min_decryption_version. It uses an operator
// token (QSAFE_OPENBAO_OPERATOR_TOKEN[_FILE]) bound to the qsafe-operator
// policy, given only for the duration of the command.
type Operator struct {
	c *Client
}

// NewOperator builds an operator client; the address rules are the same as
// for the runtime (https, or http on loopback).
func NewOperator(cfg Config, token string) (*Operator, error) {
	cfg = cfg.WithDefaults()
	if err := CheckAddr(cfg.Addr); err != nil {
		return nil, err
	}
	if token == "" {
		return nil, fmt.Errorf("an operator token is required (%s or %s)", EnvOperatorFile, EnvOperatorToken)
	}
	if !keyRe.MatchString(cfg.KEKName) || !mountRe.MatchString(cfg.TransitMount) {
		return nil, errors.New("invalid transit mount or key name")
	}
	hc, err := httpClient(cfg)
	if err != nil {
		return nil, err
	}
	cfg.Auth, cfg.Token = AuthToken, token
	return &Operator{c: &Client{cfg: cfg, hc: hc, now: time.Now}}, nil
}

// KeyInfo is the subset of transit/keys/<name> QSafe reports and checks.
type KeyInfo struct {
	Name                 string `json:"name"`
	Type                 string `json:"type"`
	LatestVersion        int    `json:"latest_version"`
	MinDecryptionVersion int    `json:"min_decryption_version"`
	MinEncryptionVersion int    `json:"min_encryption_version"`
	Exportable           bool   `json:"exportable"`
	AllowPlaintextBackup bool   `json:"allow_plaintext_backup"`
	DeletionAllowed      bool   `json:"deletion_allowed"`
}

// ReadKey reads transit/keys/<name>.
func (o *Operator) ReadKey(ctx context.Context, name string) (KeyInfo, error) {
	var r struct {
		Data KeyInfo `json:"data"`
	}
	_, err := o.c.call(ctx, http.MethodGet, o.c.cfg.TransitMount+"/keys/"+name, nil, &r)
	return r.Data, err
}

// RotateKEK rotates the KEK and returns its new latest version.
func (o *Operator) RotateKEK(ctx context.Context) (int, error) {
	if _, err := o.c.call(ctx, http.MethodPost, o.c.cfg.TransitMount+"/keys/"+o.c.cfg.KEKName+"/rotate", map[string]string{}, nil); err != nil {
		return 0, err
	}
	k, err := o.ReadKey(ctx, o.c.cfg.KEKName)
	return k.LatestVersion, err
}

// SetMinDecryptionVersion makes KEK versions below v unusable for decrypt.
func (o *Operator) SetMinDecryptionVersion(ctx context.Context, v int) error {
	if v < 1 {
		return errors.New("min_decryption_version must be >= 1")
	}
	_, err := o.c.call(ctx, http.MethodPost, o.c.cfg.TransitMount+"/keys/"+o.c.cfg.KEKName+"/config", map[string]int{"min_decryption_version": v}, nil)
	return err
}

// KEKName is the configured KEK.
func (o *Operator) KEKName() string { return o.c.cfg.KEKName }

// HMACKeyName is the configured blind-index key.
func (o *Operator) HMACKeyName() string { return o.c.cfg.HMACKeyName }
