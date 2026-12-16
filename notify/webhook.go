// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package notify

// Webhook channel: HTTP POST of the JSON payload to an operator-configured
// URL (https, or http to loopback). Redirects are never followed, proxy
// environment variables are ignored, and the URL (which may carry a token)
// is never logged beyond scheme and host.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// SignatureHeader carries the HMAC-SHA256 of the body when a webhook secret
// is configured: "sha256=<hex>".
const SignatureHeader = "X-QSafe-Signature"

type webhook struct {
	url    *url.URL
	secret string
	client *http.Client
}

func newWebhook(u *url.URL, cfg Config) *webhook {
	tr := &http.Transport{
		Proxy:               nil, // only the configured endpoint, never a proxy from the environment
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs},
		TLSHandshakeTimeout: cfg.Timeout,
		DisableKeepAlives:   true,
	}
	return &webhook{url: u, secret: cfg.WebhookSecret, client: &http.Client{
		Transport: tr,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // a redirect is reported as a failure, never followed
		},
	}}
}

func (w *webhook) Name() string { return "webhook " + Redact(w.url.String()) }

func (w *webhook) Send(ctx context.Context, p Payload) error {
	body, err := MarshalPayload(p)
	if err != nil {
		return &permanentError{err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url.String(), bytes.NewReader(body))
	if err != nil {
		return &permanentError{fmt.Errorf("build request for %s", Redact(w.url.String()))}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "qsafe-notify/1")
	if w.secret != "" {
		m := hmac.New(sha256.New, []byte(w.secret))
		m.Write(body)
		req.Header.Set(SignatureHeader, "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	resp, err := w.client.Do(req)
	if err != nil {
		// url.Error repeats the full URL; report only the redacted one.
		if ue, ok := err.(*url.Error); ok {
			err = ue.Err
		}
		return fmt.Errorf("POST %s: %w", Redact(w.url.String()), err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return &permanentError{fmt.Errorf("POST %s: redirect (HTTP %d) not followed", Redact(w.url.String()), resp.StatusCode)}
	case resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusRequestTimeout:
		return &permanentError{fmt.Errorf("POST %s: HTTP %d", Redact(w.url.String()), resp.StatusCode)}
	}
	return fmt.Errorf("POST %s: HTTP %d", Redact(w.url.String()), resp.StatusCode)
}
