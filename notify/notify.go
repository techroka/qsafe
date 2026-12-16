// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

// Package notify sends one summary per ingested job when it brings new (or
// reopened) findings at or above a quantum-risk threshold, by webhook
// (HTTP POST JSON) and/or SMTP e-mail. Off by default; it only contacts
// endpoints the operator configured (QSAFE_NOTIFY_*), sends asynchronously
// with a timeout and at most MaxAttempts tries, and never fails ingest.
//
// The summary carries the asset id, name and kind, counts per risk class and
// the top findings' id, type, collector, algorithm, risk and severity. It
// never carries paths, params, evidence or any configuration secret.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxAttempts is the number of tries per channel and event (1 + 2 retries).
const MaxAttempts = 3

// queueSize bounds events waiting to be sent; more are dropped (and logged)
// rather than piling up goroutines or memory when an endpoint hangs.
const queueSize = 32

// EventType is the "event" field of every notification.
const EventType = "qsafe.findings.new"

// Asset identifies the scanned asset.
type Asset struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`           // host | application
	Host string `json:"host,omitempty"` // host name when Kind is application
}

// Finding is one new or reopened finding: classification only.
type Finding struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Collector   string `json:"collector"`
	Algorithm   string `json:"algorithm,omitempty"`
	QuantumRisk string `json:"quantumRisk"`
	Severity    string `json:"severity"`
	Reopened    bool   `json:"reopened,omitempty"`
}

// Event is what ingest hands over after a job is saved: all new and reopened
// findings; the notifier applies the threshold.
type Event struct {
	JobID    string
	Asset    Asset
	At       time.Time
	Findings []Finding
}

// Payload is the JSON body of a webhook (and the basis of the e-mail).
type Payload struct {
	Event       string         `json:"event"`
	Version     int            `json:"version"`
	SentAt      time.Time      `json:"sentAt"`
	JobID       string         `json:"jobId"`
	Asset       Asset          `json:"asset"`
	MinRisk     string         `json:"minRisk"`
	NewFindings int            `json:"newFindings"`
	Reopened    int            `json:"reopened"`
	ByRisk      map[string]int `json:"byRisk"`
	Top         []Finding      `json:"top"`
	Truncated   bool           `json:"truncated"`
}

// sender is one channel.
type sender interface {
	Name() string
	Send(ctx context.Context, p Payload) error
}

// Notifier queues events and sends them from one background goroutine.
type Notifier struct {
	cfg     Config
	log     *slog.Logger
	senders []sender
	queue   chan Event
	done    chan struct{}
	mu      sync.Mutex // guards closed and sends on queue
	closed  bool
	// backoff is the wait before retry n (1-based); tests shorten it.
	backoff func(n int) time.Duration
	now     func() time.Time
}

// New builds a notifier for an enabled config and starts its worker; it
// returns nil (a no-op notifier) when cfg is disabled.
func New(cfg Config, log *slog.Logger) (*Notifier, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if log == nil {
		log = slog.Default()
	}
	if cfg.MinRisk == "" {
		cfg.MinRisk = DefaultMinRisk
	}
	if cfg.TopN <= 0 {
		cfg.TopN = DefaultTopN
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	n := &Notifier{cfg: cfg, log: log, queue: make(chan Event, queueSize), done: make(chan struct{}),
		backoff: func(i int) time.Duration { return time.Duration(i) * 2 * time.Second }, now: time.Now}
	for _, u := range cfg.Webhooks {
		n.senders = append(n.senders, newWebhook(u, cfg))
	}
	if cfg.SMTP != nil {
		n.senders = append(n.senders, newSMTP(*cfg.SMTP, cfg))
	}
	if len(n.senders) == 0 {
		return nil, errors.New("notifications enabled without a channel")
	}
	go n.run()
	return n, nil
}

// Channels describes the configured channels without secrets, for logs.
func (n *Notifier) Channels() []string {
	if n == nil {
		return nil
	}
	out := make([]string, len(n.senders))
	for i, s := range n.senders {
		out[i] = s.Name()
	}
	return out
}

// Enqueue hands an event to the worker without blocking. It is safe on a nil
// (disabled) notifier. Returns false when nothing will be sent.
func (n *Notifier) Enqueue(ev Event) bool {
	if n == nil {
		return false
	}
	if _, ok := n.Build(ev); !ok {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return false
	}
	select {
	case n.queue <- ev:
		return true
	default:
		n.log.Warn("notification dropped: queue full", "job", ev.JobID)
		return false
	}
}

// Close stops accepting events and waits (up to ctx) for queued ones.
func (n *Notifier) Close(ctx context.Context) {
	if n == nil {
		return
	}
	n.mu.Lock()
	if !n.closed {
		n.closed = true
		close(n.queue)
	}
	n.mu.Unlock()
	select {
	case <-n.done:
	case <-ctx.Done():
	}
}

func (n *Notifier) run() {
	defer close(n.done)
	for ev := range n.queue {
		p, ok := n.Build(ev)
		if !ok {
			continue
		}
		for _, s := range n.senders {
			if err := n.deliver(s, p); err != nil {
				n.log.Error("notification failed", "channel", s.Name(), "job", ev.JobID, "attempts", MaxAttempts, "err", err)
			} else {
				n.log.Info("notification sent", "channel", s.Name(), "job", ev.JobID, "findings", p.NewFindings+p.Reopened)
			}
		}
	}
}

// deliver tries one channel up to MaxAttempts times, each with the timeout.
func (n *Notifier) deliver(s sender, p Payload) error {
	var err error
	for attempt := 1; attempt <= MaxAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(n.backoff(attempt - 1))
		}
		ctx, cancel := context.WithTimeout(context.Background(), n.cfg.Timeout)
		err = s.Send(ctx, p)
		cancel()
		if err == nil {
			return nil
		}
		var perm *permanentError
		if errors.As(err, &perm) {
			return err
		}
		n.log.Warn("notification attempt failed", "channel", s.Name(), "job", p.JobID, "attempt", attempt, "err", err)
	}
	return err
}

// Send delivers ev synchronously on every channel (used by 'qsafe report
// notify-test'); it returns the first error after trying all channels.
func (n *Notifier) Send(ev Event) error {
	if n == nil {
		return errors.New("notifications are disabled (set QSAFE_NOTIFY_ENABLED=true)")
	}
	p, ok := n.Build(ev)
	if !ok {
		return fmt.Errorf("no finding at or above %s: nothing to send", n.cfg.MinRisk)
	}
	var first error
	for _, s := range n.senders {
		if err := n.deliver(s, p); err != nil && first == nil {
			first = fmt.Errorf("%s: %w", s.Name(), err)
		}
	}
	return first
}

// Build applies the threshold and builds the payload; ok is false when no
// finding qualifies.
func (n *Notifier) Build(ev Event) (Payload, bool) {
	var hits []Finding
	for _, f := range ev.Findings {
		if AtOrAbove(f.QuantumRisk, n.cfg.MinRisk) {
			hits = append(hits, f)
		}
	}
	if len(hits) == 0 {
		return Payload{}, false
	}
	sort.SliceStable(hits, func(i, j int) bool { return riskRank[hits[i].QuantumRisk] > riskRank[hits[j].QuantumRisk] })
	p := Payload{Event: EventType, Version: 1, SentAt: n.now().UTC(), JobID: ev.JobID, Asset: ev.Asset, MinRisk: n.cfg.MinRisk, ByRisk: map[string]int{}}
	for _, f := range hits {
		p.ByRisk[f.QuantumRisk]++
		if f.Reopened {
			p.Reopened++
		} else {
			p.NewFindings++
		}
	}
	if len(hits) > n.cfg.TopN {
		hits, p.Truncated = hits[:n.cfg.TopN], true
	}
	p.Top = hits
	return p, true
}

// permanentError is a failure that retrying cannot fix (e.g. a redirect or a
// refused recipient).
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// subject is the e-mail subject line.
func subject(p Payload) string {
	return clean(fmt.Sprintf("[QSafe] %d new finding(s) at or above %s on %s", p.NewFindings+p.Reopened, p.MinRisk, p.Asset.Name))
}

// textBody is the plain-text e-mail body.
func textBody(p Payload) string {
	var b strings.Builder
	fmt.Fprintf(&b, "QSafe found %d new and %d reopened finding(s) at or above %s.\n\n", p.NewFindings, p.Reopened, p.MinRisk)
	fmt.Fprintf(&b, "Asset:   %s (%s, id %s)\n", clean(p.Asset.Name), p.Asset.Kind, p.Asset.ID)
	if p.Asset.Host != "" {
		fmt.Fprintf(&b, "Host:    %s\n", clean(p.Asset.Host))
	}
	fmt.Fprintf(&b, "Scan job: %s\n\nBy risk:\n", p.JobID)
	risks := make([]string, 0, len(p.ByRisk))
	for r := range p.ByRisk {
		risks = append(risks, r)
	}
	sort.Slice(risks, func(i, j int) bool { return riskRank[risks[i]] > riskRank[risks[j]] })
	for _, r := range risks {
		fmt.Fprintf(&b, "  %-20s %d\n", r, p.ByRisk[r])
	}
	b.WriteString("\nTop findings:\n")
	for _, f := range p.Top {
		state := ""
		if f.Reopened {
			state = " (reopened)"
		}
		alg := f.Algorithm
		if alg == "" {
			alg = "-"
		}
		fmt.Fprintf(&b, "  - %s %s/%s: %s, %s%s [id %s]\n", f.Severity, clean(f.Type), clean(f.Collector), clean(alg), f.QuantumRisk, state, f.ID)
	}
	if p.Truncated {
		b.WriteString("  ...more in the dashboard.\n")
	}
	b.WriteString("\nPaths and evidence are not included; open the QSafe dashboard to review and triage.\n")
	return b.String()
}

// clean removes control characters (no header or line injection from asset
// names reported by agents).
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// MarshalPayload is the exact webhook body.
func MarshalPayload(p Payload) ([]byte, error) { return json.Marshal(p) }
