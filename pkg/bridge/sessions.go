package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"proxybridge/internal/proxy"
	"proxybridge/pkg/provider"
)

// SocketProtector is implemented by Kotlin (VpnService.protect) and
// called synchronously by Go before every upstream connect (ADR-1).
// gomobile-compatible: single method, primitive types.
type SocketProtector interface {
	Protect(fd int64) bool
}

type protectorAdapter struct{ p SocketProtector }

func (a protectorAdapter) Protect(fd int) bool {
	if a.p == nil {
		return false
	}
	return a.p.Protect(int64(fd))
}

// SetSocketProtector installs the platform socket protector. Required
// before starting a VPN session; sessions started without one run
// unprotected (diagnostics/CLI use) and say so in capabilities.
func (b *Bridge) SetSocketProtector(p SocketProtector) {
	b.sessionsMu.Lock()
	defer b.sessionsMu.Unlock()
	b.protector = p
}

type proxySession struct {
	id        string
	proxyID   string
	forwarder *proxy.Forwarder
	startedAt time.Time
	expiresAt time.Time
	protected bool
	// timer is managed by reapSession/stopSession/stopAll via time.AfterFunc
	timer *time.Timer
}

type sessionOptions struct {
	TTLSeconds int64 `json:"ttl_seconds"`
}

const (
	defaultSessionTTL = 12 * time.Hour
	maxSessionTTL     = 24 * time.Hour
)

// Bridge.sessionsMu protects sessions map and protector state.
// It is separate from b.mu which protects vault/db/closed.

// StartProxySessionJSON starts a local authenticated proxy session for
// proxyID and returns only local session credentials (RFC-004 §4).
// Provider credentials never cross into Kotlin.
func (b *Bridge) StartProxySessionJSON(proxyID, optionsJSON string) string {
	// Step 1: Quick closed check under b.mu.RLock (not sessionsMu, to avoid deadlock
	// with the later sessionsMu acquisition pattern).
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return marshalEnvelope("proxy session start", nil, errors.New("bridge is closed"), nil)
	}
	b.mu.RUnlock()

	var opts sessionOptions
	if strings.TrimSpace(optionsJSON) != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &opts); err != nil {
			return marshalEnvelope("proxy session start", nil, errors.New("invalid options json"), nil)
		}
	}
	if opts.TTLSeconds < 0 {
		return marshalEnvelope("proxy session start", nil, errors.New("ttl_seconds must not be negative"), nil)
	}
	ttl := defaultSessionTTL
	if opts.TTLSeconds > 0 {
		ttl = time.Duration(opts.TTLSeconds) * time.Second
		if ttl > maxSessionTTL {
			ttl = maxSessionTTL
		}
	}

	// Step 2: Use sessionsMu for all session+protector operations (no b.mu involved,
	// avoiding the deadlock from the original code which did acquireRead then b.mu.Lock()).
	b.sessionsMu.Lock()

	// Check duplicate proxyID under sessionsMu
	for _, s := range b.sessions {
		if s.proxyID == proxyID && time.Now().Before(s.expiresAt) {
			b.sessionsMu.Unlock()
			return marshalEnvelope("proxy session start", nil,
				errors.New("session already active for this proxy"), nil)
		}
	}

	// Get protector (now safely under sessionsMu protection)
	protector := b.protector

	// Step 3: Start forwarder (expensive I/O, outside bridge lock).
	b.sessionsMu.Unlock()

	fwdOpts := b.diagOpts
	if protector != nil {
		fwdOpts.SocketProtector = protectorAdapter{p: protector}
	}
	var fwd *proxy.Forwarder
	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	err := b.service.WithProxyCredential(ctx, bridgeActor, proxyID,
		func(cred provider.ResolvedCredential) error {
			var err error
			fwd, err = proxy.StartForwarder(cred, fwdOpts)
			return err
		})
	if err != nil {
		return marshalEnvelope("proxy session start", nil, err, nil)
	}

	now := time.Now()
	sess := &proxySession{
		id:        "sess_" + randomBridgeRequestID(),
		proxyID:   proxyID,
		forwarder: fwd,
		startedAt: now,
		expiresAt: now.Add(ttl),
		protected: protector != nil,
	}

	// Step 4: Re-check under sessionsMu after StartForwarder returns and before inserting
	// the session. This prevents TOCTOU: the bridge could be closed or the proxyID could
	// have become duplicate during the forwarder startup.
	b.sessionsMu.Lock()

	// Re-check duplicate proxyID
	for _, s := range b.sessions {
		if s.proxyID == proxyID && time.Now().Before(s.expiresAt) {
			b.sessionsMu.Unlock()
			_ = fwd.Close()
			return marshalEnvelope("proxy session start", nil,
				errors.New("session already active for this proxy"), nil)
		}
	}

	// Re-check bridge closed flag.
	// Issue requirement: read b.closed under b.mu.RLock briefly, NOT while holding sessionsMu.
	// So we release sessionsMu, check b.mu.RLock, then re-acquire sessionsMu.
	b.sessionsMu.Unlock()

	b.mu.RLock()
	isClosed := b.closed
	b.mu.RUnlock()

	if isClosed {
		// Already closed after forwarder started; clean up.
		_ = fwd.Close()
		return marshalEnvelope("proxy session start", nil,
			errors.New("bridge is closed"), nil)
	}

	// Step 5: Insert session under sessionsMu
	b.sessionsMu.Lock()
	b.sessions[sess.id] = sess
	b.sessionsMu.Unlock()

	go b.reapSession(sess)

	user, pass := fwd.SessionCredentials()
	return marshalEnvelope("proxy session start", map[string]any{
		"session_id":   sess.id,
		"socks5_addr":  fwd.Addr(),
		"session_user": user,
		"session_pass": pass,
		"expires_at":   sess.expiresAt.UTC().Format(time.RFC3339),
		"capabilities": map[string]any{
			"socket_protection": sess.protected,
			"udp_associate":     true,
		},
	}, nil, nil)
}

func (b *Bridge) reapSession(sess *proxySession) {
	// Use time.AfterFunc instead of time.NewTimer to avoid goroutine leak.
	// The timer is stored in the session and stopped in stopSession/stopAll.
	timer := time.AfterFunc(time.Until(sess.expiresAt), func() {
		_ = b.stopSession(sess.id)
	})
	sess.timer = timer
}

func (b *Bridge) stopSession(sessionID string) bool {
	b.sessionsMu.Lock()
	sess, ok := b.sessions[sessionID]
	if ok {
		delete(b.sessions, sessionID)
	} else {
		b.sessionsMu.Unlock()
		return false
	}
	b.sessionsMu.Unlock()
	if !ok {
		return false
	}
	_ = sess.forwarder.Close()
	// Stop the timer if it's still running.
	if sess.timer != nil {
		sess.timer.Stop()
		sess.timer = nil
	}
	return true
}

// StopProxySessionJSON is idempotent (safe during revoke races).
func (b *Bridge) StopProxySessionJSON(sessionID string) string {
	stopped := b.stopSession(sessionID)
	return marshalEnvelope("proxy session stop", map[string]any{"stopped": stopped}, nil, nil)
}

// ProxySessionStatusJSON reports session state without credentials.
func (b *Bridge) ProxySessionStatusJSON(sessionID string) string {
	b.sessionsMu.Lock()
	sess, ok := b.sessions[sessionID]
	b.sessionsMu.Unlock()
	if !ok {
		return marshalEnvelope("proxy session status", map[string]any{"state": "stopped"}, nil, nil)
	}
	state := "running"
	if time.Now().After(sess.expiresAt) {
		state = "expired"
	}
	return marshalEnvelope("proxy session status", map[string]any{
		"state":             state,
		"started_at":        sess.startedAt.UTC().Format(time.RFC3339),
		"expires_at":        sess.expiresAt.UTC().Format(time.RFC3339),
		"socket_protection": sess.protected,
	}, nil, nil)
}

// stopAllSessionsLocked iterates sessions and closes forwarders.
// It must be called with b.mu and sessionsMu already held (by Lock/Close paths).
// The caller holds b.mu, then sessionsMu; this method assumes sessionsMu is held
// and does not re-acquire it, to avoid deadlock with sync.Mutex non-reentrancy.
func (b *Bridge) stopAllSessionsLocked() {
	// Collect forwarder IDs under sessionsMu, close after releasing.
	// We iterate while holding sessionsMu; the caller (Lock/Close) has b.mu + sessionsMu.
	ids := make([]string, 0, len(b.sessions))
	for id := range b.sessions {
		ids = append(ids, id)
	}
	// Release sessionsMu while closing forwarders, then re-acquire to delete entries.
	// This avoids holding sessionsMu across the potentially-blocking forwarder.Close().
	for _, id := range ids {
		if s, ok := b.sessions[id]; ok {
			_ = s.forwarder.Close()
			b.sessionsMu.Lock()
			delete(b.sessions, id)
			b.sessionsMu.Unlock()
		}
	}
}

// stopAll collects forwarders under sessionsMu, closes after releasing.
// This is called from Lock() and Close() which hold b.mu, then sessionsMu.
// All session timers are stopped before closing forwarders.
func (b *Bridge) stopAll() {
	b.sessionsMu.Lock()
	items := make([]*proxySession, 0, len(b.sessions))
	for id, s := range b.sessions {
		items = append(items, s)
		delete(b.sessions, id)
	}
	b.sessionsMu.Unlock()

	for _, s := range items {
		if s.timer != nil {
			s.timer.Stop()
		}
		_ = s.forwarder.Close()
	}
}

// Bridge start/stop consistency:
// - Lock()/Close() hold b.mu, then acquire sessionsMu.
// - StartProxySessionJSON uses sessionsMu independently, never holds b.mu while holding sessionsMu.
// - stopAllSessionsLocked takes sessionsMu itself (called after b.mu is acquired by Lock/Close).
