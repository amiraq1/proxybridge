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
// The final insert is atomic under sessionsMu: re-checks duplicate proxyID and
// checks the accepting flag set by Lock()/Close() before inserting, so no new
// session can be started after Lock/Close begins draining.
//
// Sessions timer is created synchronously (see createSessionTimer) so that
// sess.timer is valid before the session is published in the map, and only
// sess.timer is touched under sessionsMu (stopSession/stopAll drain under
// sessionsMu, capture timer, stop it after unlocking).
func (b *Bridge) StartProxySessionJSON(proxyID, optionsJSON string) string {
	// Step 1: Quick closed check under b.mu.RLock (not sessionsMu, to avoid deadlock
	// with the later sessionsMu acquisition pattern).
	b.mu.RLock()
	if b == nil || b.closed {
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

	// Step 2: Use sessionsMu for all session+protector operations.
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
	// udp_associate capability: only true when the upstream credential is a
	// SOCKS5 proxy (socks5/socks5h), per RFC-004 §5 and the PR-05 requirement.
	var udpAssociate bool
	ctx, cancel := context.WithTimeout(context.Background(), localOpTimeout)
	defer cancel()
	err := b.service.WithProxyCredential(ctx, bridgeActor, proxyID,
		func(cred provider.ResolvedCredential) error {
			var err error
			fwd, err = proxy.StartForwarder(cred, fwdOpts)
			if cred.Protocol == provider.ProtocolSOCKS5 {
				udpAssociate = true
			}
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
	// Create timer synchronously before publishing the session in the map.
	// This avoids the goroutine leak from reapSession and ensures sess.timer
	// is valid before the session is visible in b.sessions, and only sess.timer
	// is touched under sessionsMu (stopSession/stopAll drain under sessionsMu).
	sess.timer = b.createSessionTimer(sess)

	// Step 4: Re-check under sessionsMu after StartForwarder returns and before inserting
	// the session. This prevents TOCTOU: the bridge could be closed or the proxyID could
	// have become duplicate during the forwarder startup. Also check the accepting
	// flag guarded by sessionsMu that Lock()/Close() set before draining.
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

	// Check accepting flag: Lock()/Close() set accepting=false under sessionsMu
	// before draining, so no new session can insert after they begin draining.
	if !b.accepting {
		b.sessionsMu.Unlock()
		_ = fwd.Close()
		return marshalEnvelope("proxy session start", nil,
			errors.New("bridge is not accepting new sessions"), nil)
	}

	// Step 5: Insert session under sessionsAtomically
	b.sessions[sess.id] = sess
	b.sessionsMu.Unlock()

	// Do NOT start a goroutine; the timer was created synchronously above.

	user, pass := fwd.SessionCredentials()
	return marshalEnvelope("proxy session start", map[string]any{
		"session_id":   sess.id,
		"socks5_addr":  fwd.Addr(),
		"session_user": user,
		"session_pass": pass,
		"expires_at":   sess.expiresAt.UTC().Format(time.RFC3339),
		"capabilities": map[string]any{
			"socket_protection": sess.protected,
			"udp_associate":     udpAssociate,
		},
	}, nil, nil)
}

// reapSession creates a synchronous TTL timer for the session.
// The timer is stored in sess.timer before the session is published in the map,
// and is only touched under sessionsMu (stopSession/stopAll drain under sessionsMu,
// capture timer, stop it after unlocking).
func (b *Bridge) createSessionTimer(sess *proxySession) *time.Timer {
	return time.AfterFunc(time.Until(sess.expiresAt), func() {
		_ = b.stopSession(sess.id)
	})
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
	// Capture timer under sessionsMu, stop after unlocking to avoid holding
	// the lock across potentially-blocking timer operations.
	timer := sess.timer
	sess.timer = nil
	b.sessionsMu.Unlock()
	// Stop the timer after unlocking.
	if timer != nil {
		timer.Stop()
	}
	_ = sess.forwarder.Close()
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

// Bridge start/stop consistency:
// - Lock()/Close() drain all sessions inline (collect+delete under sessionsMu,
//   then stop timers and close forwarders outside the lock) to avoid deadlock
//   with Go's non-reentrant Mutex and to prevent TOCTOU races.
// - StartProxySessionJSON uses sessionsMu independently, never holds b.mu
//   while holding sessionsMu.
// - The accepting flag (set by Lock()/Close() under sessionsMu) prevents new
//   session insertion when the bridge is locked or closed.
