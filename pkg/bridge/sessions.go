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
	b.mu.Lock()
	defer b.mu.Unlock()
	b.protector = p
}

type proxySession struct {
	id        string
	proxyID   string
	forwarder *proxy.Forwarder
	startedAt time.Time
	expiresAt time.Time
	protected bool
}

type sessionOptions struct {
	TTLSeconds int64 `json:"ttl_seconds"`
}

const (
	defaultSessionTTL = 12 * time.Hour
	maxSessionTTL     = 24 * time.Hour
)

// StartProxySessionJSON starts a local authenticated proxy session for
// proxyID and returns only local session credentials (RFC-004 §4).
// Provider credentials never cross into Kotlin.
func (b *Bridge) StartProxySessionJSON(proxyID, optionsJSON string) string {
	release, errJSON := b.acquireRead("proxy session start")
	if errJSON != "" {
		return errJSON
	}
	defer release()

	var opts sessionOptions
	if strings.TrimSpace(optionsJSON) != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &opts); err != nil {
			return marshalEnvelope("proxy session start", nil, errors.New("invalid options json"), nil)
		}
	}
	ttl := defaultSessionTTL
	if opts.TTLSeconds > 0 {
		ttl = time.Duration(opts.TTLSeconds) * time.Second
		if ttl > maxSessionTTL {
			ttl = maxSessionTTL
		}
	}

	b.mu.Lock()
	if b.sessions == nil {
		b.sessions = map[string]*proxySession{}
	}
	for _, s := range b.sessions {
		if s.proxyID == proxyID && time.Now().Before(s.expiresAt) {
			b.mu.Unlock()
			return marshalEnvelope("proxy session start", nil,
				errors.New("session already active for this proxy"), nil)
		}
	}
	protector := b.protector
	b.mu.Unlock()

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
	b.mu.Lock()
	b.sessions[sess.id] = sess
	b.mu.Unlock()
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
	timer := time.NewTimer(time.Until(sess.expiresAt))
	defer timer.Stop()
	<-timer.C
	_ = b.stopSession(sess.id)
}

func (b *Bridge) stopSession(sessionID string) bool {
	b.mu.Lock()
	sess, ok := b.sessions[sessionID]
	if ok {
		delete(b.sessions, sessionID)
	}
	b.mu.Unlock()
	if !ok {
		return false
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
	b.mu.RLock()
	sess, ok := b.sessions[sessionID]
	b.mu.RUnlock()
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

// stopAllSessionsLocked requires b.mu held (Lock/Close paths).
func (b *Bridge) stopAllSessionsLocked() {
	for id, s := range b.sessions {
		_ = s.forwarder.Close()
		delete(b.sessions, id)
	}
}
