package proxy

import (
	"context"
	"fmt"
	"sync"
	"time"

	"proxybridge/internal/core"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

const (
	DefaultSessionTTL = 5 * time.Minute
	MaxSessionTTL     = 30 * time.Minute
	MaxActiveSessions = 32
)

type activeSession struct {
	info       contracts.BrokerSessionInfo
	ownerActor string
	fwd        *Forwarder
	timer      *time.Timer
}

// SessionManager manages TTL-bound ephemeral local HTTP/SOCKS5 forwarder sessions for MCP/clients.
type SessionManager struct {
	mu       sync.Mutex
	opts     ForwarderOptions
	sessions map[string]*activeSession
	onExpire func(sessionID, proxyID, ownerActor string)
	expireWG sync.WaitGroup
}

// NewSessionManager creates a SessionManager implementing core.SessionBroker.
func NewSessionManager(opts ForwarderOptions) *SessionManager {
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 15 * time.Second
	}
	return &SessionManager{
		opts:     opts,
		sessions: make(map[string]*activeSession),
	}
}

// SetExpireHook registers an optional callback invoked when a session closes due to TTL expiry.
func (m *SessionManager) SetExpireHook(fn func(sessionID, proxyID, ownerActor string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onExpire = fn
}

// SetAllowedCIDRStrings updates the allowed egress CIDRs applied to newly opened sessions.
func (m *SessionManager) SetAllowedCIDRStrings(cidrs []string) {
	parsed := ParseCIDRStrings(cidrs)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opts.AllowedCIDRs = parsed
}

// OpenSession starts an authenticated ephemeral 127.0.0.1 forwarder bound to ttl.
func (m *SessionManager) OpenSession(
	ctx context.Context,
	proxyID string,
	ownerActor string,
	cred provider.ResolvedCredential,
	ttl time.Duration,
) (contracts.BrokerSessionInfo, error) {
	defer cred.Zero()
	if err := ctx.Err(); err != nil {
		return contracts.BrokerSessionInfo{}, err
	}
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	if ttl > MaxSessionTTL {
		ttl = MaxSessionTTL
	}

	m.mu.Lock()
	activeCount := len(m.sessions)
	opts := m.opts
	m.mu.Unlock()
	if activeCount >= MaxActiveSessions {
		return contracts.BrokerSessionInfo{}, pberrors.NewConflict("maximum concurrent broker sessions reached")
	}

	hexID, err := randomHex(12)
	if err != nil {
		return contracts.BrokerSessionInfo{}, pberrors.NewGeneral("failed generating session id", err)
	}
	sessionID := "sess_" + hexID

	fwd, err := StartForwarder(cred, opts)
	if err != nil {
		return contracts.BrokerSessionInfo{}, err
	}

	now := time.Now().UTC()
	info := contracts.BrokerSessionInfo{
		SessionID:     sessionID,
		ProxyID:       proxyID,
		LocalProxyURL: fwd.LocalProxyURL(),
		ListenAddr:    fwd.Addr(),
		Status:        "active",
		ExpiresAt:     now.Add(ttl),
	}

	m.mu.Lock()
	if len(m.sessions) >= MaxActiveSessions {
		m.mu.Unlock()
		_ = fwd.Close()
		return contracts.BrokerSessionInfo{}, pberrors.NewConflict("maximum concurrent broker sessions reached")
	}
	timer := time.AfterFunc(ttl, func() {
		m.expireWG.Add(1)
		defer m.expireWG.Done()
		m.expireSession(sessionID)
	})
	m.sessions[sessionID] = &activeSession{
		info:       info,
		ownerActor: ownerActor,
		fwd:        fwd,
		timer:      timer,
	}
	m.mu.Unlock()

	return info, nil
}

// LookupOwner returns the owner actor and proxy_id for an active session, or false if inactive.
func (m *SessionManager) LookupOwner(sessionID string) (core.BrokerSessionMeta, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok {
		return core.BrokerSessionMeta{}, false
	}
	return core.BrokerSessionMeta{
		SessionID:  s.info.SessionID,
		ProxyID:    s.info.ProxyID,
		OwnerActor: s.ownerActor,
		ExpiresAt:  s.info.ExpiresAt,
	}, true
}

// CloseSession closes an active ephemeral session and zeroes upstream credentials.
func (m *SessionManager) CloseSession(sessionID string) (contracts.BrokerSessionInfo, error) {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return contracts.BrokerSessionInfo{}, pberrors.NewNotFound(fmt.Sprintf("broker session %s not found or expired", sessionID))
	}
	delete(m.sessions, sessionID)
	if s.timer != nil {
		s.timer.Stop()
	}
	m.mu.Unlock()

	_ = s.fwd.Close()
	return contracts.BrokerSessionInfo{
		SessionID:  s.info.SessionID,
		ProxyID:    s.info.ProxyID,
		ListenAddr: s.info.ListenAddr,
		Status:     "closed",
		ExpiresAt:  s.info.ExpiresAt,
	}, nil
}

// CloseAll closes all active sessions cleanly (e.g., on MCP server shutdown)
// and waits for any in-flight expiry hooks to complete.
func (m *SessionManager) CloseAll() {
	m.mu.Lock()
	items := make([]*activeSession, 0, len(m.sessions))
	for id, s := range m.sessions {
		delete(m.sessions, id)
		if s.timer != nil {
			s.timer.Stop()
		}
		items = append(items, s)
	}
	m.mu.Unlock()

	for _, s := range items {
		_ = s.fwd.Close()
	}
	m.expireWG.Wait()
}

func (m *SessionManager) expireSession(sessionID string) {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return
	}
	delete(m.sessions, sessionID)
	hook := m.onExpire
	m.mu.Unlock()

	_ = s.fwd.Close()
	if hook != nil {
		hook(s.info.SessionID, s.info.ProxyID, s.ownerActor)
	}
}
