package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"proxybridge/internal/core"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

const schemaDDL = `
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS providers (
    id                TEXT PRIMARY KEY,
    kind              TEXT NOT NULL,
    display_name      TEXT NOT NULL,
    auth_ref          TEXT NOT NULL UNIQUE,
    capabilities_json TEXT NOT NULL DEFAULT '{}',
    status            TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'error')),
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_providers_kind ON providers(kind);

CREATE TABLE IF NOT EXISTS proxies (
    id                TEXT PRIMARY KEY,
    provider_id       TEXT NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    track             TEXT NOT NULL CHECK (track IN ('operator_api', 'hosted_proxy', 'sdk')),
    external_id       TEXT,
    correlation_tag   TEXT NOT NULL,
    protocol          TEXT NOT NULL CHECK (protocol IN ('http', 'https', 'socks5', 'wireguard', 'sdk')),
    location_code     TEXT NOT NULL DEFAULT '',
    label             TEXT NOT NULL DEFAULT '',
    cred_ref          TEXT UNIQUE,
    status            TEXT NOT NULL CHECK (status IN ('provisioning', 'active', 'deleting', 'deleted', 'drifted', 'error')),
    metadata_json     TEXT NOT NULL DEFAULT '{}',
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    UNIQUE (provider_id, correlation_tag)
);

CREATE INDEX IF NOT EXISTS idx_proxies_provider_status ON proxies(provider_id, status);
CREATE INDEX IF NOT EXISTS idx_proxies_external_id ON proxies(provider_id, external_id);

CREATE TABLE IF NOT EXISTS operation_journal (
    id                TEXT PRIMARY KEY,
    correlation_tag   TEXT NOT NULL UNIQUE,
    provider_id       TEXT NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    operation         TEXT NOT NULL,
    resource_kind     TEXT NOT NULL,
    external_id       TEXT,
    params_hash       TEXT NOT NULL,
    state             TEXT NOT NULL CHECK (state IN ('intent', 'sent', 'confirmed', 'reconciled', 'failed', 'aborted')),
    last_error_code   TEXT NOT NULL DEFAULT '',
    last_error_msg    TEXT NOT NULL DEFAULT '',
    attempt_count     INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    created_at        TEXT NOT NULL,
    sent_at           TEXT,
    confirmed_at      TEXT,
    updated_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_journal_provider_state ON operation_journal(provider_id, state);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id       TEXT PRIMARY KEY,
    action            TEXT NOT NULL,
    scope             TEXT NOT NULL CHECK (scope IN ('read', 'write', 'destructive')),
    target_ref        TEXT NOT NULL,
    params_hash       TEXT NOT NULL,
    requested_by      TEXT NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed', 'expired')),
    created_at        TEXT NOT NULL,
    expires_at        TEXT NOT NULL,
    decided_at        TEXT,
    consumed_at       TEXT,
    decision_note     TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_approvals_status_expires ON approvals(status, expires_at);

CREATE TABLE IF NOT EXISTS audit_log (
    seq               INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id          TEXT NOT NULL UNIQUE,
    timestamp         TEXT NOT NULL,
    actor             TEXT NOT NULL,
    command           TEXT NOT NULL,
    scope             TEXT NOT NULL CHECK (scope IN ('read', 'write', 'destructive')),
    action            TEXT NOT NULL,
    target_id         TEXT NOT NULL DEFAULT '',
    approval_id       TEXT NOT NULL DEFAULT '',
    outcome           TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'pending_approval', 'error')),
    details_json      TEXT NOT NULL DEFAULT '{}',
    prev_hash         TEXT NOT NULL,
    entry_hash        TEXT NOT NULL UNIQUE
);

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE prohibited');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: DELETE prohibited');
END;

CREATE TABLE IF NOT EXISTS profiles (
    id                        TEXT PRIMARY KEY,
    name                      TEXT NOT NULL UNIQUE,
    default_provider_id       TEXT REFERENCES providers(id) ON DELETE SET NULL,
    default_proxy_id          TEXT REFERENCES proxies(id) ON DELETE SET NULL,
    policy_mode               TEXT NOT NULL CHECK (policy_mode IN ('strict', 'interactive')),
    broker_mode               TEXT NOT NULL CHECK (broker_mode IN ('exec', 'ephemeral_forwarder')),
    allowed_egress_cidrs_json TEXT NOT NULL DEFAULT '[]',
    is_active                 INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0, 1)),
    created_at                TEXT NOT NULL,
    updated_at                TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_profiles_single_active
    ON profiles(is_active) WHERE is_active = 1;

CREATE TABLE IF NOT EXISTS diagnostics_runs (
    id             TEXT PRIMARY KEY,
    proxy_id       TEXT REFERENCES proxies(id) ON DELETE SET NULL,
    mode           TEXT NOT NULL CHECK (mode IN ('direct', 'proxy')),
    status         TEXT NOT NULL CHECK (status IN ('healthy', 'degraded', 'unreachable')),
    latency_avg_ms INTEGER NOT NULL DEFAULT 0,
    success_rate   REAL NOT NULL DEFAULT 0.0,
    exit_ip        TEXT NOT NULL DEFAULT '',
    error_summary  TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_diagnostics_runs_proxy_created
    ON diagnostics_runs(proxy_id, created_at DESC);
`

// SQLiteStore implements core.Repository, core.OperationJournal, policy.ApprovalStore, and audit.Store.
type SQLiteStore struct {
	mu   sync.Mutex
	db   *sql.DB
	path string
	now  func() time.Time
}

// OpenSQLite opens (or creates) a pure-Go SQLite database via modernc.org/sqlite,
// configures WAL mode + foreign keys, and applies the RFC-001 DDL.
func OpenSQLite(ctx context.Context, path string) (*SQLiteStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, pberrors.NewValidation("sqlite db path cannot be empty", nil)
	}

	isMemory := path == ":memory:" || strings.HasPrefix(path, "file::memory:")
	if !isMemory {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("storage: create db dir: %w", err)
		}
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600); err == nil {
			_ = f.Close()
		} else {
			return nil, fmt.Errorf("storage: create db file: %w", err)
		}
		_ = os.Chmod(path, 0o600)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("storage: open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	pragmas := []string{
		`PRAGMA foreign_keys = ON;`,
		`PRAGMA journal_mode = WAL;`,
		`PRAGMA busy_timeout = 5000;`,
		`PRAGMA synchronous = NORMAL;`,
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("storage: exec pragma %q: %w", p, err)
		}
	}

	if _, err := db.ExecContext(ctx, schemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: apply schema: %w", err)
	}

	if err := migrateProxiesProtocolCheck(ctx, db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: migrate proxies table: %w", err)
	}

	if !isMemory {
		enforceDBPermissions(path)
	}

	return &SQLiteStore{
		db:   db,
		path: path,
		now:  func() time.Time { return time.Now().UTC() },
	}, nil
}

// Close checkpoints the WAL (best-effort), closes the underlying SQLite connection,
// and ensures 0600 permissions on database files.
func (s *SQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != ":memory:" && !strings.HasPrefix(s.path, "file::memory:") {
		_, _ = s.db.ExecContext(context.Background(), `PRAGMA wal_checkpoint(TRUNCATE);`)
	}
	err := s.db.Close()
	if s.path != ":memory:" && !strings.HasPrefix(s.path, "file::memory:") {
		enforceDBPermissions(s.path)
	}
	return err
}

func enforceDBPermissions(dbPath string) {
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if _, err := os.Stat(p); err == nil {
			_ = os.Chmod(p, 0o600)
		}
	}
}

// DB exposes the underlying sql.DB for verification and tests.
func (s *SQLiteStore) DB() *sql.DB {
	return s.db
}

func (s *SQLiteStore) SaveProvider(ctx context.Context, rec core.ProviderRecord) error {
	capsJSON, err := json.Marshal(rec.Capabilities)
	if err != nil {
		return fmt.Errorf("storage: encode capabilities: %w", err)
	}
	now := s.now()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	if rec.Status == "" {
		rec.Status = "active"
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO providers (id, kind, display_name, auth_ref, capabilities_json, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			kind = excluded.kind,
			display_name = excluded.display_name,
			auth_ref = excluded.auth_ref,
			capabilities_json = excluded.capabilities_json,
			status = excluded.status,
			updated_at = excluded.updated_at
	`, rec.ID, rec.Kind, rec.DisplayName, rec.AuthRef, string(capsJSON), rec.Status, formatTS(rec.CreatedAt), formatTS(rec.UpdatedAt))
	return err
}

func (s *SQLiteStore) GetProvider(ctx context.Context, id string) (*core.ProviderRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, kind, display_name, auth_ref, capabilities_json, status, created_at, updated_at
		FROM providers WHERE id = ?
	`, id)
	rec, err := scanProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *SQLiteStore) ListProviders(ctx context.Context) ([]core.ProviderRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, kind, display_name, auth_ref, capabilities_json, status, created_at, updated_at
		FROM providers ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.ProviderRecord
	for rows.Next() {
		rec, err := scanProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) SaveProxy(ctx context.Context, rec core.ProxyRecord) error {
	now := s.now()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	if rec.MetadataJSON == "" {
		rec.MetadataJSON = "{}"
	}
	var extID sql.NullString
	if rec.ExternalID != "" {
		extID = sql.NullString{String: rec.ExternalID, Valid: true}
	}
	var credRef sql.NullString
	if rec.CredRef != "" {
		credRef = sql.NullString{String: rec.CredRef, Valid: true}
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO proxies (
			id, provider_id, track, external_id, correlation_tag, protocol,
			location_code, label, cred_ref, status, metadata_json, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.ID, rec.ProviderID, string(rec.Track), extID, rec.CorrelationTag, string(rec.Protocol),
		rec.LocationCode, rec.Label, credRef, rec.Status, rec.MetadataJSON, formatTS(rec.CreatedAt), formatTS(rec.UpdatedAt))
	return err
}

func (s *SQLiteStore) UpdateProxyStatus(ctx context.Context, id, status, externalID, credRef string) error {
	var extID sql.NullString
	if externalID != "" {
		extID = sql.NullString{String: externalID, Valid: true}
	}
	var cred sql.NullString
	if credRef != "" {
		cred = sql.NullString{String: credRef, Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE proxies
		SET status = ?, external_id = COALESCE(?, external_id), cred_ref = ?, updated_at = ?
		WHERE id = ?
	`, status, extID, cred, formatTS(s.now()), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return pberrors.NewNotFound("proxy not found")
	}
	return nil
}

func (s *SQLiteStore) UpdateProxyImported(ctx context.Context, id, status, externalID, credRef string, protocol provider.Protocol, label, metadataJSON string) error {
	var extID sql.NullString
	if externalID != "" {
		extID = sql.NullString{String: externalID, Valid: true}
	}
	var cred sql.NullString
	if credRef != "" {
		cred = sql.NullString{String: credRef, Valid: true}
	}
	if strings.TrimSpace(metadataJSON) == "" {
		metadataJSON = "{}"
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE proxies
		SET status = ?, external_id = COALESCE(?, external_id), cred_ref = ?,
		    protocol = ?, label = ?, metadata_json = ?, updated_at = ?
		WHERE id = ?
	`, status, extID, cred, string(protocol), label, metadataJSON, formatTS(s.now()), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return pberrors.NewNotFound("proxy not found")
	}
	return nil
}

func (s *SQLiteStore) GetProxy(ctx context.Context, id string) (*core.ProxyRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, provider_id, track, external_id, correlation_tag, protocol,
		       location_code, label, cred_ref, status, metadata_json, created_at, updated_at
		FROM proxies WHERE id = ?
	`, id)
	rec, err := scanProxy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *SQLiteStore) ListProxies(ctx context.Context, providerID string) ([]core.ProxyRecord, error) {
	var rows *sql.Rows
	var err error
	if providerID != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, provider_id, track, external_id, correlation_tag, protocol,
			       location_code, label, cred_ref, status, metadata_json, created_at, updated_at
			FROM proxies WHERE provider_id = ? ORDER BY created_at ASC, id ASC
		`, providerID)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, provider_id, track, external_id, correlation_tag, protocol,
			       location_code, label, cred_ref, status, metadata_json, created_at, updated_at
			FROM proxies ORDER BY created_at ASC, id ASC
		`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.ProxyRecord
	for rows.Next() {
		rec, err := scanProxy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetActiveProfile(ctx context.Context) (*core.ProfileRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, default_provider_id, default_proxy_id, policy_mode, broker_mode,
		       allowed_egress_cidrs_json, is_active, created_at, updated_at
		FROM profiles WHERE is_active = 1 LIMIT 1
	`)
	var rec core.ProfileRecord
	var defProv, defProxy sql.NullString
	var cidrsJSON, createdStr, updatedStr string
	var activeInt int
	err := row.Scan(
		&rec.ID, &rec.Name, &defProv, &defProxy, &rec.PolicyMode, &rec.BrokerMode,
		&cidrsJSON, &activeInt, &createdStr, &updatedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec.DefaultProviderID = defProv.String
	rec.DefaultProxyID = defProxy.String
	rec.IsActive = activeInt == 1
	_ = json.Unmarshal([]byte(cidrsJSON), &rec.AllowedEgressCIDRs)
	rec.CreatedAt, _ = parseTS(createdStr)
	rec.UpdatedAt, _ = parseTS(updatedStr)
	return &rec, nil
}

func (s *SQLiteStore) SaveProfile(ctx context.Context, rec core.ProfileRecord) error {
	cidrsJSON, err := json.Marshal(rec.AllowedEgressCIDRs)
	if err != nil {
		return err
	}
	if rec.AllowedEgressCIDRs == nil {
		cidrsJSON = []byte("[]")
	}
	now := s.now()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	var defProv, defProxy sql.NullString
	if rec.DefaultProviderID != "" {
		defProv = sql.NullString{String: rec.DefaultProviderID, Valid: true}
	}
	if rec.DefaultProxyID != "" {
		defProxy = sql.NullString{String: rec.DefaultProxyID, Valid: true}
	}
	active := 0
	if rec.IsActive {
		active = 1
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO profiles (
			id, name, default_provider_id, default_proxy_id, policy_mode, broker_mode,
			allowed_egress_cidrs_json, is_active, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			default_provider_id = excluded.default_provider_id,
			default_proxy_id = excluded.default_proxy_id,
			policy_mode = excluded.policy_mode,
			broker_mode = excluded.broker_mode,
			allowed_egress_cidrs_json = excluded.allowed_egress_cidrs_json,
			is_active = excluded.is_active,
			updated_at = excluded.updated_at
	`, rec.ID, rec.Name, defProv, defProxy, rec.PolicyMode, rec.BrokerMode, string(cidrsJSON), active, formatTS(rec.CreatedAt), formatTS(rec.UpdatedAt))
	return err
}

func (s *SQLiteStore) ListApprovals(ctx context.Context, status string) ([]core.ApprovalRecord, error) {
	query := `
		SELECT approval_id, action, scope, target_ref, params_hash, requested_by,
		       status, created_at, expires_at, decided_at, consumed_at, decision_note
		FROM approvals`
	var args []any
	if strings.TrimSpace(status) != "" {
		query += ` WHERE status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.ApprovalRecord
	for rows.Next() {
		var rec core.ApprovalRecord
		var scopeStr, createdStr, expiresStr string
		var decidedStr, consumedStr sql.NullString
		if err := rows.Scan(
			&rec.ApprovalID, &rec.Action, &scopeStr, &rec.TargetRef, &rec.ParamsHash, &rec.RequestedBy,
			&rec.Status, &createdStr, &expiresStr, &decidedStr, &consumedStr, &rec.DecisionNote,
		); err != nil {
			return nil, err
		}
		rec.Scope = contracts.Scope(scopeStr)
		rec.CreatedAt, _ = parseTS(createdStr)
		rec.ExpiresAt, _ = parseTS(expiresStr)
		if decidedStr.Valid {
			t, _ := parseTS(decidedStr.String)
			rec.DecidedAt = &t
		}
		if consumedStr.Valid {
			t, _ := parseTS(consumedStr.String)
			rec.ConsumedAt = &t
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CountPendingApprovals(ctx context.Context, now time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM approvals WHERE status = 'pending' AND expires_at > ?
	`, formatTS(now)).Scan(&count)
	return count, err
}

func (s *SQLiteStore) SaveDiagnosticsRun(ctx context.Context, rec core.DiagnosticsRunRecord) error {
	now := s.now()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	var pxID sql.NullString
	if strings.TrimSpace(rec.ProxyID) != "" {
		pxID = sql.NullString{String: rec.ProxyID, Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO diagnostics_runs (
			id, proxy_id, mode, status, latency_avg_ms, success_rate, exit_ip, error_summary, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.ID, pxID, rec.Mode, rec.Status, rec.LatencyAvgMS, rec.SuccessRate, rec.ExitIP, rec.ErrorSummary, formatTS(rec.CreatedAt))
	return err
}

func (s *SQLiteStore) ListDiagnosticsRuns(ctx context.Context, proxyID string, limit int) ([]core.DiagnosticsRunRecord, error) {
	if limit <= 0 {
		limit = 20
	} else if limit > 200 {
		limit = 200
	}
	query := `
		SELECT id, proxy_id, mode, status, latency_avg_ms, success_rate, exit_ip, error_summary, created_at
		FROM diagnostics_runs`
	var args []any
	if strings.TrimSpace(proxyID) != "" {
		query += ` WHERE proxy_id = ?`
		args = append(args, proxyID)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.DiagnosticsRunRecord
	for rows.Next() {
		var rec core.DiagnosticsRunRecord
		var pxID sql.NullString
		var createdStr string
		if err := rows.Scan(
			&rec.ID, &pxID, &rec.Mode, &rec.Status, &rec.LatencyAvgMS,
			&rec.SuccessRate, &rec.ExitIP, &rec.ErrorSummary, &createdStr,
		); err != nil {
			return nil, err
		}
		rec.ProxyID = pxID.String
		rec.CreatedAt, _ = parseTS(createdStr)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// --- OperationJournal implementation ---

func (s *SQLiteStore) BeginIntent(ctx context.Context, input core.JournalIntentInput) (core.JournalEntry, error) {
	now := s.now()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO operation_journal (
			id, correlation_tag, provider_id, operation, resource_kind, params_hash,
			state, attempt_count, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, 'intent', 0, ?, ?)
	`, input.ID, input.CorrelationTag, input.ProviderID, input.Operation, input.ResourceKind, input.ParamsHash, formatTS(now), formatTS(now))
	if err != nil {
		return core.JournalEntry{}, err
	}
	return core.JournalEntry{
		ID:             input.ID,
		CorrelationTag: input.CorrelationTag,
		ProviderID:     input.ProviderID,
		Operation:      input.Operation,
		ResourceKind:   input.ResourceKind,
		ParamsHash:     input.ParamsHash,
		State:          core.JournalIntent,
		AttemptCount:   0,
		CreatedAt:      now,
		UpdatedAt:      now,
	}, nil
}

func (s *SQLiteStore) MarkSent(ctx context.Context, id string) error {
	now := formatTS(s.now())
	res, err := s.db.ExecContext(ctx, `
		UPDATE operation_journal
		SET state = 'sent', attempt_count = attempt_count + 1, sent_at = ?, updated_at = ?
		WHERE id = ? AND state IN ('intent', 'sent')
	`, now, now, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return pberrors.NewConflict("journal entry not in intent/sent state")
	}
	return nil
}

func (s *SQLiteStore) MarkConfirmed(ctx context.Context, id string, externalID string, reconciled bool) error {
	state := string(core.JournalConfirmed)
	if reconciled {
		state = string(core.JournalReconciled)
	}
	now := formatTS(s.now())
	var ext sql.NullString
	if externalID != "" {
		ext = sql.NullString{String: externalID, Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE operation_journal
		SET state = ?, external_id = ?, confirmed_at = ?, updated_at = ?
		WHERE id = ? AND state IN ('intent', 'sent')
	`, state, ext, now, now, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return pberrors.NewConflict("journal entry cannot transition to confirmed")
	}
	return nil
}

func (s *SQLiteStore) MarkFailed(ctx context.Context, id string, errCode string, sanitizedMsg string) error {
	now := formatTS(s.now())
	res, err := s.db.ExecContext(ctx, `
		UPDATE operation_journal
		SET state = 'failed', last_error_code = ?, last_error_msg = ?, updated_at = ?
		WHERE id = ? AND state IN ('intent', 'sent')
	`, errCode, sanitizedMsg, now, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return pberrors.NewConflict("journal entry cannot transition to failed")
	}
	return nil
}

func (s *SQLiteStore) MarkAborted(ctx context.Context, id string, reason string) error {
	now := formatTS(s.now())
	res, err := s.db.ExecContext(ctx, `
		UPDATE operation_journal
		SET state = 'aborted', last_error_msg = ?, updated_at = ?
		WHERE id = ? AND state IN ('intent', 'sent')
	`, reason, now, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return pberrors.NewConflict("journal entry cannot transition to aborted")
	}
	return nil
}

func (s *SQLiteStore) FindByCorrelationTag(ctx context.Context, providerID string, tag string) (*core.JournalEntry, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, correlation_tag, provider_id, operation, resource_kind, external_id,
		       params_hash, state, last_error_code, last_error_msg, attempt_count,
		       created_at, sent_at, confirmed_at, updated_at
		FROM operation_journal
		WHERE provider_id = ? AND correlation_tag = ?
	`, providerID, tag)
	entry, err := scanJournal(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &entry, nil
}

func (s *SQLiteStore) ListPendingReconciliation(ctx context.Context, providerID string) ([]core.JournalEntry, error) {
	var rows *sql.Rows
	var err error
	if providerID != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, correlation_tag, provider_id, operation, resource_kind, external_id,
			       params_hash, state, last_error_code, last_error_msg, attempt_count,
			       created_at, sent_at, confirmed_at, updated_at
			FROM operation_journal
			WHERE provider_id = ? AND state IN ('intent', 'sent')
			ORDER BY created_at ASC
		`, providerID)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, correlation_tag, provider_id, operation, resource_kind, external_id,
			       params_hash, state, last_error_code, last_error_msg, attempt_count,
			       created_at, sent_at, confirmed_at, updated_at
			FROM operation_journal
			WHERE state IN ('intent', 'sent')
			ORDER BY created_at ASC
		`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.JournalEntry
	for rows.Next() {
		entry, err := scanJournal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

// --- ApprovalStore implementation ---

func (s *SQLiteStore) CreateApproval(ctx context.Context, rec core.ApprovalRecord) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO approvals (
			approval_id, action, scope, target_ref, params_hash, requested_by,
			status, created_at, expires_at, decision_note
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.ApprovalID, rec.Action, string(rec.Scope), rec.TargetRef, rec.ParamsHash, rec.RequestedBy,
		rec.Status, formatTS(rec.CreatedAt), formatTS(rec.ExpiresAt), rec.DecisionNote)
	return err
}

func (s *SQLiteStore) GetApproval(ctx context.Context, approvalID string) (*core.ApprovalRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT approval_id, action, scope, target_ref, params_hash, requested_by,
		       status, created_at, expires_at, decided_at, consumed_at, decision_note
		FROM approvals WHERE approval_id = ?
	`, approvalID)
	var rec core.ApprovalRecord
	var scopeStr, createdStr, expiresStr string
	var decidedStr, consumedStr sql.NullString
	err := row.Scan(
		&rec.ApprovalID, &rec.Action, &scopeStr, &rec.TargetRef, &rec.ParamsHash, &rec.RequestedBy,
		&rec.Status, &createdStr, &expiresStr, &decidedStr, &consumedStr, &rec.DecisionNote,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec.Scope = contracts.Scope(scopeStr)
	rec.CreatedAt, _ = parseTS(createdStr)
	rec.ExpiresAt, _ = parseTS(expiresStr)
	if decidedStr.Valid {
		t, _ := parseTS(decidedStr.String)
		rec.DecidedAt = &t
	}
	if consumedStr.Valid {
		t, _ := parseTS(consumedStr.String)
		rec.ConsumedAt = &t
	}
	return &rec, nil
}

func (s *SQLiteStore) UpdateApprovalDecision(ctx context.Context, approvalID, status, note string, decidedAt time.Time) error {
	decidedStr := formatTS(decidedAt)
	res, err := s.db.ExecContext(ctx, `
		UPDATE approvals
		SET status = ?, decided_at = ?, decision_note = ?
		WHERE approval_id = ? AND status = 'pending' AND expires_at > ?
	`, status, decidedStr, note, approvalID, decidedStr)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return pberrors.NewApprovalInvalid("approval is no longer pending or expired")
	}
	return nil
}

func (s *SQLiteStore) ConsumeApprovalAtomic(ctx context.Context, approvalID, expectedParamsHash string, now time.Time) (bool, error) {
	nowStr := formatTS(now)
	res, err := s.db.ExecContext(ctx, `
		UPDATE approvals
		SET status = 'consumed', consumed_at = ?
		WHERE approval_id = ? AND status = 'approved' AND params_hash = ? AND expires_at > ?
	`, nowStr, approvalID, expectedParamsHash, nowStr)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *SQLiteStore) ExpireApproval(ctx context.Context, approvalID string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE approvals SET status = 'expired'
		WHERE approval_id = ? AND status IN ('pending', 'approved')
	`, approvalID)
	return err
}

// --- AuditStore implementation ---

func (s *SQLiteStore) AppendAuditRecord(
	ctx context.Context,
	event core.AuditEvent,
	hashFn func(seq int64, prevHash string, normalized core.AuditEvent) string,
) (core.AuditRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return core.AuditRecord{}, err
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE;`); err != nil {
		return core.AuditRecord{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK;`)
		}
	}()

	var lastSeq int64
	prevHash := strings.Repeat("0", 64)
	err = conn.QueryRowContext(ctx, `SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&lastSeq, &prevHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return core.AuditRecord{}, err
	}

	nextSeq := lastSeq + 1
	norm := event
	if norm.Timestamp.IsZero() {
		norm.Timestamp = s.now()
	}
	norm.Timestamp = norm.Timestamp.UTC()
	tsStr := formatTS(norm.Timestamp)
	parsedTS, pErr := parseTS(tsStr)
	if pErr != nil {
		return core.AuditRecord{}, pErr
	}
	norm.Timestamp = parsedTS

	entryHash := hashFn(nextSeq, prevHash, norm)

	_, err = conn.ExecContext(ctx, `
		INSERT INTO audit_log (
			seq, event_id, timestamp, actor, command, scope, action,
			target_id, approval_id, outcome, details_json, prev_hash, entry_hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, nextSeq, norm.EventID, tsStr, norm.Actor, norm.Command, string(norm.Scope), norm.Action,
		norm.TargetID, norm.ApprovalID, norm.Outcome, norm.DetailsJSON, prevHash, entryHash)
	if err != nil {
		return core.AuditRecord{}, err
	}

	if _, err := conn.ExecContext(ctx, `COMMIT;`); err != nil {
		return core.AuditRecord{}, err
	}
	committed = true

	return core.AuditRecord{
		Seq:        nextSeq,
		AuditEvent: norm,
		PrevHash:   prevHash,
		EntryHash:  entryHash,
	}, nil
}

// StreamAuditRecords iterates audit_log rows in seq ASC order with O(1) memory overhead.
func (s *SQLiteStore) StreamAuditRecords(ctx context.Context, fn func(core.AuditRecord) error) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT seq, event_id, timestamp, actor, command, scope, action,
		       target_id, approval_id, outcome, details_json, prev_hash, entry_hash
		FROM audit_log ORDER BY seq ASC
	`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanAuditRow(rows)
		if err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *SQLiteStore) ListAllAuditRecords(ctx context.Context) ([]core.AuditRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT seq, event_id, timestamp, actor, command, scope, action,
		       target_id, approval_id, outcome, details_json, prev_hash, entry_hash
		FROM audit_log ORDER BY seq ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditRows(rows)
}

func (s *SQLiteStore) QueryAuditRecords(ctx context.Context, filter core.AuditFilter) ([]core.AuditRecord, error) {
	query := `
		SELECT seq, event_id, timestamp, actor, command, scope, action,
		       target_id, approval_id, outcome, details_json, prev_hash, entry_hash
		FROM audit_log WHERE seq >= ?`
	args := []any{filter.SinceSeq}
	if filter.Action != "" {
		query += ` AND action = ?`
		args = append(args, filter.Action)
	}
	if filter.Outcome != "" {
		query += ` AND outcome = ?`
		args = append(args, filter.Outcome)
	}
	query += ` ORDER BY seq ASC`
	if filter.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, filter.Limit)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditRows(rows)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanProvider(row rowScanner) (core.ProviderRecord, error) {
	var rec core.ProviderRecord
	var capsJSON, createdStr, updatedStr string
	if err := row.Scan(
		&rec.ID, &rec.Kind, &rec.DisplayName, &rec.AuthRef,
		&capsJSON, &rec.Status, &createdStr, &updatedStr,
	); err != nil {
		return core.ProviderRecord{}, err
	}
	_ = json.Unmarshal([]byte(capsJSON), &rec.Capabilities)
	rec.CreatedAt, _ = parseTS(createdStr)
	rec.UpdatedAt, _ = parseTS(updatedStr)
	return rec, nil
}

func scanProxy(row rowScanner) (core.ProxyRecord, error) {
	var rec core.ProxyRecord
	var trackStr, protoStr, createdStr, updatedStr string
	var extID, credRef sql.NullString
	if err := row.Scan(
		&rec.ID, &rec.ProviderID, &trackStr, &extID, &rec.CorrelationTag, &protoStr,
		&rec.LocationCode, &rec.Label, &credRef, &rec.Status, &rec.MetadataJSON,
		&createdStr, &updatedStr,
	); err != nil {
		return core.ProxyRecord{}, err
	}
	rec.Track = provider.Track(trackStr)
	rec.Protocol = provider.Protocol(protoStr)
	rec.ExternalID = extID.String
	rec.CredRef = credRef.String
	rec.CreatedAt, _ = parseTS(createdStr)
	rec.UpdatedAt, _ = parseTS(updatedStr)
	return rec, nil
}

func scanJournal(row rowScanner) (core.JournalEntry, error) {
	var e core.JournalEntry
	var extID, sentStr, confStr sql.NullString
	var stateStr, createdStr, updatedStr string
	if err := row.Scan(
		&e.ID, &e.CorrelationTag, &e.ProviderID, &e.Operation, &e.ResourceKind, &extID,
		&e.ParamsHash, &stateStr, &e.LastErrorCode, &e.LastErrorMsg, &e.AttemptCount,
		&createdStr, &sentStr, &confStr, &updatedStr,
	); err != nil {
		return core.JournalEntry{}, err
	}
	e.ExternalID = extID.String
	e.State = core.JournalState(stateStr)
	e.CreatedAt, _ = parseTS(createdStr)
	e.UpdatedAt, _ = parseTS(updatedStr)
	if sentStr.Valid {
		t, _ := parseTS(sentStr.String)
		e.SentAt = &t
	}
	if confStr.Valid {
		t, _ := parseTS(confStr.String)
		e.ConfirmedAt = &t
	}
	return e, nil
}

func scanAuditRow(row rowScanner) (core.AuditRecord, error) {
	var r core.AuditRecord
	var tsStr, scopeStr string
	if err := row.Scan(
		&r.Seq, &r.EventID, &tsStr, &r.Actor, &r.Command, &scopeStr, &r.Action,
		&r.TargetID, &r.ApprovalID, &r.Outcome, &r.DetailsJSON, &r.PrevHash, &r.EntryHash,
	); err != nil {
		return core.AuditRecord{}, err
	}
	r.Scope = contracts.Scope(scopeStr)
	ts, err := parseTS(tsStr)
	if err != nil {
		return core.AuditRecord{}, fmt.Errorf("storage: corrupt audit timestamp at seq %d: %w", r.Seq, err)
	}
	r.Timestamp = ts
	return r, nil
}

func scanAuditRows(rows *sql.Rows) ([]core.AuditRecord, error) {
	var out []core.AuditRecord
	for rows.Next() {
		r, err := scanAuditRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func formatTS(t time.Time) string {
	return t.UTC().Format(contracts.TimestampLayout())
}

func parseTS(raw string) (time.Time, error) {
	if t, err := time.Parse(contracts.TimestampLayout(), raw); err == nil {
		return t.UTC(), nil
	}
	return time.Parse(time.RFC3339Nano, raw)
}

func migrateProxiesProtocolCheck(ctx context.Context, db *sql.DB) error {
	var createSQL string
	err := db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='proxies'`).Scan(&createSQL)
	if err != nil {
		return err
	}
	if strings.Contains(createSQL, "('http', 'https'") {
		return nil
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF;`); err != nil {
		return err
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), `PRAGMA foreign_keys = ON;`)
	}()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE;`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK;`)
		}
	}()

	stmts := []string{
		`CREATE TABLE proxies_new (
			id                TEXT PRIMARY KEY,
			provider_id       TEXT NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
			track             TEXT NOT NULL CHECK (track IN ('operator_api', 'hosted_proxy', 'sdk')),
			external_id       TEXT,
			correlation_tag   TEXT NOT NULL,
			protocol          TEXT NOT NULL CHECK (protocol IN ('http', 'https', 'socks5', 'wireguard', 'sdk')),
			location_code     TEXT NOT NULL DEFAULT '',
			label             TEXT NOT NULL DEFAULT '',
			cred_ref          TEXT UNIQUE,
			status            TEXT NOT NULL CHECK (status IN ('provisioning', 'active', 'deleting', 'deleted', 'drifted', 'error')),
			metadata_json     TEXT NOT NULL DEFAULT '{}',
			created_at        TEXT NOT NULL,
			updated_at        TEXT NOT NULL,
			UNIQUE (provider_id, correlation_tag)
		);`,
		`INSERT INTO proxies_new SELECT id, provider_id, track, external_id, correlation_tag, protocol, location_code, label, cred_ref, status, metadata_json, created_at, updated_at FROM proxies;`,
		`DROP TABLE proxies;`,
		`ALTER TABLE proxies_new RENAME TO proxies;`,
		`CREATE INDEX IF NOT EXISTS idx_proxies_provider_status ON proxies(provider_id, status);`,
		`CREATE INDEX IF NOT EXISTS idx_proxies_external_id ON proxies(provider_id, external_id);`,
	}
	for _, stmt := range stmts {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, `COMMIT;`); err != nil {
		return err
	}
	committed = true
	return nil
}
