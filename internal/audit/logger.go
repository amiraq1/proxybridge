package audit

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"proxybridge/internal/core"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
)

type AuditEvent = core.AuditEvent
type AuditRecord = core.AuditRecord
type AuditFilter = core.AuditFilter
type ChainVerification = core.ChainVerification

// GenesisPrevHash is the 64-zero prev_hash used for seq=1 in audit_log.
var GenesisPrevHash = strings.Repeat("0", 64)

// AuditLogger writes and verifies an append-only, SHA-256 hash-chained audit trail.
type AuditLogger interface {
	Append(ctx context.Context, event AuditEvent) (AuditRecord, error)
	VerifyChain(ctx context.Context) (ChainVerification, error)
	Query(ctx context.Context, filter AuditFilter) ([]AuditRecord, error)
}

// Store defines the persistence operations required by Logger.
type Store interface {
	AppendAuditRecord(ctx context.Context, event AuditEvent, hashFn func(seq int64, prevHash string, normalized AuditEvent) string) (AuditRecord, error)
	ListAllAuditRecords(ctx context.Context) ([]AuditRecord, error)
	QueryAuditRecords(ctx context.Context, filter AuditFilter) ([]AuditRecord, error)
}

// Logger implements AuditLogger using a transactional SQLite audit store.
type Logger struct {
	store Store
}

// NewLogger constructs an AuditLogger backed by store.
func NewLogger(store Store) *Logger {
	return &Logger{store: store}
}

// Append persists event atomically in the hash chain after normalizing and validating fields.
func (l *Logger) Append(ctx context.Context, event AuditEvent) (AuditRecord, error) {
	if l == nil || l.store == nil {
		return AuditRecord{}, pberrors.NewGeneral("audit store not configured", nil)
	}
	if !event.Scope.Valid() {
		return AuditRecord{}, pberrors.NewValidation("invalid audit scope", nil)
	}
	if strings.TrimSpace(event.Action) == "" || strings.TrimSpace(event.Actor) == "" {
		return AuditRecord{}, pberrors.NewValidation("audit actor and action are required", nil)
	}
	if !validOutcome(event.Outcome) {
		return AuditRecord{}, pberrors.NewValidation("invalid audit outcome", nil)
	}

	event.Timestamp = event.Timestamp.UTC()
	if strings.TrimSpace(event.DetailsJSON) == "" {
		event.DetailsJSON = "{}"
	} else if !json.Valid([]byte(event.DetailsJSON)) {
		return AuditRecord{}, pberrors.NewValidation("audit details_json must be valid JSON", nil)
	}

	return l.store.AppendAuditRecord(ctx, event, func(seq int64, prevHash string, norm AuditEvent) string {
		return ComputeEntryHash(seq, prevHash, norm)
	})
}

// VerifyChain walks every audit_log row in seq order and validates seq continuity,
// prev_hash linkage, and SHA-256 entry_hash integrity.
func (l *Logger) VerifyChain(ctx context.Context) (ChainVerification, error) {
	if l == nil || l.store == nil {
		return ChainVerification{}, pberrors.NewGeneral("audit store not configured", nil)
	}
	rows, err := l.store.ListAllAuditRecords(ctx)
	if err != nil {
		return ChainVerification{}, err
	}
	if len(rows) == 0 {
		return ChainVerification{
			Valid:        true,
			CheckedCount: 0,
			LastSeq:      0,
		}, nil
	}

	expectedSeq := int64(1)
	expectedPrev := GenesisPrevHash

	for _, r := range rows {
		if r.Seq != expectedSeq {
			seq := r.Seq
			return ChainVerification{
				Valid:         false,
				CheckedCount:  expectedSeq - 1,
				LastSeq:       expectedSeq - 1,
				BrokenAtSeq:   &seq,
				FailureReason: fmt.Sprintf("sequence gap or mismatch: expected %d, got %d", expectedSeq, r.Seq),
			}, nil
		}
		if r.PrevHash != expectedPrev {
			seq := r.Seq
			return ChainVerification{
				Valid:         false,
				CheckedCount:  expectedSeq - 1,
				LastSeq:       expectedSeq - 1,
				BrokenAtSeq:   &seq,
				FailureReason: "prev_hash linkage mismatch",
			}, nil
		}
		expectedHash := ComputeEntryHash(r.Seq, r.PrevHash, r.AuditEvent)
		if r.EntryHash != expectedHash {
			seq := r.Seq
			return ChainVerification{
				Valid:         false,
				CheckedCount:  expectedSeq - 1,
				LastSeq:       expectedSeq - 1,
				BrokenAtSeq:   &seq,
				FailureReason: "entry_hash checksum mismatch (record modified)",
			}, nil
		}
		expectedPrev = r.EntryHash
		expectedSeq++
	}

	last := rows[len(rows)-1]
	return ChainVerification{
		Valid:         true,
		CheckedCount:  int64(len(rows)),
		LastSeq:       last.Seq,
		LastEntryHash: last.EntryHash,
	}, nil
}

func (l *Logger) Query(ctx context.Context, filter AuditFilter) ([]AuditRecord, error) {
	if l == nil || l.store == nil {
		return nil, errors.New("audit store not configured")
	}
	return l.store.QueryAuditRecords(ctx, filter)
}

// ComputeEntryHash calculates the canonical length-prefixed SHA-256 digest for an audit row.
func ComputeEntryHash(seq int64, prevHash string, ev AuditEvent) string {
	h := sha256.New()

	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], uint64(seq))
	h.Write(seqBuf[:])

	writeLenPrefixed(h, ev.EventID)
	writeLenPrefixed(h, ev.Timestamp.UTC().Format(contracts.TimestampLayout()))
	writeLenPrefixed(h, ev.Actor)
	writeLenPrefixed(h, ev.Command)
	writeLenPrefixed(h, string(ev.Scope))
	writeLenPrefixed(h, ev.Action)
	writeLenPrefixed(h, ev.TargetID)
	writeLenPrefixed(h, ev.ApprovalID)
	writeLenPrefixed(h, ev.Outcome)
	writeLenPrefixed(h, ev.DetailsJSON)
	writeLenPrefixed(h, prevHash)

	return hex.EncodeToString(h.Sum(nil))
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func validOutcome(o string) bool {
	switch o {
	case "success", "denied", "pending_approval", "error":
		return true
	default:
		return false
	}
}
