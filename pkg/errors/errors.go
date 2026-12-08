package errors

import (
	"errors"
	"fmt"

	"proxybridge/pkg/contracts"
	"proxybridge/pkg/provider"
)

// Canonical machine-readable error codes emitted in ErrorDetail.
const (
	CodeGeneralError     = "GENERAL_ERROR"
	CodeValidation       = "VALIDATION_ERROR"
	CodePolicyDenied     = "POLICY_DENIED"
	CodeApprovalRequired = "APPROVAL_REQUIRED"
	CodeApprovalInvalid  = "APPROVAL_INVALID"
	CodeProviderNetwork  = "PROVIDER_NETWORK_ERROR"
	CodeProviderTimeout  = "PROVIDER_TIMEOUT"
	CodeProviderAppError = "PROVIDER_APP_ERROR"
	CodeUnsupported      = "UNSUPPORTED_OPERATION"
	CodeVaultLocked      = "VAULT_LOCKED"
	CodeNotFound         = "NOT_FOUND"
	CodeConflict         = "CONFLICT"
	CodeAuditTampered    = "AUDIT_INTEGRITY_ERROR"
)

// Sentinel errors for Go errors.Is matching without coupling packages to strings.
var (
	ErrValidation       = errors.New("validation error")
	ErrPolicyDenied     = errors.New("policy denied")
	ErrApprovalRequired = errors.New("approval required")
	ErrApprovalInvalid  = errors.New("approval invalid")
	ErrProviderNetwork  = errors.New("provider network error")
	ErrVaultLocked      = errors.New("vault locked")
	ErrNotFound         = errors.New("not found")
	ErrConflict         = errors.New("conflict")
	ErrAuditTampered    = errors.New("audit integrity error")
)

// CodedError maps internal faults into safe, deterministic exit codes and messages.
// External serialization uses Message exclusively so wrapped internal details
// cannot accidentally leak secrets into CLI/JSON responses.
type CodedError struct {
	Code           string
	ExitCode       contracts.ExitCode
	Message        string
	Retryable      bool
	CorrelationTag string
	Sentinel       error
	Cause          error
}

func (e *CodedError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code == "" {
		return e.Message
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func (e *CodedError) Unwrap() error {
	if e == nil {
		return nil
	}
	if e.Cause != nil {
		return e.Cause
	}
	return e.Sentinel
}

func (e *CodedError) Is(target error) bool {
	if e == nil {
		return false
	}
	if e.Sentinel != nil && errors.Is(e.Sentinel, target) {
		return true
	}
	if e.Cause != nil && errors.Is(e.Cause, target) {
		return true
	}
	return false
}

// New creates a CodedError with explicit fields.
func New(code string, exitCode contracts.ExitCode, message string, sentinel, cause error) *CodedError {
	return &CodedError{
		Code:     code,
		ExitCode: exitCode,
		Message:  message,
		Sentinel: sentinel,
		Cause:    cause,
	}
}

func NewGeneral(message string, cause error) *CodedError {
	return New(CodeGeneralError, contracts.ExitGeneralError, message, nil, cause)
}

func NewValidation(message string, cause error) *CodedError {
	return New(CodeValidation, contracts.ExitUsageValidation, message, ErrValidation, cause)
}

func NewPolicyDenied(message string) *CodedError {
	return New(CodePolicyDenied, contracts.ExitPolicyOrApproval, message, ErrPolicyDenied, nil)
}

func NewApprovalRequired(message string) *CodedError {
	return New(CodeApprovalRequired, contracts.ExitPolicyOrApproval, message, ErrApprovalRequired, nil)
}

func NewApprovalInvalid(message string) *CodedError {
	return New(CodeApprovalInvalid, contracts.ExitPolicyOrApproval, message, ErrApprovalInvalid, nil)
}

func NewProviderNetwork(code, message, correlationTag string, retryable bool, cause error) *CodedError {
	if code == "" {
		code = CodeProviderNetwork
	}
	return &CodedError{
		Code:           code,
		ExitCode:       contracts.ExitProviderNetwork,
		Message:        message,
		Retryable:      retryable,
		CorrelationTag: correlationTag,
		Sentinel:       ErrProviderNetwork,
		Cause:          cause,
	}
}

func NewUnsupported(message string, cause error) *CodedError {
	if cause == nil {
		cause = provider.ErrUnsupported
	}
	return New(CodeUnsupported, contracts.ExitUnsupported, message, provider.ErrUnsupported, cause)
}

func NewVaultLocked(message string) *CodedError {
	return New(CodeVaultLocked, contracts.ExitGeneralError, message, ErrVaultLocked, nil)
}

func NewNotFound(message string) *CodedError {
	return New(CodeNotFound, contracts.ExitUsageValidation, message, ErrNotFound, nil)
}

func NewConflict(message string) *CodedError {
	return New(CodeConflict, contracts.ExitGeneralError, message, ErrConflict, nil)
}

func NewAuditTampered(message string) *CodedError {
	return New(CodeAuditTampered, contracts.ExitGeneralError, message, ErrAuditTampered, nil)
}

// ExitCodeOf returns the fixed ExitCode corresponding to err.
func ExitCodeOf(err error) contracts.ExitCode {
	if err == nil {
		return contracts.ExitSuccess
	}
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.ExitCode
	}
	if errors.Is(err, provider.ErrUnsupported) {
		return contracts.ExitUnsupported
	}
	if errors.Is(err, ErrValidation) || errors.Is(err, ErrNotFound) {
		return contracts.ExitUsageValidation
	}
	if errors.Is(err, ErrPolicyDenied) || errors.Is(err, ErrApprovalRequired) || errors.Is(err, ErrApprovalInvalid) {
		return contracts.ExitPolicyOrApproval
	}
	if errors.Is(err, ErrProviderNetwork) {
		return contracts.ExitProviderNetwork
	}
	return contracts.ExitGeneralError
}

// ToErrorDetail converts an error into a safe, allowlisted contracts.ErrorDetail.
// Raw wrapped error strings from non-CodedError causes are intentionally NOT exposed
// to avoid leaking credentials or internal paths in JSON output.
func ToErrorDetail(err error) *contracts.ErrorDetail {
	if err == nil {
		return nil
	}
	var ce *CodedError
	if errors.As(err, &ce) {
		return &contracts.ErrorDetail{
			Code:           ce.Code,
			Message:        ce.Message,
			Retryable:      ce.Retryable,
			CorrelationTag: ce.CorrelationTag,
		}
	}
	if errors.Is(err, provider.ErrUnsupported) {
		return &contracts.ErrorDetail{
			Code:      CodeUnsupported,
			Message:   "operation is not supported by the selected provider or track",
			Retryable: false,
		}
	}
	return &contracts.ErrorDetail{
		Code:      CodeGeneralError,
		Message:   "internal operation failed",
		Retryable: false,
	}
}
