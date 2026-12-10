package contracts

import (
	"reflect"
	"sort"
	"testing"
)

func assertContractFields(t *testing.T, value any, want []string) {
	t.Helper()
	rt := reflect.TypeOf(value)
	got := make([]string, 0, rt.NumField())
	for i := 0; i < rt.NumField(); i++ {
		got = append(got, rt.Field(i).Name)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("contract fields changed for %T:\n got:  %v\n want: %v", value, got, want)
	}
}

func TestContractFieldAllowlists(t *testing.T) {
	assertContractFields(t, ResponseEnvelope{}, []string{"SchemaVersion", "OK", "Command", "RequestID", "Timestamp", "Data", "Approval", "Error"})
	assertContractFields(t, PendingApproval{}, []string{"Status", "ApprovalID", "Action", "Scope", "ParamsHash", "ExpiresAt"})
	assertContractFields(t, ErrorDetail{}, []string{"Code", "Message", "Retryable", "CorrelationTag"})
	assertContractFields(t, VersionInfo{}, []string{"Version", "Commit", "GoVersion", "GOOS", "GOARCH", "CGOEnabled", "Driver"})
	assertContractFields(t, StatusSummary{}, []string{"DBPath", "VaultPath", "VaultInitialized", "VaultUnlocked", "ActiveProfile", "ProviderCount", "ProxyCount", "PendingApprovals", "PendingJournal"})
	assertContractFields(t, ProviderSummary{}, []string{"ID", "Kind", "DisplayName", "Status", "Capabilities", "CreatedAt", "UpdatedAt"})
	assertContractFields(t, ProxySummary{}, []string{"ProxyID", "ProviderID", "Track", "ExternalID", "CorrelationTag", "Protocol", "LocationCode", "Label", "Status", "CreatedAt", "UpdatedAt"})
	assertContractFields(t, AuditVerifyResult{}, []string{"Valid", "CheckedCount", "LastSeq", "LastEntryHash", "BrokenAtSeq", "FailureReason"})
	assertContractFields(t, AuditAnchor{}, []string{"Seq", "EntryHash", "Timestamp", "CheckedCount"})
	assertContractFields(t, ProviderStatusSummary{}, []string{"ID", "Kind", "DisplayName", "Status", "PlanLabel", "Pro", "ProFeaturesEnforced", "Capabilities", "RemoteClientCount", "APIKeyCount", "CheckedAt"})
	assertContractFields(t, ProxyTestResult{}, []string{"ProxyID", "Protocol", "Reachable", "LatencyMS", "ExitIP", "CheckedAt"})
	assertContractFields(t, ApprovalSummary{}, []string{"ApprovalID", "Action", "Scope", "TargetRef", "ParamsHash", "RequestedBy", "Status", "CreatedAt", "ExpiresAt", "DecidedAt", "ConsumedAt", "DecisionNote"})
	assertContractFields(t, DiagnosticsSampleResult{}, []string{"SampleIndex", "Success", "HTTPStatus", "LatencyMS", "FailureKind"})
	assertContractFields(t, DNSCheckResult{}, []string{"Hostname", "ResolvedAddrs", "Success", "LatencyMS", "LeakChecked", "LeakEndpointUsed", "LeakDNSIP", "LeakRisk", "ErrorSummary"})
	assertContractFields(t, DiagnosticsReport{}, []string{"RunID", "Mode", "ProxyID", "Status", "SamplesRequested", "SamplesSucceeded", "SuccessRate", "MinMS", "AvgMS", "MaxMS", "JitterMS", "HTTPStatus", "FailureKind", "Samples", "ExitIP", "DirectExitIP", "DirectVsProxyDiff", "DNS", "ErrorSummary", "CheckedAt"})
	assertContractFields(t, DiagnosticsHistoryItem{}, []string{"ID", "ProxyID", "Mode", "Status", "LatencyAvgMS", "SuccessRate", "ExitIP", "ErrorSummary", "CreatedAt"})
	assertContractFields(t, ProfileSummary{}, []string{"ID", "ProviderID", "Protocol", "Label", "Status", "SafeMetadata", "CreatedAt", "UpdatedAt"})
	assertContractFields(t, ProfileExportResult{}, []string{"ID", "ProviderID", "Protocol", "Label", "SafeMetadata", "RedactedConfig", "ExportedAt"})
	assertContractFields(t, BrokerSessionInfo{}, []string{"SessionID", "ProxyID", "LocalProxyURL", "ListenAddr", "Status", "ExpiresAt"})
}
