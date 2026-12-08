package tests_test

import (
	"regexp"
	"runtime"
	"testing"

	"proxybridge/pkg/contracts"
)

var reTestApprovalID = regexp.MustCompile(`apr_[0-9a-f]{16,}`)

// testBinaryName appends the Windows executable suffix so tests can exec the built CLI.
func testBinaryName(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

// requireUnixPassFD skips subprocess CLI E2E tests where --passphrase-fd relies on
// os/exec ExtraFiles, which Go does not support on Windows. The same flows run on Linux CI.
func requireUnixPassFD(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("subprocess CLI E2E requires --passphrase-fd (ExtraFiles), unsupported on Windows; covered on Linux CI")
	}
}

func extractTestApprovalID(outputs ...string) string {
	for _, out := range outputs {
		if id := reTestApprovalID.FindString(out); id != "" {
			return id
		}
	}
	return ""
}

// runWithApproval executes a write/destructive CLI command. Piped stdin is no longer
// treated as interactive, so when the CLI answers exit 3 (pending_approval) this helper
// performs the human out-of-band approval and retries the exact same arguments.
func runWithApproval(t *testing.T, label string, run func(...string) (int, string, string), args ...string) (int, string, string) {
	t.Helper()

	code, out, errStr := run(args...)
	if code != int(contracts.ExitPolicyOrApproval) {
		return code, out, errStr
	}

	id := extractTestApprovalID(out, errStr)
	if id == "" {
		t.Fatalf("%s: exit 3 without approval_id: out=%s err=%s", label, out, errStr)
	}
	if c, o, e := run("approval", "approve", "--id", id, "--json"); c != 0 {
		t.Fatalf("%s: out-of-band approval failed (code=%d): out=%s err=%s", label, c, o, e)
	}

	retry := make([]string, 0, len(args)+2)
	inserted := false
	for _, arg := range args {
		// Keep the flag before any "--" command separator.
		if arg == "--" && !inserted {
			retry = append(retry, "--approval-id", id)
			inserted = true
		}
		retry = append(retry, arg)
	}
	if !inserted {
		retry = append(retry, "--approval-id", id)
	}
	return run(retry...)
}
