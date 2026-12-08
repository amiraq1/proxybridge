package policy

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	reExternalID   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	reLocationCode = regexp.MustCompile(`^[A-Za-z0-9_.-]{0,64}$`)
	reANSICSI      = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	reANSIOSC      = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	reANSISTR      = regexp.MustCompile(`\x1b[PX^_][^\x1b]*(?:\x1b\\|\x07)`)
	reANSIShort    = regexp.MustCompile(`\x1b[@-Z\\-_]`)
	reUserinfoURL  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@]+@)`)
	reJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b`)
	reAuthToken    = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._+/=-]{6,}`)
	reURNApiKey    = regexp.MustCompile(`\burn_[A-Za-z0-9_-]{6,}\b`)
	reKVSecret     = regexp.MustCompile(`(?i)["']?\b(token|secret|password|passwd|passphrase|api_?key|auth_?token|access_?token|refresh_?token|session_?token|private_?key|preshared_?key|proxy_?pass(?:word)?|x-api-key|authorization)\b["']?\s*([:=])\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;'"` + "`" + `]+)`)
)

// SanitizeProviderText scrubs untrusted provider-returned text against prompt injection,
// terminal escapes, bidirectional overrides, and embedded credentials.
func SanitizeProviderText(raw string) string {
	return sanitizeText(raw, 256)
}

// SanitizeProviderTextMax scrubs untrusted provider text and bounds length to maxRunes.
func SanitizeProviderTextMax(raw string, maxRunes int) string {
	return sanitizeText(raw, maxRunes)
}

// ProviderSanitizer scrubs untrusted provider strings against prompt injection,
// terminal escapes, bidirectional overrides, and embedded credentials.
type ProviderSanitizer struct{}

func NewProviderSanitizer() *ProviderSanitizer {
	return &ProviderSanitizer{}
}

func (s *ProviderSanitizer) SanitizeExternalID(raw string) (string, error) {
	cleaned := stripControlAndBidi(strings.TrimSpace(raw), false)
	if !reExternalID.MatchString(cleaned) {
		return "", errors.New("policy: invalid external_id format")
	}
	return cleaned, nil
}

func (s *ProviderSanitizer) SanitizeLocationCode(raw string) (string, error) {
	cleaned := stripControlAndBidi(strings.TrimSpace(raw), false)
	if !reLocationCode.MatchString(cleaned) {
		return "", errors.New("policy: invalid location_code format")
	}
	return cleaned, nil
}

func (s *ProviderSanitizer) SanitizeLabel(raw string) string {
	return sanitizeText(raw, 128)
}

func (s *ProviderSanitizer) SanitizeErrorMessage(raw string) string {
	return sanitizeText(raw, 256)
}

func sanitizeText(raw string, maxRunes int) string {
	if maxRunes <= 0 || raw == "" {
		return ""
	}
	if isCleanASCIIFastPath(raw) {
		if len(raw) <= maxRunes {
			return raw
		}
		return raw[:maxRunes]
	}
	if !utf8.ValidString(raw) {
		raw = strings.ToValidUTF8(raw, "")
	}
	cleaned := reANSIOSC.ReplaceAllString(raw, " ")
	cleaned = reANSISTR.ReplaceAllString(cleaned, " ")
	cleaned = reANSICSI.ReplaceAllString(cleaned, " ")
	cleaned = reANSIShort.ReplaceAllString(cleaned, " ")
	cleaned = stripControlAndBidi(cleaned, true)
	cleaned = reUserinfoURL.ReplaceAllString(cleaned, "${1}REDACTED@")
	cleaned = reJWT.ReplaceAllString(cleaned, "REDACTED_JWT")
	cleaned = reAuthToken.ReplaceAllString(cleaned, "$1 REDACTED")
	cleaned = reURNApiKey.ReplaceAllString(cleaned, "REDACTED_API_KEY")
	cleaned = reKVSecret.ReplaceAllString(cleaned, "${1}${2}REDACTED")
	cleaned = collapseWhitespace(cleaned)
	return truncateRunes(cleaned, maxRunes)
}

// isCleanASCIIFastPath returns true only when s is single-space normalized
// printable ASCII containing no secret markers (://, @, =, :, _, ., Bearer, Basic).
func isCleanASCIIFastPath(s string) bool {
	if s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	prevSpace := false
	hasSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return false
		}
		if c == ' ' {
			if prevSpace {
				return false
			}
			prevSpace = true
			hasSpace = true
			continue
		}
		prevSpace = false
		switch c {
		case ':', '=', '@', '_', '.':
			return false
		}
	}
	if hasSpace {
		lower := strings.ToLower(s)
		if strings.Contains(lower, "bearer") || strings.Contains(lower, "basic") {
			return false
		}
	}
	return true
}

func stripControlAndBidi(in string, replaceBreakWithSpace bool) string {
	var b strings.Builder
	b.Grow(len(in))
	for _, r := range in {
		if isBidiOrInvisible(r) {
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' {
			if replaceBreakWithSpace {
				b.WriteByte(' ')
			}
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isBidiOrInvisible(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2060 && r <= 0x206F:
		return true
	case r >= 0x200B && r <= 0x200F:
		return true
	case r >= 0xE0000 && r <= 0xE007F:
		return true
	case r == 0x00AD || r == 0x034F || r == 0x061C || r == 0x180E || r == 0x2028 || r == 0x2029 || r == 0xFEFF:
		return true
	default:
		return false
	}
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	count := 0
	for idx := range s {
		if count == max {
			return s[:idx]
		}
		count++
	}
	return s
}
