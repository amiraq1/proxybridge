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
	reUserinfoURL  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@:]+:[^\s/@]+@)`)
	reJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b`)
	reAuthToken    = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._+/=-]{6,}`)
	reURNApiKey    = regexp.MustCompile(`\burn_[A-Za-z0-9_-]{6,}\b`)
	reKVSecret     = regexp.MustCompile(`(?i)\b(token|secret|password|passwd|api_key|apikey|auth_token|private_key)\s*([:=])\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;'"` + "`" + `]+)`)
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
	if !utf8.ValidString(raw) {
		raw = strings.ToValidUTF8(raw, "")
	}
	cleaned := reANSIOSC.ReplaceAllString(raw, " ")
	cleaned = reANSICSI.ReplaceAllString(cleaned, " ")
	cleaned = stripControlAndBidi(cleaned, true)
	cleaned = reUserinfoURL.ReplaceAllString(cleaned, "${1}REDACTED@")
	cleaned = reJWT.ReplaceAllString(cleaned, "REDACTED_JWT")
	cleaned = reAuthToken.ReplaceAllString(cleaned, "$1 REDACTED")
	cleaned = reURNApiKey.ReplaceAllString(cleaned, "REDACTED_API_KEY")
	cleaned = reKVSecret.ReplaceAllString(cleaned, "${1}${2}REDACTED")
	cleaned = collapseWhitespace(cleaned)
	return truncateRunes(cleaned, maxRunes)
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
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r >= 0x200B && r <= 0x200F:
		return true
	case r == 0x061C || r == 0xFEFF:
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
