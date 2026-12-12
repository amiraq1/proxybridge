package urnetwork

import (
	"encoding/json"
	"fmt"
	"strings"
)

// defaultCountryCode is sent when no LocationCode is provided, because
// URnetwork rejects hosted proxy creation when initial_device_state has
// neither location nor a valid country_code.
const defaultCountryCode = "us"

func normalizeCountryCodeOrDefault(raw string) string {
	code := strings.ToLower(strings.TrimSpace(raw))
	if code == "" {
		return defaultCountryCode
	}
	for _, separator := range []string{"-", "_", "."} {
		if index := strings.Index(code, separator); index >= 0 {
			code = code[:index]
			break
		}
	}
	return code
}

func isISO3166Alpha2(code string) bool {
	if len(code) != 2 {
		return false
	}
	return code[0] >= 'a' && code[0] <= 'z' && code[1] >= 'a' && code[1] <= 'z'
}

// MarshalJSON normalizes and validates CountryCode (ISO 3166-1 alpha-2)
// before the request is sent over the network.
func (s InitialDeviceState) MarshalJSON() ([]byte, error) {
	code := strings.ToLower(strings.TrimSpace(s.CountryCode))
	if code != "" && !isISO3166Alpha2(code) {
		return nil, fmt.Errorf("urnetwork: invalid country_code %q (expected 2-letter ISO 3166-1 alpha-2 code)", s.CountryCode)
	}
	type initialDeviceStateAlias InitialDeviceState
	return json.Marshal(initialDeviceStateAlias{CountryCode: code})
}
