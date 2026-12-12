package urnetwork

import (
	"encoding/json"
	"testing"
)

func TestProxyConfigOmitsNilInitialDeviceState(t *testing.T) {
	raw, err := json.Marshal(ProxyConfig{ProxyType: "https"})
	if err != nil {
		t.Fatalf("marshal ProxyConfig: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal ProxyConfig: %v", err)
	}
	if _, exists := got["initial_device_state"]; exists {
		t.Fatalf("expected initial_device_state to be omitted, got %s", string(raw))
	}
}

func TestInitialDeviceStateMarshalJSONValidation(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"DE", `{"country_code":"de"}`},
		{"  Jp ", `{"country_code":"jp"}`},
		{"", `{}`},
	}
	for _, tc := range valid {
		raw, err := json.Marshal(InitialDeviceState{CountryCode: tc.in})
		if err != nil {
			t.Errorf("Marshal(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if string(raw) != tc.want {
			t.Errorf("Marshal(%q) = %s, want %s", tc.in, string(raw), tc.want)
		}
	}

	for _, bad := range []string{"USA", "Germany", "u", "12", "us-east", "d1"} {
		if _, err := json.Marshal(InitialDeviceState{CountryCode: bad}); err == nil {
			t.Errorf("Marshal(%q) expected validation error, got nil", bad)
		}
	}
}
