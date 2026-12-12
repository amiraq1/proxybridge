package urnetwork

import (
	"encoding/json"
	"strings"
)

// APIError captures URnetwork error objects or string payloads (including on HTTP 200).
type APIError struct {
	Message string
	Code    string
}

func (a *APIError) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err == nil {
			a.Message = s
			return nil
		}
	}
	var obj struct {
		Message string `json:"message"`
		Error   string `json:"error"`
		Code    string `json:"code"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		a.Message = trimmed
		return nil
	}
	a.Code = obj.Code
	if obj.Message != "" {
		a.Message = obj.Message
	} else {
		a.Message = obj.Error
	}
	return nil
}

type PlanInfo struct {
	Pro                 bool `json:"pro"`
	ProFeaturesEnforced bool `json:"pro_features_enforced"`
}

type ProxyConfig struct {
	ProxyType          string              `json:"proxy_type,omitempty"`
	UniqueExit         bool                `json:"unique_exit,omitempty"`
	InitialDeviceState *InitialDeviceState `json:"initial_device_state,omitempty"`
}

// InitialDeviceState selects the initial exit country for a hosted proxy.
type InitialDeviceState struct {
	CountryCode string `json:"country_code,omitempty"`
}

type ProxyConfigResult struct {
	ClientID      string `json:"client_id,omitempty"`
	HTTPSProxyURL string `json:"https_proxy_url,omitempty"`
	HTTPProxyURL  string `json:"http_proxy_url,omitempty"`
	SOCKSProxyURL string `json:"socks_proxy_url,omitempty"`
	SOCKS5URL     string `json:"socks5_proxy_url,omitempty"`
	ProxyURL      string `json:"proxy_url,omitempty"`
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	AuthToken     string `json:"auth_token,omitempty"`
}

type ClientItem struct {
	ClientID          string             `json:"client_id"`
	DeviceID          string             `json:"device_id"`
	NetworkID         string             `json:"network_id"`
	Description       string             `json:"description"`
	DeviceName        string             `json:"device_name"`
	DeviceSpec        string             `json:"device_spec"`
	CreateTime        string             `json:"create_time"`
	AuthTime          string             `json:"auth_time"`
	ProxyConfigResult *ProxyConfigResult `json:"proxy_config_result,omitempty"`
}

type ClientsResponse struct {
	Clients []ClientItem `json:"clients"`
	Error   *APIError    `json:"error,omitempty"`
}

type ProxiesResponse struct {
	Clients []ClientItem `json:"clients"`
	Plan    *PlanInfo    `json:"plan,omitempty"`
	Error   *APIError    `json:"error,omitempty"`
}

type APIKeyItem struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	CreateTime string `json:"create_time"`
}

type APIKeysResponse struct {
	APIKeys []APIKeyItem `json:"api_keys"`
	Error   *APIError    `json:"error,omitempty"`
}

type AuthClientRequest struct {
	Description string       `json:"description,omitempty"`
	DeviceName  string       `json:"device_name,omitempty"`
	DeviceSpec  string       `json:"device_spec,omitempty"`
	ProxyConfig *ProxyConfig `json:"proxy_config,omitempty"`
}

type AuthClientResponse struct {
	ClientID          string             `json:"client_id,omitempty"`
	ProxyConfigResult *ProxyConfigResult `json:"proxy_config_result,omitempty"`
	Error             *APIError          `json:"error,omitempty"`
}

type RemoveClientsRequest struct {
	ClientIDs []string `json:"client_ids"`
}

type RemoveClientsResponse struct {
	Error *APIError `json:"error,omitempty"`
}
