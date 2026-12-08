package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"proxybridge/internal/core"
	"proxybridge/internal/diagnostics"
	"proxybridge/internal/policy"
	"proxybridge/internal/proxy"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

const (
	defaultProtocolVersion = "2024-11-05"
	maxRPCMessageBytes     = 2 << 20 // 2 MiB
)

var reSafeClientName = regexp.MustCompile(`[^A-Za-z0-9._:-]+`)

// ServerConfig configures the stdio JSON-RPC 2.0 MCP server.
type ServerConfig struct {
	ServerVersion        string
	ClientName           string
	ClientNameExplicit   bool
	AllowLoopbackForTest bool
}

// Server exposes ProxyBridge read/broker/approval-gated operations over standard MCP stdio.
type Server struct {
	svc          *core.Service
	sessions     *proxy.SessionManager
	diagOpts     proxy.ForwarderOptions
	cfg          ServerConfig
	mu           sync.Mutex
	clientName   string
	clientLocked bool
	outMu        sync.Mutex
}

// NewServer constructs a client-agnostic MCP server.
func NewServer(svc *core.Service, sessions *proxy.SessionManager, cfg ServerConfig) *Server {
	if strings.TrimSpace(cfg.ServerVersion) == "" {
		cfg.ServerVersion = "0.1.0"
	}
	clientLabel := sanitizeClientName(cfg.ClientName)
	if clientLabel == "" {
		clientLabel = "stdio-client"
	}
	return &Server{
		svc:        svc,
		sessions:   sessions,
		diagOpts:   proxy.ForwarderOptions{AllowLoopbackForTest: cfg.AllowLoopbackForTest},
		cfg:        cfg,
		clientName: clientLabel,
	}
}

func (s *Server) actor() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return "mcp:" + s.clientName
}

func (s *Server) setClientNameFromInit(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.ClientNameExplicit || s.clientLocked {
		return
	}
	if clean := sanitizeClientName(name); clean != "" {
		s.clientName = clean
	}
	s.clientLocked = true
}

// Serve processes newline-delimited JSON-RPC 2.0 MCP messages on in/out until EOF or ctx cancel.
// stdout (out) carries strictly JSON-RPC frames; operational logs go solely to errOut.
func (s *Server) Serve(ctx context.Context, in io.Reader, out, errOut io.Writer) error {
	defer func() {
		if s.sessions != nil {
			s.sessions.CloseAll()
		}
	}()

	s.logStderr(errOut, "mcp server ready (actor=%s)", s.actor())

	reader := bufio.NewReaderSize(in, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := readLineLimited(reader, maxRPCMessageBytes)
		if err != nil {
			if errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) == 0 {
				return nil
			}
			if !errors.Is(err, io.EOF) {
				s.logStderr(errOut, "mcp read error")
				return err
			}
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			s.handleRawMessage(ctx, trimmed, out, errOut)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (s *Server) handleRawMessage(ctx context.Context, raw []byte, out, errOut io.Writer) {
	var req rpcRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		code := -32700
		msg := "parse error"
		var anyVal any
		if json.Unmarshal(raw, &anyVal) == nil {
			code = -32600
			msg = "invalid JSON-RPC 2.0 request"
		}
		_ = s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: code, Message: msg},
		})
		return
	}

	isNotification := len(bytes.TrimSpace(req.ID)) == 0
	respID := validResponseID(req.ID)
	if !isNotification && respID == nil {
		_ = s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32600, Message: "invalid JSON-RPC 2.0 request id"},
		})
		return
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		if !isNotification {
			_ = s.writeResponse(out, rpcResponse{
				JSONRPC: "2.0",
				ID:      respID,
				Error:   &rpcError{Code: -32600, Message: "invalid JSON-RPC 2.0 request"},
			})
		}
		return
	}

	if strings.HasPrefix(req.Method, "notifications/") {
		if !isNotification {
			_ = s.writeResponse(out, rpcResponse{
				JSONRPC: "2.0",
				ID:      respID,
				Error:   &rpcError{Code: -32600, Message: "notification must not include id"},
			})
		}
		return
	}

	switch req.Method {
	case "initialize":
		res, rpcErr := s.handleInitialize(req.Params)
		if !isNotification {
			if rpcErr != nil {
				_ = s.writeResponse(out, rpcResponse{JSONRPC: "2.0", ID: respID, Error: rpcErr})
			} else {
				_ = s.writeResponse(out, rpcResponse{JSONRPC: "2.0", ID: respID, Result: res})
			}
		}
	case "ping":
		if !isNotification {
			_ = s.writeResponse(out, rpcResponse{JSONRPC: "2.0", ID: respID, Result: map[string]any{}})
		}
	case "tools/list":
		if !isNotification {
			_ = s.writeResponse(out, rpcResponse{
				JSONRPC: "2.0",
				ID:      respID,
				Result:  map[string]any{"tools": toolDefinitions()},
			})
		}
	case "tools/call":
		res, rpcErr := s.handleToolCall(ctx, req.Params)
		if !isNotification {
			if rpcErr != nil {
				_ = s.writeResponse(out, rpcResponse{JSONRPC: "2.0", ID: respID, Error: rpcErr})
			} else {
				_ = s.writeResponse(out, rpcResponse{JSONRPC: "2.0", ID: respID, Result: res})
			}
		}
	default:
		s.logStderr(errOut, "unknown rpc method: %s", policy.SanitizeProviderText(req.Method))
		if !isNotification {
			_ = s.writeResponse(out, rpcResponse{
				JSONRPC: "2.0",
				ID:      respID,
				Error:   &rpcError{Code: -32601, Message: "method not found"},
			})
		}
	}
}

func validResponseID(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return trimmed
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return trimmed
	}
	var n json.Number
	if err := json.Unmarshal(trimmed, &n); err == nil {
		if _, err := n.Float64(); err == nil {
			return trimmed
		}
		// Check whether trimmed is a JSON number literal (avoid strings/booleans).
		if trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9') {
			return trimmed
		}
	}
	return nil
}

func (s *Server) handleInitialize(rawParams json.RawMessage) (map[string]any, *rpcError) {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
		ClientInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"clientInfo"`
	}
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &p); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid initialize parameters"}
		}
	}
	s.setClientNameFromInit(p.ClientInfo.Name)
	protoVer := defaultProtocolVersion
	switch strings.TrimSpace(p.ProtocolVersion) {
	case "2024-11-05", "2025-03-26", "2025-06-18":
		protoVer = strings.TrimSpace(p.ProtocolVersion)
	}
	return map[string]any{
		"protocolVersion": protoVer,
		"capabilities": map[string]any{
			"tools": map[string]any{
				"listChanged": false,
			},
		},
		"serverInfo": map[string]any{
			"name":    "proxybridge",
			"version": s.cfg.ServerVersion,
		},
	}, nil
}

type callToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type toolTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callToolResult struct {
	Content           []toolTextContent `json:"content"`
	StructuredContent any               `json:"structuredContent,omitempty"`
	IsError           bool              `json:"isError,omitempty"`
}

func (s *Server) handleToolCall(ctx context.Context, rawParams json.RawMessage) (callToolResult, *rpcError) {
	var params callToolParams
	if err := decodeStrictJSON(rawParams, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		return callToolResult{}, &rpcError{Code: -32602, Message: "invalid tools/call parameters"}
	}
	argsRaw := bytes.TrimSpace(params.Arguments)
	if len(argsRaw) == 0 || bytes.Equal(argsRaw, []byte("null")) {
		argsRaw = []byte("{}")
	}

	actor := s.actor()
	toolName := strings.TrimSpace(params.Name)

	switch toolName {
	case "provider.list":
		var in struct{}
		if err := decodeStrictJSON(argsRaw, &in); err != nil {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "provider.list", "", "error", map[string]string{"reason": "invalid arguments"})
			return toolErrorResult(pberrors.NewValidation("invalid arguments for provider.list", err), nil), nil
		}
		items, err := s.svc.ListProvidersAs(ctx, actor)
		if err != nil {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "provider.list", "", "error", map[string]string{"reason": "query failed"})
			return toolErrorResult(err, nil), nil
		}
		s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "provider.list", "", "success", map[string]string{"count": fmt.Sprintf("%d", len(items))})
		return toolSuccessResult(items), nil

	case "provider.status":
		var in struct {
			ProviderID string `json:"provider_id"`
		}
		if err := decodeStrictJSON(argsRaw, &in); err != nil || strings.TrimSpace(in.ProviderID) == "" {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "provider.status", "", "error", map[string]string{"reason": "invalid arguments"})
			return toolErrorResult(pberrors.NewValidation("provider_id is required", err), nil), nil
		}
		sum, err := s.svc.ProviderStatusAs(ctx, actor, in.ProviderID)
		if err != nil {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "provider.status", in.ProviderID, "error", map[string]string{"reason": "status failed"})
			return toolErrorResult(err, nil), nil
		}
		s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "provider.status", in.ProviderID, "success", map[string]string{"plan": sum.PlanLabel})
		return toolSuccessResult(sum), nil

	case "proxy.list":
		var in struct {
			ProviderID string `json:"provider_id,omitempty"`
		}
		if err := decodeStrictJSON(argsRaw, &in); err != nil {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "proxy.list", "", "error", map[string]string{"reason": "invalid arguments"})
			return toolErrorResult(pberrors.NewValidation("invalid arguments for proxy.list", err), nil), nil
		}
		items, err := s.svc.ListProxiesAs(ctx, actor, in.ProviderID)
		if err != nil {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "proxy.list", in.ProviderID, "error", map[string]string{"reason": "query failed"})
			return toolErrorResult(err, nil), nil
		}
		s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "proxy.list", in.ProviderID, "success", map[string]string{"count": fmt.Sprintf("%d", len(items))})
		return toolSuccessResult(items), nil

	case "proxy.test":
		var in struct {
			ProxyID  string `json:"proxy_id"`
			CheckURL string `json:"check_url,omitempty"`
		}
		if err := decodeStrictJSON(argsRaw, &in); err != nil || strings.TrimSpace(in.ProxyID) == "" {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "proxy.test", "", "error", map[string]string{"reason": "invalid arguments"})
			return toolErrorResult(pberrors.NewValidation("proxy_id is required", err), nil), nil
		}
		tester := diagnostics.NewEngine(s.diagOpts)
		res, err := s.svc.TestProxyAs(ctx, actor, in.ProxyID, in.CheckURL, tester)
		if err != nil {
			// Early validation/not-found failures before TestProxyAs audit hook are recorded below if needed;
			// safe extra audit on early failure doesn't hurt and guarantees attribution.
			if pberrors.ExitCodeOf(err) == contracts.ExitUsageValidation {
				s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "proxy.test", policy.SanitizeProviderTextMax(in.ProxyID, 128), "error", map[string]string{"reason": "invalid proxy"})
			}
			return toolErrorResult(err, res), nil
		}
		return toolSuccessResult(res), nil

	case "diag.check":
		var in struct {
			ProxyID         string `json:"proxy_id"`
			Samples         int    `json:"samples,omitempty"`
			TargetURL       string `json:"target_url,omitempty"`
			IPEndpoint      string `json:"ip_endpoint,omitempty"`
			DNSHost         string `json:"dns_host,omitempty"`
			CheckDNSLeak    bool   `json:"check_dns_leak,omitempty"`
			DNSLeakEndpoint string `json:"dns_leak_endpoint,omitempty"`
			TimeoutSeconds  int    `json:"timeout_seconds,omitempty"`
			CompareDirect   *bool  `json:"compare_direct,omitempty"`
		}
		if err := decodeStrictJSON(argsRaw, &in); err != nil || strings.TrimSpace(in.ProxyID) == "" {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "diag.run", "", "error", map[string]string{"reason": "invalid arguments"})
			return toolErrorResult(pberrors.NewValidation("proxy_id is required", err), nil), nil
		}
		if in.Samples < 0 || in.Samples > diagnostics.MaxSamples {
			return toolErrorResult(pberrors.NewValidation(fmt.Sprintf("samples must be between 1 and %d", diagnostics.MaxSamples), nil), nil), nil
		}
		if in.TimeoutSeconds < 0 || in.TimeoutSeconds > int(diagnostics.MaxTimeout.Seconds()) {
			return toolErrorResult(pberrors.NewValidation(fmt.Sprintf("timeout_seconds must be between 1 and %d", int(diagnostics.MaxTimeout.Seconds())), nil), nil), nil
		}
		compareDirect := true
		if in.CompareDirect != nil {
			compareDirect = *in.CompareDirect
		}
		timeout := diagnostics.DefaultTimeout
		if in.TimeoutSeconds > 0 {
			timeout = time.Duration(in.TimeoutSeconds) * time.Second
		}
		runner := diagnostics.NewEngine(proxy.ForwarderOptions{
			AllowLoopbackForTest: s.diagOpts.AllowLoopbackForTest,
			DialTimeout:          timeout,
		})
		rep, err := s.svc.RunDiagnostics(ctx, core.RunDiagnosticsInput{
			Actor:   actor,
			Command: "proxybridge mcp serve",
			ProxyID: in.ProxyID,
			Config: core.DiagnosticsConfig{
				TargetURL:       in.TargetURL,
				IPEndpoint:      in.IPEndpoint,
				DNSHost:         in.DNSHost,
				CheckDNSLeak:    in.CheckDNSLeak,
				DNSLeakEndpoint: in.DNSLeakEndpoint,
				Samples:         in.Samples,
				Timeout:         timeout,
				CompareDirect:   compareDirect,
			},
		}, runner)
		if err != nil {
			if pberrors.ExitCodeOf(err) == contracts.ExitUsageValidation {
				s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "diag.run", policy.SanitizeProviderTextMax(in.ProxyID, 128), "error", map[string]string{"reason": "validation failed"})
			}
			return toolErrorResult(err, rep), nil
		}
		return toolSuccessResult(rep), nil

	case "diag.history":
		var in struct {
			ProxyID string `json:"proxy_id,omitempty"`
			Limit   int    `json:"limit,omitempty"`
		}
		if err := decodeStrictJSON(argsRaw, &in); err != nil {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "diag.history", "", "error", map[string]string{"reason": "invalid arguments"})
			return toolErrorResult(pberrors.NewValidation("invalid arguments for diag.history", err), nil), nil
		}
		if in.Limit < 0 || in.Limit > 200 {
			return toolErrorResult(pberrors.NewValidation("limit must be between 1 and 200", nil), nil), nil
		}
		items, err := s.svc.DiagnosticsHistory(ctx, actor, in.ProxyID, in.Limit)
		if err != nil {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "diag.history", in.ProxyID, "error", map[string]string{"reason": "query failed"})
			return toolErrorResult(err, nil), nil
		}
		s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeRead, "diag.history", in.ProxyID, "success", map[string]string{"count": fmt.Sprintf("%d", len(items))})
		return toolSuccessResult(items), nil

	case "proxy.create":
		var in struct {
			ProviderID   string `json:"provider_id"`
			Protocol     string `json:"protocol,omitempty"`
			Label        string `json:"label,omitempty"`
			LocationCode string `json:"location_code,omitempty"`
			UniqueExit   bool   `json:"unique_exit,omitempty"`
			ApprovalID   string `json:"approval_id,omitempty"`
		}
		if err := decodeStrictJSON(argsRaw, &in); err != nil || strings.TrimSpace(in.ProviderID) == "" {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeWrite, "proxy.create", "", "error", map[string]string{"reason": "invalid arguments"})
			return toolErrorResult(pberrors.NewValidation("provider_id is required", err), nil), nil
		}
		proto := provider.ProtocolHTTPS
		if strings.TrimSpace(in.Protocol) != "" {
			proto = provider.Protocol(strings.ToLower(strings.TrimSpace(in.Protocol)))
		}
		sum, pending, err := s.svc.CreateHostedProxy(ctx, core.CreateHostedProxyInput{
			Actor:        actor,
			Interactive:  false,
			ApprovalID:   strings.TrimSpace(in.ApprovalID),
			ProviderID:   strings.TrimSpace(in.ProviderID),
			Protocol:     proto,
			LocationCode: strings.TrimSpace(in.LocationCode),
			Label:        in.Label,
			UniqueExit:   in.UniqueExit,
		})
		if err != nil {
			if pending != nil {
				return toolPendingApprovalResult(pending, err), nil
			}
			if pberrors.ExitCodeOf(err) == contracts.ExitUsageValidation || pberrors.ExitCodeOf(err) == contracts.ExitUnsupported {
				s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeWrite, "proxy.create", policy.SanitizeProviderTextMax(in.ProviderID, 128), "error", map[string]string{"reason": "rejected"})
			}
			return toolErrorResult(err, nil), nil
		}
		return toolSuccessResult(sum), nil

	case "proxy.delete":
		var in struct {
			ProxyID    string `json:"proxy_id"`
			ApprovalID string `json:"approval_id,omitempty"`
		}
		if err := decodeStrictJSON(argsRaw, &in); err != nil || strings.TrimSpace(in.ProxyID) == "" {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeDestructive, "proxy.delete", "", "error", map[string]string{"reason": "invalid arguments"})
			return toolErrorResult(pberrors.NewValidation("proxy_id is required", err), nil), nil
		}
		pending, err := s.svc.DeleteHostedProxy(ctx, core.DeleteHostedProxyInput{
			Actor:       actor,
			Interactive: false,
			ApprovalID:  strings.TrimSpace(in.ApprovalID),
			ProxyID:     strings.TrimSpace(in.ProxyID),
		})
		if err != nil {
			if pending != nil {
				return toolPendingApprovalResult(pending, err), nil
			}
			if pberrors.ExitCodeOf(err) == contracts.ExitUsageValidation || pberrors.ExitCodeOf(err) == contracts.ExitUnsupported {
				s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeDestructive, "proxy.delete", policy.SanitizeProviderTextMax(in.ProxyID, 128), "error", map[string]string{"reason": "rejected"})
			}
			return toolErrorResult(err, nil), nil
		}
		return toolSuccessResult(map[string]string{
			"proxy_id": strings.TrimSpace(in.ProxyID),
			"status":   "deleted",
		}), nil

	case "broker.session_open":
		var in struct {
			ProxyID    string `json:"proxy_id"`
			TTLSeconds int    `json:"ttl_seconds,omitempty"`
			ApprovalID string `json:"approval_id,omitempty"`
		}
		if err := decodeStrictJSON(argsRaw, &in); err != nil || strings.TrimSpace(in.ProxyID) == "" {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeWrite, "broker.session_open", "", "error", map[string]string{"reason": "invalid arguments"})
			return toolErrorResult(pberrors.NewValidation("proxy_id is required", err), nil), nil
		}
		info, pending, err := s.svc.OpenBrokerSession(ctx, core.OpenBrokerSessionInput{
			Actor:       actor,
			Interactive: false,
			ApprovalID:  strings.TrimSpace(in.ApprovalID),
			ProxyID:     strings.TrimSpace(in.ProxyID),
			TTLSeconds:  in.TTLSeconds,
		}, s.sessions)
		if err != nil {
			if pending != nil {
				return toolPendingApprovalResult(pending, err), nil
			}
			if pberrors.ExitCodeOf(err) == contracts.ExitUsageValidation || pberrors.ExitCodeOf(err) == contracts.ExitUnsupported {
				s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeWrite, "broker.session_open", policy.SanitizeProviderTextMax(in.ProxyID, 128), "error", map[string]string{"reason": "rejected"})
			}
			return toolErrorResult(err, nil), nil
		}
		return toolSuccessResult(info), nil

	case "broker.session_close":
		var in struct {
			SessionID  string `json:"session_id"`
			ApprovalID string `json:"approval_id,omitempty"`
		}
		if err := decodeStrictJSON(argsRaw, &in); err != nil || strings.TrimSpace(in.SessionID) == "" {
			s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeWrite, "broker.session_close", "", "error", map[string]string{"reason": "invalid arguments"})
			return toolErrorResult(pberrors.NewValidation("session_id is required", err), nil), nil
		}
		info, pending, err := s.svc.CloseBrokerSession(ctx, core.CloseBrokerSessionInput{
			Actor:       actor,
			Interactive: false,
			ApprovalID:  strings.TrimSpace(in.ApprovalID),
			SessionID:   strings.TrimSpace(in.SessionID),
		}, s.sessions)
		if err != nil {
			if pending != nil {
				return toolPendingApprovalResult(pending, err), nil
			}
			if pberrors.ExitCodeOf(err) == contracts.ExitUsageValidation {
				s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeWrite, "broker.session_close", policy.SanitizeProviderTextMax(in.SessionID, 128), "error", map[string]string{"reason": "not found or invalid"})
			}
			return toolErrorResult(err, nil), nil
		}
		return toolSuccessResult(info), nil

	default:
		cleanTool := policy.SanitizeProviderText(toolName)
		s.svc.RecordAuditEvent(ctx, actor, "proxybridge mcp serve", contracts.ScopeDestructive, cleanTool, "", "denied", map[string]string{
			"reason": "forbidden or unknown MCP tool",
		})
		return toolErrorResult(pberrors.NewPolicyDenied("tool is forbidden or unknown"), nil), nil
	}
}

func toolSuccessResult(data any) callToolResult {
	payload := map[string]any{
		"schema_version": contracts.SchemaVersion,
		"ok":             true,
		"data":           data,
	}
	b, _ := json.Marshal(payload)
	return callToolResult{
		Content:           []toolTextContent{{Type: "text", Text: string(b)}},
		StructuredContent: payload,
		IsError:           false,
	}
}

func toolPendingApprovalResult(pending *contracts.PendingApproval, err error) callToolResult {
	detail := pberrors.ToErrorDetail(err)
	if detail != nil {
		detail.Message = policy.SanitizeProviderText(detail.Message)
	}
	payload := map[string]any{
		"schema_version": contracts.SchemaVersion,
		"ok":             false,
		"status":         "pending_approval",
		"approval":       pending,
		"instruction":    fmt.Sprintf("Human out-of-band approval required. Approve via CLI: proxybridge approval approve --id %s", pending.ApprovalID),
		"error":          detail,
	}
	b, _ := json.Marshal(payload)
	return callToolResult{
		Content:           []toolTextContent{{Type: "text", Text: string(b)}},
		StructuredContent: payload,
		IsError:           true,
	}
}

func toolErrorResult(err error, data any) callToolResult {
	detail := pberrors.ToErrorDetail(err)
	if detail != nil {
		detail.Message = policy.SanitizeProviderText(detail.Message)
	}
	payload := map[string]any{
		"schema_version": contracts.SchemaVersion,
		"ok":             false,
		"exit_code":      pberrors.ExitCodeOf(err),
		"error":          detail,
	}
	if data != nil {
		payload["data"] = data
	}
	b, _ := json.Marshal(payload)
	return callToolResult{
		Content:           []toolTextContent{{Type: "text", Text: string(b)}},
		StructuredContent: payload,
		IsError:           true,
	}
}

func (s *Server) writeResponse(out io.Writer, resp rpcResponse) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.outMu.Lock()
	defer s.outMu.Unlock()
	_, err = out.Write(b)
	return err
}

func (s *Server) logStderr(errOut io.Writer, format string, args ...any) {
	if errOut == nil {
		return
	}
	msg := policy.SanitizeProviderText(fmt.Sprintf(format, args...))
	_, _ = fmt.Fprintf(errOut, "[proxybridge-mcp] %s\n", msg)
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func readLineLimited(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf bytes.Buffer
	for {
		frag, err := r.ReadSlice('\n')
		buf.Write(frag)
		if buf.Len() > maxBytes {
			return nil, errors.New("JSON-RPC frame exceeds max size")
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return buf.Bytes(), err
		}
	}
}

func sanitizeClientName(raw string) string {
	clean := policy.SanitizeProviderTextMax(strings.TrimSpace(raw), 48)
	clean = reSafeClientName.ReplaceAllString(clean, "-")
	return strings.Trim(clean, "-.")
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "provider.list",
			"description": "List configured proxy providers with safe allowlisted metadata (read scope).",
			"inputSchema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}},
		},
		{
			"name":        "provider.status",
			"description": "Check live account plan and capability flags for a provider_id (read scope).",
			"inputSchema": map[string]any{
				"type": "object", "additionalProperties": false, "required": []string{"provider_id"},
				"properties": map[string]any{
					"provider_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "proxy.list",
			"description": "List opaque proxy_id handles without exposing credentials (read scope).",
			"inputSchema": map[string]any{
				"type": "object", "additionalProperties": false,
				"properties": map[string]any{
					"provider_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "proxy.test",
			"description": "Test proxy reachability, latency, and exit IP for proxy_id (read scope).",
			"inputSchema": map[string]any{
				"type": "object", "additionalProperties": false, "required": []string{"proxy_id"},
				"properties": map[string]any{
					"proxy_id":  map[string]any{"type": "string"},
					"check_url": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "diag.check",
			"description": "Run multi-sample reachability, latency, exit-IP, and DNS diagnostics through proxy_id (read scope).",
			"inputSchema": map[string]any{
				"type": "object", "additionalProperties": false, "required": []string{"proxy_id"},
				"properties": map[string]any{
					"proxy_id":          map[string]any{"type": "string"},
					"samples":           map[string]any{"type": "integer", "minimum": 1, "maximum": diagnostics.MaxSamples},
					"target_url":        map[string]any{"type": "string"},
					"ip_endpoint":       map[string]any{"type": "string"},
					"dns_host":          map[string]any{"type": "string"},
					"check_dns_leak":    map[string]any{"type": "boolean"},
					"dns_leak_endpoint": map[string]any{"type": "string"},
					"timeout_seconds":   map[string]any{"type": "integer", "minimum": 1, "maximum": int(diagnostics.MaxTimeout.Seconds())},
					"compare_direct":    map[string]any{"type": "boolean"},
				},
			},
		},
		{
			"name":        "diag.history",
			"description": "Query past sanitized diagnostics runs from SQLite (read scope).",
			"inputSchema": map[string]any{
				"type": "object", "additionalProperties": false,
				"properties": map[string]any{
					"proxy_id": map[string]any{"type": "string"},
					"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
				},
			},
		},
		{
			"name":        "proxy.create",
			"description": "Create a hosted proxy via provider_id; requires out-of-band human approval_id (write scope).",
			"inputSchema": map[string]any{
				"type": "object", "additionalProperties": false, "required": []string{"provider_id"},
				"properties": map[string]any{
					"provider_id":   map[string]any{"type": "string"},
					"protocol":      map[string]any{"type": "string", "enum": []string{"https", "socks5", "wireguard"}},
					"label":         map[string]any{"type": "string"},
					"location_code": map[string]any{"type": "string"},
					"unique_exit":   map[string]any{"type": "boolean"},
					"approval_id":   map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "proxy.delete",
			"description": "Delete proxy_id; requires out-of-band human approval_id (destructive scope).",
			"inputSchema": map[string]any{
				"type": "object", "additionalProperties": false, "required": []string{"proxy_id"},
				"properties": map[string]any{
					"proxy_id":    map[string]any{"type": "string"},
					"approval_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "broker.session_open",
			"description": "Open an authenticated TTL-bound ephemeral 127.0.0.1 forwarder for proxy_id; requires out-of-band human approval_id (write scope).",
			"inputSchema": map[string]any{
				"type": "object", "additionalProperties": false, "required": []string{"proxy_id"},
				"properties": map[string]any{
					"proxy_id":    map[string]any{"type": "string"},
					"ttl_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 1800},
					"approval_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "broker.session_close",
			"description": "Close an active ephemeral forwarder session by session_id (write/session-owner scope).",
			"inputSchema": map[string]any{
				"type": "object", "additionalProperties": false, "required": []string{"session_id"},
				"properties": map[string]any{
					"session_id":  map[string]any{"type": "string"},
					"approval_id": map[string]any{"type": "string"},
				},
			},
		},
	}
}
