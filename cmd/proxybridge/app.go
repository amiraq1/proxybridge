package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"proxybridge/internal/audit"
	"proxybridge/internal/core"
	"proxybridge/internal/diagnostics"
	"proxybridge/internal/mcp"
	"proxybridge/internal/policy"
	"proxybridge/internal/providers/mock"
	"proxybridge/internal/providers/standard"
	"proxybridge/internal/providers/urnetwork"
	"proxybridge/internal/providers/wireguard"
	"proxybridge/internal/proxy"
	"proxybridge/internal/secrets"
	"proxybridge/internal/storage"
	"proxybridge/pkg/contracts"
	pberrors "proxybridge/pkg/errors"
	"proxybridge/pkg/provider"
)

var (
	buildVersion = "0.1.0"
	buildCommit  = "dev"
)

type cliOptions struct {
	jsonOut        bool
	dbPath         string
	vaultPath      string
	passphraseFD   int
	baseURL        string
	actor          string
	nonInteractive bool
	// allowLocalUpstream is set by the user only. MCP callers cannot change it.
	allowLocalUpstream bool
}

type runtimeDeps struct {
	store   *storage.SQLiteStore
	vault   *secrets.VaultStore
	service *core.Service
	broker  *proxy.Broker
	opts    *cliOptions
}

// Execute runs the ProxyBridge Cobra CLI using os.Stdin and returns a deterministic ExitCode.
func Execute(args []string, stdout, stderr io.Writer) contracts.ExitCode {
	return ExecuteWithIO(args, os.Stdin, stdout, stderr)
}

// ExecuteWithIO runs the ProxyBridge Cobra CLI with explicit I/O streams.
func ExecuteWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) contracts.ExitCode {
	opts := &cliOptions{}
	wantJSON := hasPreDashJSONFlag(args)

	var exitCode contracts.ExitCode
	var lastCmdName = "proxybridge"
	var pendingApproval *contracts.PendingApproval

	rootCmd := &cobra.Command{
		Use:           "proxybridge",
		Short:         "Local-first, zero-trust network and proxy management CLI",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	rootCmd.SetIn(stdin)
	rootCmd.SetOut(stdout)
	rootCmd.SetErr(stderr)
	rootCmd.SetArgs(args)

	defaultDB, defaultVault := defaultStatePaths()
	rootCmd.PersistentFlags().BoolVar(&opts.jsonOut, "json", false, "Emit structured JSON envelope output")
	rootCmd.PersistentFlags().StringVar(&opts.dbPath, "db", defaultDB, "Path to SQLite state database")
	rootCmd.PersistentFlags().StringVar(&opts.vaultPath, "vault", defaultVault, "Path to encrypted secret vault")
	rootCmd.PersistentFlags().IntVar(&opts.passphraseFD, "passphrase-fd", -1, "Read vault passphrase from open file descriptor (never CLI flags)")
	rootCmd.PersistentFlags().StringVar(&opts.baseURL, "base-url", urnetwork.DefaultBaseURL, "URnetwork API base URL")
	rootCmd.PersistentFlags().StringVar(&opts.actor, "actor", "cli:local", "Actor identifier recorded in policy and audit logs")
	rootCmd.PersistentFlags().BoolVar(&opts.nonInteractive, "non-interactive", false, "Treat command as non-interactive (forces approval challenges on write actions)")
	rootCmd.PersistentFlags().BoolVar(&opts.allowLocalUpstream, "allow-local-upstream", false, "Allow a user-configured upstream proxy on loopback or a private network (targets stay blocked)")

	writeOutput := func(cmdName string, data any, err error, approval *contracts.PendingApproval) contracts.ExitCode {
		code := pberrors.ExitCodeOf(err)
		if opts.jsonOut || wantJSON {
			now := time.Now().UTC()
			reqID := randomRequestID()
			var env contracts.ResponseEnvelope
			if err == nil {
				env = contracts.NewSuccessEnvelope(cmdName, reqID, now, data)
			} else {
				env = contracts.NewErrorEnvelope(cmdName, reqID, now, pberrors.ToErrorDetail(err), approval)
				env.Data = data
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(env)
		} else if err != nil {
			detail := pberrors.ToErrorDetail(err)
			if approval != nil {
				_, _ = fmt.Fprintf(stderr, "approval required [%s]: approval_id=%s action=%s scope=%s expires=%s\n",
					detail.Code, approval.ApprovalID, approval.Action, approval.Scope, approval.ExpiresAt.Format(time.RFC3339))
			} else {
				_, _ = fmt.Fprintf(stderr, "error [%s]: %s\n", detail.Code, detail.Message)
			}
		}
		return code
	}

	// isInteractive reports whether a human operator is present at a real terminal.
	// Automation (pipes, CI, agents) must never be treated as interactive: write and
	// destructive actions would otherwise bypass the out-of-band approval gate.
	isInteractive := func() bool {
		if opts.nonInteractive || policy.IsMCPActor(opts.actor) {
			return false
		}
		f, ok := stdin.(*os.File)
		if !ok {
			return false
		}
		return term.IsTerminal(int(f.Fd()))
	}

	openService := func(ctx context.Context) (*runtimeDeps, error) {
		if strings.TrimSpace(opts.dbPath) == "" {
			return nil, pberrors.NewValidation("--db path cannot be empty", nil)
		}
		if strings.TrimSpace(opts.vaultPath) == "" {
			return nil, pberrors.NewValidation("--vault path cannot be empty", nil)
		}
		if err := validateBaseURL(opts.baseURL); err != nil {
			return nil, err
		}
		store, err := storage.OpenSQLite(ctx, opts.dbPath)
		if err != nil {
			return nil, pberrors.NewGeneral("failed to open SQLite store", err)
		}
		vault := secrets.NewVaultStore(opts.vaultPath)
		pol := policy.NewEngine(store, policy.DefaultApprovalTTL)
		aud := audit.NewLogger(store)
		san := policy.NewProviderSanitizer()
		svc := core.NewService(store, store, pol, aud, vault, san)
		svc.RegisterProviderAdapter(mock.NewMockProvider())
		svc.RegisterProviderAdapter(urnetwork.NewClient(urnetwork.WithBaseURL(opts.baseURL)))
		svc.RegisterProviderAdapter(standard.NewProvider())
		svc.RegisterProviderAdapter(wireguard.NewProvider())
		broker := proxy.NewBroker(proxy.ForwarderOptions{AllowLocalUpstream: opts.allowLocalUpstream})
		return &runtimeDeps{
			store:   store,
			vault:   vault,
			service: svc,
			broker:  broker,
			opts:    opts,
		}, nil
	}

	unlockVault := func(ctx context.Context, vault *secrets.VaultStore, initIfMissing bool) error {
		if vault.IsUnlocked() {
			return nil
		}
		initialized, err := vault.IsInitialized(ctx)
		if err != nil {
			return pberrors.NewGeneral("failed to inspect secret vault", err)
		}
		if !initialized && !initIfMissing {
			return pberrors.NewVaultLocked("secret vault is not initialized; run provider add first")
		}
		pass, err := readPassphrase(opts.passphraseFD, stderr, !initialized)
		if err != nil {
			return err
		}
		defer secrets.ZeroBytes(pass)

		if !initialized {
			if err := vault.Init(ctx, pass); err != nil {
				return pberrors.NewGeneral("failed to initialize encrypted vault", err)
			}
			return nil
		}
		if err := vault.Unlock(ctx, pass); err != nil {
			if errors.Is(err, secrets.ErrInvalidPassphrase) {
				return pberrors.NewVaultLocked("invalid vault passphrase")
			}
			return pberrors.NewGeneral("failed to unlock encrypted vault", err)
		}
		return nil
	}

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print ProxyBridge version and build metadata",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge version"
			info := collectVersionInfo()
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "proxybridge %s (%s/%s, sqlite=%s, cgo=%t)\n",
					info.Version, info.GOOS, info.GOARCH, info.Driver, info.CGOEnabled)
				return nil
			}
			exitCode = writeOutput(lastCmdName, info, nil, nil)
			return nil
		},
	}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show local SQLite, SecretStore vault, and reconciliation status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge status"
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			sum, err := deps.service.StatusAs(cmd.Context(), opts.actor, opts.dbPath, opts.vaultPath)
			if err != nil {
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "db=%s vault_initialized=%t vault_unlocked=%t providers=%d proxies=%d pending_approvals=%d pending_journal=%d\n",
					sum.DBPath, sum.VaultInitialized, sum.VaultUnlocked, sum.ProviderCount, sum.ProxyCount, sum.PendingApprovals, sum.PendingJournal)
				return nil
			}
			exitCode = writeOutput(lastCmdName, sum, nil, nil)
			return nil
		},
	}

	// --- provider commands ---
	providerCmd := &cobra.Command{
		Use:   "provider",
		Short: "Manage configured proxy providers",
	}

	providerListCmd := &cobra.Command{
		Use:   "list",
		Short: "List configured providers (allowlisted safe metadata only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge provider list"
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			items, err := deps.service.ListProviders(cmd.Context())
			if err != nil {
				return err
			}
			if !opts.jsonOut {
				for _, p := range items {
					_, _ = fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", p.ID, p.Kind, p.DisplayName, p.Status)
				}
				if len(items) == 0 {
					_, _ = fmt.Fprintln(stdout, "no providers configured")
				}
				return nil
			}
			exitCode = writeOutput(lastCmdName, items, nil, nil)
			return nil
		},
	}

	var provAddName string
	var provTokenStdin bool
	var provAddApproval string
	providerAddCmd := &cobra.Command{
		Use:   "add <kind>",
		Short: "Add and validate a proxy provider (reads token from --token-stdin or hidden prompt)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, cmdArgs []string) error {
			lastCmdName = "proxybridge provider add"
			kind := cmdArgs[0]
			if strings.TrimSpace(provAddName) == "" {
				return pberrors.NewValidation("--name is required", nil)
			}

			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			needsAuth, err := deps.service.ProviderRequiresAuth(kind)
			if err != nil {
				return err
			}

			var token []byte
			if needsAuth {
				if err := unlockVault(cmd.Context(), deps.vault, true); err != nil {
					return err
				}
				defer func() { _ = deps.vault.Lock() }()

				token, err = readTokenInput(provTokenStdin, stdin, stderr)
				if err != nil {
					return err
				}
				defer secrets.ZeroBytes(token)
			}

			sum, pending, err := deps.service.AddProvider(cmd.Context(), core.AddProviderInput{
				Actor:       opts.actor,
				Interactive: isInteractive(),
				ApprovalID:  provAddApproval,
				Kind:        kind,
				DisplayName: provAddName,
				Token:       token,
			})
			if err != nil {
				pendingApproval = pending
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "provider added: id=%s kind=%s name=%s status=%s\n",
					sum.ID, sum.Kind, sum.DisplayName, sum.Status)
				return nil
			}
			exitCode = writeOutput(lastCmdName, sum, nil, nil)
			return nil
		},
	}
	providerAddCmd.Flags().StringVar(&provAddName, "name", "", "Display name for provider")
	providerAddCmd.Flags().BoolVar(&provTokenStdin, "token-stdin", false, "Read API key or JWT from stdin")
	providerAddCmd.Flags().StringVar(&provAddApproval, "approval-id", "", "Approved out-of-band approval ID")

	var provStatusID string
	providerStatusCmd := &cobra.Command{
		Use:   "status",
		Short: "Fetch live plan and capability status for a configured provider",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge provider status"
			if strings.TrimSpace(provStatusID) == "" {
				return pberrors.NewValidation("--id is required", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			if err := unlockVault(cmd.Context(), deps.vault, false); err != nil {
				return err
			}
			defer func() { _ = deps.vault.Lock() }()

			sum, err := deps.service.ProviderStatus(cmd.Context(), provStatusID)
			if err != nil {
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "id=%s kind=%s plan=%s pro=%t enforced=%t clients=%d api_keys=%d\n",
					sum.ID, sum.Kind, sum.PlanLabel, sum.Pro, sum.ProFeaturesEnforced, sum.RemoteClientCount, sum.APIKeyCount)
				return nil
			}
			exitCode = writeOutput(lastCmdName, sum, nil, nil)
			return nil
		},
	}
	providerStatusCmd.Flags().StringVar(&provStatusID, "id", "", "Provider ID")

	providerCmd.AddCommand(providerListCmd, providerAddCmd, providerStatusCmd)

	// --- proxy commands ---
	proxyCmd := &cobra.Command{
		Use:   "proxy",
		Short: "Manage opaque proxy handles (proxy_id)",
	}

	var providerFilter string
	proxyListCmd := &cobra.Command{
		Use:   "list",
		Short: "List local proxy handles (never emits raw credentials)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge proxy list"
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			items, err := deps.service.ListProxies(cmd.Context(), providerFilter)
			if err != nil {
				return err
			}
			if !opts.jsonOut {
				for _, px := range items {
					_, _ = fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\t%s\n", px.ProxyID, px.Track, px.Protocol, px.Status, px.Label)
				}
				if len(items) == 0 {
					_, _ = fmt.Fprintln(stdout, "no proxies registered")
				}
				return nil
			}
			exitCode = writeOutput(lastCmdName, items, nil, nil)
			return nil
		},
	}
	proxyListCmd.Flags().StringVar(&providerFilter, "provider", "", "Filter by provider_id")

	var createProvID, createType, createLabel, createLoc, createApprovalID string
	var createUniqueExit bool
	proxyCreateCmd := &cobra.Command{
		Use:   "create",
		Short: "Create a hosted proxy via a configured provider (with journal reconciliation)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge proxy create"
			if strings.TrimSpace(createProvID) == "" {
				return pberrors.NewValidation("--provider is required", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			if err := unlockVault(cmd.Context(), deps.vault, false); err != nil {
				return err
			}
			defer func() { _ = deps.vault.Lock() }()

			sum, pending, err := deps.service.CreateHostedProxy(cmd.Context(), core.CreateHostedProxyInput{
				Actor:        opts.actor,
				Interactive:  isInteractive(),
				ApprovalID:   createApprovalID,
				ProviderID:   createProvID,
				Protocol:     provider.Protocol(strings.ToLower(strings.TrimSpace(createType))),
				LocationCode: createLoc,
				Label:        createLabel,
				UniqueExit:   createUniqueExit,
			})
			if err != nil {
				pendingApproval = pending
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "proxy created: proxy_id=%s protocol=%s status=%s tag=%s\n",
					sum.ProxyID, sum.Protocol, sum.Status, sum.CorrelationTag)
				return nil
			}
			exitCode = writeOutput(lastCmdName, sum, nil, nil)
			return nil
		},
	}
	proxyCreateCmd.Flags().StringVar(&createProvID, "provider", "", "Provider ID")
	proxyCreateCmd.Flags().StringVar(&createType, "type", string(provider.ProtocolHTTPS), "Proxy protocol (https, socks5, wireguard)")
	proxyCreateCmd.Flags().StringVar(&createLabel, "name", "", "Human-readable proxy label")
	proxyCreateCmd.Flags().StringVar(&createLoc, "location", "", "Optional provider location code")
	proxyCreateCmd.Flags().BoolVar(&createUniqueExit, "unique-exit", false, "Request unique exit node (Pro feature)")
	proxyCreateCmd.Flags().StringVar(&createApprovalID, "approval-id", "", "Approved out-of-band approval ID")

	var testProxyID, testCheckURL string
	var testAllowLoopback bool
	proxyTestCmd := &cobra.Command{
		Use:   "test",
		Short: "Verify proxy reachability and exit IP without exposing upstream credentials",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge proxy test"
			if strings.TrimSpace(testProxyID) == "" {
				return pberrors.NewValidation("--id is required", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			if err := unlockVault(cmd.Context(), deps.vault, false); err != nil {
				return err
			}
			defer func() { _ = deps.vault.Lock() }()

			diagTester := diagnostics.NewEngine(proxy.ForwarderOptions{
				AllowLoopbackForTest: testAllowLoopback,
			})
			res, err := deps.service.TestProxy(cmd.Context(), testProxyID, testCheckURL, diagTester)
			if err != nil {
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "proxy_id=%s reachable=%t latency_ms=%d exit_ip=%s\n",
					res.ProxyID, res.Reachable, res.LatencyMS, res.ExitIP)
				return nil
			}
			exitCode = writeOutput(lastCmdName, res, nil, nil)
			return nil
		},
	}
	proxyTestCmd.Flags().StringVar(&testProxyID, "id", "", "Proxy ID")
	proxyTestCmd.Flags().StringVar(&testCheckURL, "check-url", proxy.DefaultIPCheckURL, "Connectivity/exit-IP check URL")
	proxyTestCmd.Flags().BoolVar(&testAllowLoopback, "allow-loopback", false, "Allow loopback targets (for local testing)")

	var deleteProxyID, deleteApprovalID string
	proxyDeleteCmd := &cobra.Command{
		Use:   "delete",
		Short: "Delete a proxy (destructive: requires out-of-band approval)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge proxy delete"
			if strings.TrimSpace(deleteProxyID) == "" {
				return pberrors.NewValidation("--id is required", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			if err := unlockVault(cmd.Context(), deps.vault, false); err != nil {
				return err
			}
			defer func() { _ = deps.vault.Lock() }()

			pending, err := deps.service.DeleteHostedProxy(cmd.Context(), core.DeleteHostedProxyInput{
				Actor:       opts.actor,
				Interactive: isInteractive(),
				ApprovalID:  deleteApprovalID,
				ProxyID:     deleteProxyID,
			})
			if err != nil {
				pendingApproval = pending
				return err
			}
			res := map[string]string{
				"proxy_id": deleteProxyID,
				"status":   "deleted",
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "proxy deleted: proxy_id=%s\n", deleteProxyID)
				return nil
			}
			exitCode = writeOutput(lastCmdName, res, nil, nil)
			return nil
		},
	}
	proxyDeleteCmd.Flags().StringVar(&deleteProxyID, "id", "", "Proxy ID")
	proxyDeleteCmd.Flags().StringVar(&deleteApprovalID, "approval-id", "", "Approved out-of-band approval ID")

	var importProvID, importType, importLabel, importApprovalID string
	var importURLStdin bool
	proxyImportCmd := &cobra.Command{
		Use:   "import",
		Short: "Import an existing HTTP/HTTPS/SOCKS5 proxy (reads URL via --url-stdin or hidden prompt)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge proxy import"
			if strings.TrimSpace(importProvID) == "" {
				return pberrors.NewValidation("--provider is required", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			if err := unlockVault(cmd.Context(), deps.vault, true); err != nil {
				return err
			}
			defer func() { _ = deps.vault.Lock() }()

			payload, err := readSecretOrStdin(importURLStdin, "Enter proxy URL (scheme://[user:pass@]host:port): ", stdin, stderr, 16384)
			if err != nil {
				return err
			}
			defer secrets.ZeroBytes(payload)

			var proto provider.Protocol
			if strings.TrimSpace(importType) != "" {
				proto = provider.Protocol(strings.ToLower(strings.TrimSpace(importType)))
			}
			sum, pending, err := deps.service.ImportResource(cmd.Context(), core.ImportResourceInput{
				Actor:       opts.actor,
				Interactive: isInteractive(),
				ApprovalID:  importApprovalID,
				Command:     lastCmdName,
				Action:      "proxy.import",
				ProviderID:  importProvID,
				Protocol:    proto,
				Label:       importLabel,
				Payload:     payload,
			})
			if err != nil {
				pendingApproval = pending
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "proxy imported: proxy_id=%s protocol=%s status=%s label=%s\n",
					sum.ProxyID, sum.Protocol, sum.Status, sum.Label)
				return nil
			}
			exitCode = writeOutput(lastCmdName, sum, nil, nil)
			return nil
		},
	}
	proxyImportCmd.Flags().StringVar(&importProvID, "provider", "", "Provider ID")
	proxyImportCmd.Flags().StringVar(&importLabel, "name", "", "Human-readable proxy label")
	proxyImportCmd.Flags().StringVar(&importType, "type", "", "Optional protocol validation (http, https, socks5)")
	proxyImportCmd.Flags().BoolVar(&importURLStdin, "url-stdin", false, "Read proxy URL from stdin")
	proxyImportCmd.Flags().StringVar(&importApprovalID, "approval-id", "", "Approved out-of-band approval ID")

	proxyCmd.AddCommand(proxyListCmd, proxyCreateCmd, proxyImportCmd, proxyTestCmd, proxyDeleteCmd)

	// --- exec command ---
	var execProxyID, execApprovalID string
	execCmd := &cobra.Command{
		Use:   "exec --proxy <proxy_id> -- <cmd> [args...]",
		Short: "Run a command routed via an ephemeral authenticated 127.0.0.1 proxy forwarder",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, cmdArgs []string) error {
			lastCmdName = "proxybridge exec"
			if strings.TrimSpace(execProxyID) == "" {
				return pberrors.NewValidation("--proxy is required", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			if err := unlockVault(cmd.Context(), deps.vault, false); err != nil {
				return err
			}
			defer func() { _ = deps.vault.Lock() }()

			childCode, pending, err := deps.service.ExecWithProxy(cmd.Context(), core.ExecInput{
				Actor:       opts.actor,
				Interactive: isInteractive(),
				ApprovalID:  execApprovalID,
				ProxyID:     execProxyID,
				CommandName: cmdArgs[0],
				Args:        cmdArgs[1:],
				Stdout:      stdout,
				Stderr:      stderr,
			}, deps.broker)
			if err != nil {
				pendingApproval = pending
				return err
			}
			exitCode = contracts.ExitCode(childCode)
			return nil
		},
	}
	execCmd.Flags().StringVar(&execProxyID, "proxy", "", "Proxy ID")
	execCmd.Flags().StringVar(&execApprovalID, "approval-id", "", "Approved out-of-band approval ID")

	// --- approval commands ---
	approvalCmd := &cobra.Command{
		Use:   "approval",
		Short: "Inspect and decide out-of-band approval requests",
	}

	var approvalStatusFilter string
	approvalListCmd := &cobra.Command{
		Use:   "list",
		Short: "List approval requests",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge approval list"
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			items, err := deps.service.ListApprovalsAs(cmd.Context(), opts.actor, approvalStatusFilter)
			if err != nil {
				return err
			}
			if !opts.jsonOut {
				for _, a := range items {
					_, _ = fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\t%s\n",
						a.ApprovalID, a.Action, a.Scope, a.Status, a.ExpiresAt.Format(time.RFC3339))
				}
				if len(items) == 0 {
					_, _ = fmt.Fprintln(stdout, "no approvals found")
				}
				return nil
			}
			exitCode = writeOutput(lastCmdName, items, nil, nil)
			return nil
		},
	}
	approvalListCmd.Flags().StringVar(&approvalStatusFilter, "status", "", "Filter by status (pending, approved, denied, consumed, expired)")

	newApprovalDecisionCmd := func(verb string) *cobra.Command {
		var decisionID, decisionNote string
		short := "Approve a pending out-of-band request"
		pastVerb := "approved"
		if verb == "deny" {
			short = "Deny a pending out-of-band request"
			pastVerb = "denied"
		}
		cmd := &cobra.Command{
			Use:   verb,
			Short: short,
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				lastCmdName = "proxybridge approval " + verb
				if strings.TrimSpace(decisionID) == "" {
					return pberrors.NewValidation("--id is required", nil)
				}
				deps, err := openService(cmd.Context())
				if err != nil {
					return err
				}
				defer func() { _ = deps.store.Close() }()

				var sum contracts.ApprovalSummary
				if verb == "deny" {
					sum, err = deps.service.DenyRequest(cmd.Context(), decisionID, opts.actor, decisionNote)
				} else {
					sum, err = deps.service.ApproveRequest(cmd.Context(), decisionID, opts.actor, decisionNote)
				}
				if err != nil {
					return err
				}
				if !opts.jsonOut {
					_, _ = fmt.Fprintf(stdout, "%s: approval_id=%s action=%s target=%s params_hash=%s\n",
						pastVerb, sum.ApprovalID, sum.Action, sum.TargetRef, sum.ParamsHash)
					return nil
				}
				exitCode = writeOutput(lastCmdName, sum, nil, nil)
				return nil
			},
		}
		cmd.Flags().StringVar(&decisionID, "id", "", "Approval ID")
		cmd.Flags().StringVar(&decisionNote, "note", "", "Optional operator note")
		return cmd
	}

	approvalApproveCmd := newApprovalDecisionCmd("approve")
	approvalDenyCmd := newApprovalDecisionCmd("deny")
	approvalCmd.AddCommand(approvalListCmd, approvalApproveCmd, approvalDenyCmd)

	// --- audit commands ---
	auditCmd := &cobra.Command{
		Use:   "audit",
		Short: "Inspect and verify append-only hash-chained audit logs",
	}
	var auditAnchorHash string
	auditVerifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify SHA-256 hash chain integrity across audit_log",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge audit verify"
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			res, err := deps.service.VerifyAuditChainAs(cmd.Context(), opts.actor)
			if err != nil {
				if opts.jsonOut {
					exitCode = writeOutput(lastCmdName, nil, err, nil)
					return errSilentHandled{code: exitCode}
				}
				return err
			}
			if trimAnchor := strings.TrimSpace(auditAnchorHash); trimAnchor != "" {
				if !strings.EqualFold(res.LastEntryHash, trimAnchor) {
					err := pberrors.NewAuditTampered("audit anchor mismatch: chain was truncated or re-chained since the anchor was taken")
					if opts.jsonOut {
						exitCode = writeOutput(lastCmdName, res, err, nil)
						return errSilentHandled{code: exitCode}
					}
					return err
				}
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "valid=%t checked=%d last_seq=%d last_entry_hash=%s\n", res.Valid, res.CheckedCount, res.LastSeq, res.LastEntryHash)
				return nil
			}
			exitCode = writeOutput(lastCmdName, res, nil, nil)
			return nil
		},
	}
	auditVerifyCmd.Flags().StringVar(&auditAnchorHash, "anchor-hash", "", "Expected last entry_hash from a previously stored audit anchor")

	auditAnchorCmd := &cobra.Command{
		Use:   "anchor",
		Short: "Print the latest audit chain position (seq, entry_hash, timestamp) for external anchoring",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge audit anchor"
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			anchor, err := deps.service.AuditAnchor(cmd.Context(), opts.actor)
			if err != nil {
				if opts.jsonOut {
					exitCode = writeOutput(lastCmdName, nil, err, nil)
					return errSilentHandled{code: exitCode}
				}
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "seq=%d entry_hash=%s timestamp=%s\n", anchor.Seq, anchor.EntryHash, anchor.Timestamp.Format(contracts.TimestampLayout()))
				return nil
			}
			exitCode = writeOutput(lastCmdName, anchor, nil, nil)
			return nil
		},
	}
	auditCmd.AddCommand(auditVerifyCmd, auditAnchorCmd)

	// --- diag commands ---
	diagCmd := &cobra.Command{
		Use:   "diag",
		Short: "Run network diagnostics (latency, reachability, IP, DNS, stability)",
	}

	addDiagProbeFlags := func(c *cobra.Command, samples *int, targetURL, ipEndpoint, dnsHost, dnsLeakEndpoint *string, checkDNSLeak, allowLoopback *bool, timeout *time.Duration) {
		c.Flags().IntVar(samples, "samples", diagnostics.DefaultSamples, "Number of latency/reachability probe samples")
		c.Flags().StringVar(targetURL, "target-url", diagnostics.DefaultTargetURL, "Target HTTP/HTTPS URL for reachability and latency probes")
		c.Flags().StringVar(ipEndpoint, "ip-endpoint", diagnostics.DefaultIPEndpoint, "JSON/text IP-echo endpoint ('none' to skip)")
		c.Flags().StringVar(dnsHost, "dns-host", diagnostics.DefaultDNSHost, "Hostname for local DNS check ('none' to skip)")
		c.Flags().BoolVar(checkDNSLeak, "check-dns-leak", false, "Enable DNS leak probe when --dns-leak-endpoint is configured")
		c.Flags().StringVar(dnsLeakEndpoint, "dns-leak-endpoint", "", "Optional configurable DNS leak check endpoint")
		c.Flags().DurationVar(timeout, "timeout", diagnostics.DefaultTimeout, "Per-probe timeout")
		c.Flags().BoolVar(allowLoopback, "allow-loopback", false, "Allow loopback targets (for local testing)")
	}

	var checkProxyID, checkTargetURL, checkIPEndpoint, checkDNSHost, checkDNSLeakEndpoint string
	var checkSamples int
	var checkDNSLeak, checkAllowLoopback, checkCompareDirect bool
	var checkTimeout time.Duration

	diagCheckCmd := &cobra.Command{
		Use:   "check",
		Short: "Run diagnostics through a configured proxy_id",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge diag check"
			if strings.TrimSpace(checkProxyID) == "" {
				return pberrors.NewValidation("--proxy is required", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			if err := unlockVault(cmd.Context(), deps.vault, false); err != nil {
				return err
			}
			defer func() { _ = deps.vault.Lock() }()

			runner := diagnostics.NewEngine(proxy.ForwarderOptions{
				AllowLoopbackForTest: checkAllowLoopback,
				DialTimeout:          checkTimeout,
			})
			rep, err := deps.service.RunDiagnostics(cmd.Context(), core.RunDiagnosticsInput{
				Actor:   opts.actor,
				Command: lastCmdName,
				ProxyID: checkProxyID,
				Config: core.DiagnosticsConfig{
					TargetURL:       checkTargetURL,
					IPEndpoint:      checkIPEndpoint,
					DNSHost:         checkDNSHost,
					CheckDNSLeak:    checkDNSLeak,
					DNSLeakEndpoint: checkDNSLeakEndpoint,
					Samples:         checkSamples,
					Timeout:         checkTimeout,
					CompareDirect:   checkCompareDirect,
				},
			}, runner)
			if err != nil {
				if opts.jsonOut && rep.RunID != "" {
					exitCode = writeOutput(lastCmdName, rep, err, nil)
					return errSilentHandled{code: exitCode}
				}
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "run_id=%s mode=%s status=%s success_rate=%.2f avg_ms=%d jitter_ms=%d exit_ip=%s\n",
					rep.RunID, rep.Mode, rep.Status, rep.SuccessRate, rep.AvgMS, rep.JitterMS, rep.ExitIP)
				return nil
			}
			exitCode = writeOutput(lastCmdName, rep, nil, nil)
			return nil
		},
	}
	diagCheckCmd.Flags().StringVar(&checkProxyID, "proxy", "", "Proxy ID to test")
	diagCheckCmd.Flags().BoolVar(&checkCompareDirect, "compare-direct", true, "Compare direct vs proxied exit IP")
	addDiagProbeFlags(diagCheckCmd, &checkSamples, &checkTargetURL, &checkIPEndpoint, &checkDNSHost, &checkDNSLeakEndpoint, &checkDNSLeak, &checkAllowLoopback, &checkTimeout)

	var directTargetURL, directIPEndpoint, directDNSHost, directDNSLeakEndpoint string
	var directSamples int
	var directDNSLeak, directAllowLoopback bool
	var directTimeout time.Duration

	diagDirectCmd := &cobra.Command{
		Use:   "direct",
		Short: "Run baseline diagnostics directly (without a proxy)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge diag direct"
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			runner := diagnostics.NewEngine(proxy.ForwarderOptions{
				AllowLoopbackForTest: directAllowLoopback,
				DialTimeout:          directTimeout,
			})
			rep, err := deps.service.RunDiagnostics(cmd.Context(), core.RunDiagnosticsInput{
				Actor:   opts.actor,
				Command: lastCmdName,
				Config: core.DiagnosticsConfig{
					TargetURL:       directTargetURL,
					IPEndpoint:      directIPEndpoint,
					DNSHost:         directDNSHost,
					CheckDNSLeak:    directDNSLeak,
					DNSLeakEndpoint: directDNSLeakEndpoint,
					Samples:         directSamples,
					Timeout:         directTimeout,
				},
			}, runner)
			if err != nil {
				if opts.jsonOut && rep.RunID != "" {
					exitCode = writeOutput(lastCmdName, rep, err, nil)
					return errSilentHandled{code: exitCode}
				}
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "run_id=%s mode=%s status=%s success_rate=%.2f avg_ms=%d jitter_ms=%d exit_ip=%s\n",
					rep.RunID, rep.Mode, rep.Status, rep.SuccessRate, rep.AvgMS, rep.JitterMS, rep.ExitIP)
				return nil
			}
			exitCode = writeOutput(lastCmdName, rep, nil, nil)
			return nil
		},
	}
	addDiagProbeFlags(diagDirectCmd, &directSamples, &directTargetURL, &directIPEndpoint, &directDNSHost, &directDNSLeakEndpoint, &directDNSLeak, &directAllowLoopback, &directTimeout)

	var histProxyID string
	var histLimit int
	diagHistoryCmd := &cobra.Command{
		Use:   "history",
		Short: "List historical diagnostics runs from SQLite",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge diag history"
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			items, err := deps.service.DiagnosticsHistory(cmd.Context(), opts.actor, histProxyID, histLimit)
			if err != nil {
				return err
			}
			if !opts.jsonOut {
				for _, item := range items {
					_, _ = fmt.Fprintf(stdout, "%s\t%s\t%s\tavg=%dms\trate=%.2f\texit_ip=%s\t%s\n",
						item.ID, item.Mode, item.Status, item.LatencyAvgMS, item.SuccessRate, item.ExitIP, item.ProxyID)
				}
				if len(items) == 0 {
					_, _ = fmt.Fprintln(stdout, "no diagnostics runs recorded")
				}
				return nil
			}
			exitCode = writeOutput(lastCmdName, items, nil, nil)
			return nil
		},
	}
	diagHistoryCmd.Flags().StringVar(&histProxyID, "proxy", "", "Filter by proxy_id")
	diagHistoryCmd.Flags().IntVar(&histLimit, "limit", 20, "Maximum runs to return")

	diagCmd.AddCommand(diagCheckCmd, diagDirectCmd, diagHistoryCmd)

	// --- profile commands ---
	profileCmd := &cobra.Command{
		Use:   "profile",
		Short: "Import, list, and redact-export network/VPN profiles",
	}

	var wgProvID, wgLabel, wgConfFile, wgApprovalID string
	var wgConfStdin bool
	profileImportWGCmd := &cobra.Command{
		Use:   "import-wg",
		Short: "Import and validate a WireGuard .conf profile (PrivateKey/PresharedKey isolated in SecretStore)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge profile import-wg"
			if strings.TrimSpace(wgProvID) == "" {
				return pberrors.NewValidation("--provider is required", nil)
			}
			if (wgConfFile == "" && !wgConfStdin) || (wgConfFile != "" && wgConfStdin) {
				return pberrors.NewValidation("specify exactly one of --conf-file or --conf-stdin", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			if err := unlockVault(cmd.Context(), deps.vault, true); err != nil {
				return err
			}
			defer func() { _ = deps.vault.Lock() }()

			const maxWGConfBytes = 256 << 10
			var payload []byte
			if wgConfStdin {
				payload, err = readBoundedBytes(stdin, maxWGConfBytes)
			} else {
				payload, err = readBoundedFile(wgConfFile, maxWGConfBytes)
			}
			if err != nil {
				if pberrors.ExitCodeOf(err) == contracts.ExitUsageValidation {
					return err
				}
				return pberrors.NewGeneral("failed reading WireGuard config", err)
			}
			defer secrets.ZeroBytes(payload)

			sum, pending, err := deps.service.ImportResource(cmd.Context(), core.ImportResourceInput{
				Actor:       opts.actor,
				Interactive: isInteractive(),
				ApprovalID:  wgApprovalID,
				Command:     lastCmdName,
				Action:      "profile.import",
				ProviderID:  wgProvID,
				Protocol:    provider.ProtocolWireGuard,
				Label:       wgLabel,
				Payload:     payload,
			})
			if err != nil {
				pendingApproval = pending
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "profile imported: id=%s protocol=%s status=%s label=%s\n",
					sum.ProxyID, sum.Protocol, sum.Status, sum.Label)
				return nil
			}
			exitCode = writeOutput(lastCmdName, sum, nil, nil)
			return nil
		},
	}
	profileImportWGCmd.Flags().StringVar(&wgProvID, "provider", "", "Provider ID")
	profileImportWGCmd.Flags().StringVar(&wgLabel, "name", "", "Profile label")
	profileImportWGCmd.Flags().StringVar(&wgConfFile, "conf-file", "", "Path to WireGuard .conf file")
	profileImportWGCmd.Flags().BoolVar(&wgConfStdin, "conf-stdin", false, "Read WireGuard .conf from stdin")
	profileImportWGCmd.Flags().StringVar(&wgApprovalID, "approval-id", "", "Approved out-of-band approval ID")

	var profListProvID, profListProto string
	profileListCmd := &cobra.Command{
		Use:   "list",
		Short: "List imported profiles (allowlisted non-secret metadata only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge profile list"
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			items, err := deps.service.ListProfiles(cmd.Context(), opts.actor, profListProvID, profListProto)
			if err != nil {
				return err
			}
			if !opts.jsonOut {
				for _, p := range items {
					_, _ = fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", p.ID, p.Protocol, p.Status, p.Label)
				}
				if len(items) == 0 {
					_, _ = fmt.Fprintln(stdout, "no profiles found")
				}
				return nil
			}
			exitCode = writeOutput(lastCmdName, items, nil, nil)
			return nil
		},
	}
	profileListCmd.Flags().StringVar(&profListProvID, "provider", "", "Filter by provider_id")
	profileListCmd.Flags().StringVar(&profListProto, "protocol", "", "Filter by protocol (wireguard, http, https, socks5)")

	var exportProfID string
	profileExportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export redacted profile configuration (keys replaced with [REDACTED])",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge profile export"
			if strings.TrimSpace(exportProfID) == "" {
				return pberrors.NewValidation("--id is required", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			res, err := deps.service.ExportProfile(cmd.Context(), opts.actor, exportProfID)
			if err != nil {
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprint(stdout, res.RedactedConfig)
				if !strings.HasSuffix(res.RedactedConfig, "\n") {
					_, _ = fmt.Fprintln(stdout)
				}
				return nil
			}
			exitCode = writeOutput(lastCmdName, res, nil, nil)
			return nil
		},
	}
	profileExportCmd.Flags().StringVar(&exportProfID, "id", "", "Profile ID")

	profileCmd.AddCommand(profileImportWGCmd, profileListCmd, profileExportCmd)

	// --- mcp commands ---
	mcpCmd := &cobra.Command{
		Use:   "mcp",
		Short: "Model Context Protocol (MCP) server commands",
	}
	var mcpClientName string
	var mcpAllowLoopback bool
	mcpServeCmd := &cobra.Command{
		Use:   "serve",
		Short: "Run client-agnostic JSON-RPC 2.0 MCP server over stdio",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge mcp serve"
			if mcpAllowLoopback && !allowLoopbackInBuild {
				return pberrors.NewValidation("--allow-loopback is only available in test builds (-tags testloopback)", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			if opts.passphraseFD >= 0 {
				if err := unlockVault(cmd.Context(), deps.vault, false); err != nil {
					return err
				}
				defer func() { _ = deps.vault.Lock() }()
			}

			// MCP clients are untrusted callers: loopback/RFC1918 egress is only reachable
			// in binaries built with -tags testloopback.
			sessions := proxy.NewSessionManager(proxy.ForwarderOptions{
				AllowLoopbackForTest: mcpAllowLoopback && allowLoopbackInBuild,
				AllowLocalUpstream:   opts.allowLocalUpstream,
			})
			sessions.SetExpireHook(func(sessionID, proxyID, ownerActor string) {
				deps.service.RecordAuditEvent(context.Background(), ownerActor, "proxybridge mcp serve", contracts.ScopeWrite, "broker.session_expire", sessionID, "success", map[string]string{
					"proxy_id": proxyID,
				})
			})
			defer sessions.CloseAll()

			clientExplicit := cmd.Flags().Changed("client-name")
			srv := mcp.NewServer(deps.service, sessions, mcp.ServerConfig{
				ServerVersion:        buildVersion,
				ClientName:           mcpClientName,
				ClientNameExplicit:   clientExplicit,
				AllowLoopbackForTest: mcpAllowLoopback && allowLoopbackInBuild,
			})
			if err := srv.Serve(cmd.Context(), stdin, stdout, stderr); err != nil {
				return pberrors.NewGeneral("mcp server terminated with error", err)
			}
			exitCode = contracts.ExitSuccess
			return nil
		},
	}
	mcpServeCmd.Flags().StringVar(&mcpClientName, "client-name", "stdio-client", "Default MCP client name used in audit attribution")
	mcpServeCmd.Flags().BoolVar(&mcpAllowLoopback, "allow-loopback", false, "Allow loopback targets (test builds only)")
	mcpCmd.AddCommand(mcpServeCmd)

	// --- vault commands ---
	vaultCmd := &cobra.Command{
		Use:   "vault",
		Short: "Manage encrypted local credential vault keys",
	}
	var newPassFD int
	var rotateApprovalID string
	vaultRotateCmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotate the vault master passphrase and re-encrypt all stored secrets atomically",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge vault rotate"
			if newPassFD >= 0 && opts.passphraseFD >= 0 && newPassFD == opts.passphraseFD {
				return pberrors.NewValidation("--new-passphrase-fd must differ from --passphrase-fd", nil)
			}
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			initialized, err := deps.vault.IsInitialized(cmd.Context())
			if err != nil {
				return pberrors.NewGeneral("failed to inspect secret vault", err)
			}
			if !initialized {
				return pberrors.NewVaultLocked("secret vault is not initialized; run provider add first")
			}

			oldPass, err := readPassphraseWithPrompts(opts.passphraseFD, "Enter current vault passphrase: ", "", stderr, false)
			if err != nil {
				return err
			}
			defer secrets.ZeroBytes(oldPass)

			newPass, err := readPassphraseWithPrompts(newPassFD, "Enter new vault passphrase: ", "Confirm new vault passphrase: ", stderr, true)
			if err != nil {
				return err
			}
			defer secrets.ZeroBytes(newPass)

			pending, err := deps.service.RotateVaultKey(cmd.Context(), opts.actor, rotateApprovalID, isInteractive(), oldPass, newPass)
			if err != nil {
				pendingApproval = pending
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintln(stdout, "vault master passphrase rotated successfully")
				return nil
			}
			exitCode = writeOutput(lastCmdName, map[string]string{"status": "rotated"}, nil, nil)
			return nil
		},
	}
	vaultRotateCmd.Flags().IntVar(&newPassFD, "new-passphrase-fd", -1, "Read new vault passphrase from open file descriptor (> 2)")
	vaultRotateCmd.Flags().StringVar(&rotateApprovalID, "approval-id", "", "Approved out-of-band approval ID (when non-interactive)")
	vaultCmd.AddCommand(vaultRotateCmd)

	// --- reconcile command ---
	var reconcileProvID string
	reconcileCmd := &cobra.Command{
		Use:   "reconcile",
		Short: "Reconcile stuck operation journal entries against upstream provider state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lastCmdName = "proxybridge reconcile"
			deps, err := openService(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = deps.store.Close() }()

			st, err := deps.service.StatusAs(cmd.Context(), opts.actor, opts.dbPath, opts.vaultPath)
			if err == nil && st.PendingJournal > 0 && st.VaultInitialized && !deps.vault.IsUnlocked() {
				if err := unlockVault(cmd.Context(), deps.vault, false); err != nil {
					return err
				}
				defer func() { _ = deps.vault.Lock() }()
			}

			sum, err := deps.service.ReconcilePending(cmd.Context(), opts.actor, reconcileProvID)
			if err != nil {
				return err
			}
			if !opts.jsonOut {
				_, _ = fmt.Fprintf(stdout, "reconciled=%d aborted=%d unresolved=%d checked=%d\n",
					sum.Reconciled, sum.Aborted, sum.Unresolved, sum.Checked)
				return nil
			}
			exitCode = writeOutput(lastCmdName, sum, nil, nil)
			return nil
		},
	}
	reconcileCmd.Flags().StringVar(&reconcileProvID, "provider", "", "Optional provider ID to limit reconciliation")

	rootCmd.AddCommand(versionCmd, statusCmd, providerCmd, proxyCmd, profileCmd, execCmd, approvalCmd, diagCmd, mcpCmd, auditCmd, vaultCmd, reconcileCmd)

	rootCmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return pberrors.NewValidation("invalid command flags", err)
	})

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := rootCmd.ExecuteContext(sigCtx)
	if err == nil {
		return exitCode
	}
	var handled errSilentHandled
	if errors.As(err, &handled) {
		return handled.code
	}

	if pberrors.ExitCodeOf(err) == contracts.ExitGeneralError && isCobraUsageError(err) {
		err = pberrors.NewValidation("invalid command usage", err)
	}
	return writeOutput(lastCmdName, nil, err, pendingApproval)
}

const maxPassphraseBytes = 4096

func readPassphrase(fd int, promptOut io.Writer, confirm bool) ([]byte, error) {
	return readPassphraseWithPrompts(fd, "Enter vault passphrase: ", "Confirm vault passphrase: ", promptOut, confirm)
}

func readPassphraseWithPrompts(fd int, prompt, confirmPrompt string, promptOut io.Writer, confirm bool) ([]byte, error) {
	if fd >= 0 {
		if fd <= 2 {
			return nil, pberrors.NewValidation("invalid --passphrase-fd: descriptor must be > 2", nil)
		}
		f := os.NewFile(uintptr(fd), "passphrase-fd")
		if f == nil {
			return nil, pberrors.NewValidation("invalid --passphrase-fd", nil)
		}
		defer f.Close()
		raw, err := readBoundedBytes(f, maxPassphraseBytes)
		if err != nil {
			if pberrors.ExitCodeOf(err) == contracts.ExitUsageValidation {
				return nil, err
			}
			return nil, pberrors.NewGeneral("failed reading passphrase from fd", err)
		}
		trimmed := bytes.TrimRight(raw, "\r\n")
		if len(trimmed) == 0 {
			secrets.ZeroBytes(raw)
			return nil, pberrors.NewValidation("passphrase from fd is empty", nil)
		}
		out := append([]byte(nil), trimmed...)
		secrets.ZeroBytes(raw)
		return out, nil
	}

	return readHiddenTTY(prompt, confirm, confirmPrompt, promptOut)
}

func readTokenInput(fromStdin bool, stdin io.Reader, promptOut io.Writer) ([]byte, error) {
	return readSecretOrStdin(fromStdin, "Enter provider API key/token: ", stdin, promptOut, 16384)
}

func readSecretOrStdin(fromStdin bool, ttyPrompt string, stdin io.Reader, promptOut io.Writer, maxBytes int64) ([]byte, error) {
	if fromStdin {
		raw, err := readBoundedBytes(stdin, maxBytes)
		if err != nil {
			if pberrors.ExitCodeOf(err) == contracts.ExitUsageValidation {
				return nil, err
			}
			return nil, pberrors.NewGeneral("failed reading secret input from stdin", err)
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			secrets.ZeroBytes(raw)
			return nil, pberrors.NewValidation("input from stdin is empty", nil)
		}
		out := append([]byte(nil), trimmed...)
		secrets.ZeroBytes(raw)
		return out, nil
	}
	return readHiddenTTY(ttyPrompt, false, "", promptOut)
}

func readBoundedBytes(r io.Reader, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		secrets.ZeroBytes(raw)
		return nil, pberrors.NewValidation(fmt.Sprintf("input exceeds maximum %d bytes", maxBytes), nil)
	}
	return raw, nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > maxBytes {
		return nil, pberrors.NewValidation(fmt.Sprintf("file exceeds maximum %d bytes", maxBytes), nil)
	}
	return readBoundedBytes(f, maxBytes)
}

func readHiddenTTY(prompt string, confirm bool, confirmPrompt string, promptOut io.Writer) ([]byte, error) {
	var ttyFile *os.File
	ttyFD := -1
	if term.IsTerminal(int(os.Stdin.Fd())) {
		ttyFD = int(os.Stdin.Fd())
	} else if f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		ttyFile = f
		ttyFD = int(f.Fd())
		defer ttyFile.Close()
	}

	if ttyFD < 0 {
		return nil, pberrors.NewVaultLocked("vault passphrase/token requires interactive TTY or --passphrase-fd / --token-stdin")
	}

	_, _ = fmt.Fprint(promptOut, prompt)
	first, err := term.ReadPassword(ttyFD)
	_, _ = fmt.Fprintln(promptOut)
	if err != nil {
		return nil, pberrors.NewGeneral("failed reading hidden input", err)
	}
	first = bytes.TrimRight(first, "\r\n")
	if len(first) == 0 {
		secrets.ZeroBytes(first)
		return nil, pberrors.NewValidation("input cannot be empty", nil)
	}
	if !confirm {
		return first, nil
	}

	_, _ = fmt.Fprint(promptOut, confirmPrompt)
	second, err := term.ReadPassword(ttyFD)
	_, _ = fmt.Fprintln(promptOut)
	if err != nil {
		secrets.ZeroBytes(first)
		return nil, pberrors.NewGeneral("failed reading confirmation input", err)
	}
	second = bytes.TrimRight(second, "\r\n")
	defer secrets.ZeroBytes(second)

	if !bytes.Equal(first, second) {
		secrets.ZeroBytes(first)
		return nil, pberrors.NewValidation("passphrases do not match", nil)
	}
	return first, nil
}

type errSilentHandled struct {
	code contracts.ExitCode
}

func (e errSilentHandled) Error() string { return "" }

func isCobraUsageError(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "unknown command") ||
		strings.Contains(msg, "accepts ") ||
		strings.Contains(msg, "requires ") ||
		strings.Contains(msg, "unknown flag")
}

func collectVersionInfo() contracts.VersionInfo {
	cgo := false
	commit := buildCommit
	modified := false
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "CGO_ENABLED":
				cgo = s.Value == "1"
			case "vcs.revision":
				if commit == "dev" && s.Value != "" {
					if len(s.Value) > 12 {
						commit = s.Value[:12]
					} else {
						commit = s.Value
					}
				}
			case "vcs.modified":
				modified = s.Value == "true"
			}
		}
	}
	if commit != "dev" && buildCommit == "dev" && modified {
		commit += "+dirty"
	}
	return contracts.VersionInfo{
		Version:    buildVersion,
		Commit:     commit,
		GoVersion:  runtime.Version(),
		GOOS:       runtime.GOOS,
		GOARCH:     runtime.GOARCH,
		CGOEnabled: cgo,
		Driver:     "modernc.org/sqlite",
	}
}

func hasPreDashJSONFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--json" || a == "--json=true" {
			return true
		}
	}
	return false
}

func validateBaseURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return pberrors.NewValidation("--base-url cannot be empty", nil)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return pberrors.NewValidation("invalid --base-url", err)
	}
	if u.User != nil {
		return pberrors.NewValidation("--base-url must not include credentials", nil)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return pberrors.NewValidation("--base-url missing host", nil)
	}
	switch scheme {
	case "https":
		return nil
	case "http":
		if host == "localhost" {
			return nil
		}
		if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().IsLoopback() {
			return nil
		}
		return pberrors.NewValidation("--base-url must use https:// for non-loopback hosts", nil)
	default:
		return pberrors.NewValidation("--base-url scheme must be https (or http for loopback tests)", nil)
	}
}

func defaultStatePaths() (string, string) {
	base, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		home, herr := os.UserHomeDir()
		if herr != nil || strings.TrimSpace(home) == "" {
			base = "."
		} else {
			base = filepath.Join(home, ".config")
		}
	}
	dir := filepath.Join(base, "proxybridge")
	return filepath.Join(dir, "proxybridge.db"), filepath.Join(dir, "vault.enc")
}

func randomRequestID() string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return "req_" + hex.EncodeToString(buf)
}
