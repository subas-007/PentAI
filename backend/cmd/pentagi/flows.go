package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moby/moby/client"

	"pentagi/backend/internal/config"
	"pentagi/backend/internal/engine"
	"pentagi/backend/internal/flowstore"
	"pentagi/backend/internal/httpapi"
	"pentagi/backend/internal/llm"
	"pentagi/backend/internal/sandbox"
	"pentagi/backend/internal/scope"
)

// llmTimeout bounds one model request, streamed replies included.
const llmTimeout = 5 * time.Minute

// attachFlows attaches the flow engine to the API when a chat model is configured. Without one,
// the flow routes answer 503. It returns the function that closes the engine connection.
func attachFlows(ctx context.Context, api *httpapi.Server, pool *pgxpool.Pool, cfg config.Config) (func(), error) {
	cli, err := sandbox.NewEngineClient(cfg.DockerHost, cfg.DockerCertPath)
	if err != nil {
		return nil, fmt.Errorf("connecting to the tool engine: %w", err)
	}
	closeEngine := func() { _ = cli.Close() }
	controlPlane, err := prepareEngine(ctx, cli, cfg)
	if err != nil {
		closeEngine()
		return nil, err
	}
	if cfg.LLM.BaseURL == "" {
		slog.Warn("no chat model is configured, so flows are unavailable")
		return closeEngine, nil
	}
	provider, err := llm.NewOpenAI(cfg.LLM.BaseURL, cfg.LLM.APIKey, &http.Client{Timeout: llmTimeout})
	if err != nil {
		closeEngine()
		return nil, fmt.Errorf("configuring the chat model: %w", err)
	}
	allow, err := sandbox.NewImageAllowlist([]string{cfg.DockerToolImage})
	if err != nil {
		closeEngine()
		return nil, fmt.Errorf("tool image: %w", err)
	}
	store := flowstore.New(pool)
	api.AttachFlows(store, engine.New(store, provider, cfg.LLM.ModelFor, flowOpener(cli, cfg, controlPlane, allow)))
	return closeEngine, nil
}

// flowOpener opens a flow's sandbox for the flow's scope, on the engine that prepareEngine checked.
func flowOpener(cli *client.Client, cfg config.Config, controlPlane []netip.Prefix, allow sandbox.ImageAllowlist) engine.Opener {
	return func(ctx context.Context, flowID string, entries []string) (sandbox.Sandbox, func(context.Context) error, error) {
		sc, err := scope.Parse(entries)
		if err != nil {
			return nil, nil, fmt.Errorf("flow scope: %w", err)
		}
		ref, err := sandbox.ParseImageRef(cfg.DockerToolImage)
		if err != nil {
			return nil, nil, err
		}
		spec, err := sandbox.NewContainerSpec(ref, "pentagi-flow-"+flowID)
		if err != nil {
			return nil, nil, err
		}
		egress := sandbox.Egress{GatewayImage: cfg.DockerEgressImage, ControlPlane: controlPlane}
		for _, entry := range entries {
			if err := addScopeEntry(ctx, &egress, sc, entry, ipv4Lookup{}); err != nil {
				return nil, nil, err
			}
		}
		sb, err := sandbox.OpenFlow(ctx, cli, flowID, spec, allow, egress)
		if err != nil {
			return nil, nil, err
		}
		return sb, sb.Close, nil
	}
}

// addScopeEntry adds one scope entry to the egress. An address or block is allowed as written. A
// name is pinned to the addresses it resolves to now, and each must sit inside the scope. A
// wildcard cannot be pinned, and flows do not support IPv6 yet, so both are refused.
func addScopeEntry(ctx context.Context, eg *sandbox.Egress, sc scope.Scope, entry string, r scope.Resolver) error {
	if strings.HasPrefix(entry, "*.") {
		return fmt.Errorf("scope entry %q is a wildcard, which cannot be pinned to addresses", entry)
	}
	if p, err := netip.ParsePrefix(entry); err == nil {
		return allowPrefix(eg, p.Masked())
	}
	if a, err := netip.ParseAddr(entry); err == nil {
		return allowPrefix(eg, netip.PrefixFrom(a, a.BitLen()))
	}
	pin, err := sc.PinHost(ctx, entry, r)
	if err != nil {
		return fmt.Errorf("scope entry %q: %w", entry, err)
	}
	eg.Pins = append(eg.Pins, pin)
	return nil
}

func allowPrefix(eg *sandbox.Egress, p netip.Prefix) error {
	if !p.Addr().Is4() {
		return fmt.Errorf("scope entry %s is IPv6, which flows do not support yet", p)
	}
	eg.Allow = append(eg.Allow, p)
	return nil
}

// ipv4Lookup resolves names to IPv4 addresses only, because flows reach IPv4 only. A dual-stack
// name then pins its IPv4 addresses instead of failing.
type ipv4Lookup struct{}

func (ipv4Lookup) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
}
