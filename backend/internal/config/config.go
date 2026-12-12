// Package config loads the server configuration from environment variables.
// Every value is checked here, so the rest of the server can trust it.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"pentagi/backend/internal/llm"
)

const (
	placeholderMarker = "CHANGE_ME"
	defaultListenAddr = "127.0.0.1:8443"
)

// Config is the validated server configuration.
type Config struct {
	DatabaseURL string
	// MigrationDatabaseURL runs the schema migrations as the owner. The server itself
	// connects with DatabaseURL, the least-privileged runtime role.
	MigrationDatabaseURL string
	AdminUser            string
	AdminPassword        string
	ListenAddr           string
	UseTLS               bool
	TLSCertPath          string
	TLSKeyPath           string
	// SPADir is the built web UI; empty serves the API only.
	SPADir string
	// LLM is the chat-model endpoint. An empty BaseURL means none is configured.
	LLM LLM
	// DockerHost is the tool engine, as tcp:// with TLS. Empty means none is configured.
	DockerHost string
	// DockerCertPath holds the CA and the client certificate and key for DockerHost.
	DockerCertPath string
	// DockerToolImage is the digest-pinned image the startup isolation self-test runs in.
	DockerToolImage string
	// DockerEgressImage is the egress gateway, by digest or content ID. It enforces every flow's egress.
	DockerEgressImage string
	// HostAddresses are the Docker host's own addresses, which no flow may reach. Each is a prefix.
	HostAddresses []netip.Prefix
}

// Load reads and validates the configuration. Errors name the key but never
// its value, so secrets cannot leak through logs.
func Load(getenv func(string) string) (Config, error) {
	var cfg Config
	var err error

	if cfg.DatabaseURL, err = required(getenv, "DATABASE_URL"); err != nil {
		return Config{}, err
	}
	if cfg.MigrationDatabaseURL, err = required(getenv, "MIGRATION_DATABASE_URL"); err != nil {
		return Config{}, err
	}
	if cfg.AdminUser, err = required(getenv, "ADMIN_USER"); err != nil {
		return Config{}, err
	}
	if cfg.AdminPassword, err = optional(getenv, "ADMIN_PASSWORD", ""); err != nil {
		return Config{}, err
	}
	if cfg.UseTLS, err = parseTLSFlag(getenv); err != nil {
		return Config{}, err
	}
	if cfg.ListenAddr, err = optional(getenv, "SERVER_LISTEN_ADDR", defaultListenAddr); err != nil {
		return Config{}, err
	}
	host, err := parseListenAddr(cfg.ListenAddr)
	if err != nil {
		return Config{}, err
	}
	if cfg.SPADir, err = optional(getenv, "SPA_DIR", ""); err != nil {
		return Config{}, err
	}
	if cfg.LLM, err = loadLLM(getenv); err != nil {
		return Config{}, err
	}
	if cfg.DockerHost, cfg.DockerCertPath, err = loadDocker(getenv); err != nil {
		return Config{}, err
	}
	if cfg.DockerHost != "" {
		if cfg.DockerToolImage, err = required(getenv, "DOCKER_TOOL_IMAGE"); err != nil {
			return Config{}, err
		}
		if cfg.DockerEgressImage, err = required(getenv, "DOCKER_EGRESS_IMAGE"); err != nil {
			return Config{}, err
		}
		raw, err := required(getenv, "DOCKER_HOST_ADDRESSES")
		if err != nil {
			return Config{}, err
		}
		if cfg.HostAddresses, err = parseHostAddresses(raw); err != nil {
			return Config{}, err
		}
	}
	if cfg.UseTLS {
		if cfg.TLSCertPath, err = required(getenv, "SERVER_TLS_CERT_PATH"); err != nil {
			return Config{}, err
		}
		if cfg.TLSKeyPath, err = required(getenv, "SERVER_TLS_KEY_PATH"); err != nil {
			return Config{}, err
		}
		return cfg, nil
	}
	if !isLoopback(host) {
		return Config{}, errors.New("SERVER_LISTEN_ADDR must be loopback when SERVER_USE_SSL is false")
	}
	return cfg, nil
}

// read returns a raw value and refuses placeholders. The error names the key only.
func read(getenv func(string) string, key string) (string, error) {
	v := getenv(key)
	if strings.Contains(v, placeholderMarker) {
		return "", fmt.Errorf("%s still holds a placeholder value; set a real value in .env", key)
	}
	return v, nil
}

func required(getenv func(string) string, key string) (string, error) {
	v, err := read(getenv, key)
	if err != nil {
		return "", err
	}
	if v == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	return v, nil
}

func optional(getenv func(string) string, key, fallback string) (string, error) {
	v, err := read(getenv, key)
	if err != nil {
		return "", err
	}
	if v == "" {
		return fallback, nil
	}
	return v, nil
}

// parseTLSFlag defaults to TLS on, so a missing flag never means plain HTTP.
func parseTLSFlag(getenv func(string) string) (bool, error) {
	raw, err := optional(getenv, "SERVER_USE_SSL", "true")
	if err != nil {
		return false, err
	}
	on, err := strconv.ParseBool(raw)
	if err != nil {
		return false, errors.New("SERVER_USE_SSL must be true or false")
	}
	return on, nil
}

// parseListenAddr checks host:port and returns the host.
func parseListenAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", errors.New("SERVER_LISTEN_ADDR must be host:port")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", errors.New("SERVER_LISTEN_ADDR has an invalid port")
	}
	return host, nil
}

// loadDocker reads the optional tool engine. Only TLS over tcp:// is accepted, so the
// host's Docker socket can never be configured. A host needs the certificate directory
// that goes with it.
func loadDocker(getenv func(string) string) (string, string, error) {
	host, err := optional(getenv, "DOCKER_HOST", "")
	if err != nil || host == "" {
		return "", "", err
	}
	if !strings.HasPrefix(host, "tcp://") {
		return "", "", errors.New("DOCKER_HOST must be tcp:// with TLS; the host Docker socket is never used")
	}
	certPath, err := required(getenv, "DOCKER_CERT_PATH")
	if err != nil {
		return "", "", err
	}
	return host, certPath, nil
}

// parseHostAddresses reads the Docker host's addresses, comma-separated. Each entry is an
// address or a prefix. A bare address becomes a single-address prefix. Anything else is
// refused, because a flow must never be allowed to reach an entry the operator meant to deny.
func parseHostAddresses(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if p, err := netip.ParsePrefix(entry); err == nil {
			out = append(out, p)
			continue
		}
		a, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, errors.New("DOCKER_HOST_ADDRESSES must list IP addresses or prefixes, separated by commas")
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// llmRoles are the agent roles that may override the default model (spec §5).
var llmRoles = []string{
	"PRIMARY", "ASSISTANT", "PENTESTER", "CODER", "INSTALLER", "SEARCHER", "ENRICHER",
	"MEMORIST", "GENERATOR", "REFINER", "REPORTER", "ADVISER", "REFLECTOR", "PLANNER",
}

// LLM is the chat-model endpoint and the model each agent role runs on.
type LLM struct {
	BaseURL string
	APIKey  llm.Secret
	// Model runs every role that has no entry in RoleModels.
	Model      string
	RoleModels map[string]string // keyed by role name, e.g. "PENTESTER"
}

// ModelFor returns the model an agent role runs on.
func (l LLM) ModelFor(role string) string {
	if m, ok := l.RoleModels[role]; ok {
		return m
	}
	return l.Model
}

// loadLLM reads the optional chat-model setting. With no LLM_SERVER_URL the
// server starts without a model, and the other LLM keys are not read.
func loadLLM(getenv func(string) string) (LLM, error) {
	base, err := optional(getenv, "LLM_SERVER_URL", "")
	if err != nil || base == "" {
		return LLM{}, err
	}
	if _, err := llm.ParseEndpoint(base); err != nil {
		return LLM{}, fmt.Errorf("LLM_SERVER_URL: %w", err)
	}
	apiType, err := optional(getenv, "LLM_SERVER_API_TYPE", "openai")
	if err != nil {
		return LLM{}, err
	}
	if apiType != "openai" {
		return LLM{}, errors.New("LLM_SERVER_API_TYPE must be openai")
	}
	key, err := required(getenv, "LLM_SERVER_KEY")
	if err != nil {
		return LLM{}, err
	}
	model, err := required(getenv, "LLM_MODEL")
	if err != nil {
		return LLM{}, err
	}
	roles := map[string]string{}
	for _, role := range llmRoles {
		m, err := optional(getenv, "LLM_MODEL_"+role, "")
		if err != nil {
			return LLM{}, err
		}
		if m != "" {
			roles[role] = m
		}
	}
	return LLM{BaseURL: base, APIKey: llm.Secret(key), Model: model, RoleModels: roles}, nil
}

// isLoopback is true only for a literal loopback IP or the name localhost.
// An empty host (":8443") binds every interface, so it is not loopback.
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
