package config

import (
	"reflect"
	"strings"
	"testing"
)

// validEnv is a configuration that loads without error. Each test copies it
// and changes only the key it is about.
func validEnv() map[string]string {
	return map[string]string{
		"DATABASE_URL":           "postgres://pentagi@db:5432/pentagi?sslmode=require",
		"MIGRATION_DATABASE_URL": "postgres://pentagi_owner@db:5432/pentagi?sslmode=require",
		"ADMIN_USER":             "admin",
		"ADMIN_PASSWORD":         "correct-horse-battery",
		"SERVER_TLS_CERT_PATH":   "/run/secrets/cert.pem",
		"SERVER_TLS_KEY_PATH":    "/run/secrets/key.pem",
	}
}

// load runs Load against a map. A missing key reads as "", like os.Getenv.
func load(env map[string]string) (Config, error) {
	return Load(func(key string) string { return env[key] })
}

// expectRejectedNaming asserts Load fails and that the error names key. It
// returns the error text so a test can also check what the error leaves out.
func expectRejectedNaming(t *testing.T, env map[string]string, key string) string {
	t.Helper()
	_, err := load(env)
	if err == nil {
		t.Fatalf("Load() error = nil, want an error naming %s", key)
	}
	if !strings.Contains(err.Error(), key) {
		t.Errorf("Load() error = %q, want it to name %s", err, key)
	}
	return err.Error()
}

func TestLoadAcceptsValidTLSConfig(t *testing.T) {
	cfg, err := load(validEnv())
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}
	want := Config{
		DatabaseURL:          "postgres://pentagi@db:5432/pentagi?sslmode=require",
		MigrationDatabaseURL: "postgres://pentagi_owner@db:5432/pentagi?sslmode=require",
		AdminUser:            "admin",
		AdminPassword:        "correct-horse-battery",
		ListenAddr:           "127.0.0.1:8443",
		UseTLS:               true,
		TLSCertPath:          "/run/secrets/cert.pem",
		TLSKeyPath:           "/run/secrets/key.pem",
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("Load() = %+v, want %+v", cfg, want)
	}
}

func TestLoadRejectsEmptyRequiredKey(t *testing.T) {
	for _, key := range []string{"DATABASE_URL", "MIGRATION_DATABASE_URL", "ADMIN_USER"} {
		t.Run(key, func(t *testing.T) {
			env := validEnv()
			env[key] = ""
			expectRejectedNaming(t, env, key)
		})
	}
}

func TestLoadRejectsPlaceholderValueWithoutEchoingIt(t *testing.T) {
	cases := []struct{ key, value string }{
		{"DATABASE_URL", "CHANGE_ME_DATABASE_URL"},
		{"ADMIN_USER", "CHANGE_ME_ADMIN"},
		{"ADMIN_PASSWORD", "CHANGE_ME_ADMIN_PASSWORD"},
		{"SERVER_TLS_CERT_PATH", "/run/CHANGE_ME/cert.pem"},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			env := validEnv()
			env[tc.key] = tc.value
			msg := expectRejectedNaming(t, env, tc.key)
			if strings.Contains(msg, tc.value) {
				t.Errorf("Load() error %q echoes the value of %s", msg, tc.key)
			}
		})
	}
}

func TestLoadDefaultsToTLSAndLoopbackListener(t *testing.T) {
	cfg, err := load(validEnv())
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8443" {
		t.Errorf("ListenAddr = %q, want 127.0.0.1:8443", cfg.ListenAddr)
	}
	if !cfg.UseTLS {
		t.Error("UseTLS = false, want true by default")
	}
}

func TestLoadTreatsEmptyOptionalKeysAsUnset(t *testing.T) {
	env := validEnv()
	env["SERVER_LISTEN_ADDR"] = ""
	env["SERVER_USE_SSL"] = ""
	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8443" || !cfg.UseTLS {
		t.Errorf("got ListenAddr=%q UseTLS=%v, want the defaults", cfg.ListenAddr, cfg.UseTLS)
	}
}

func TestLoadRejectsMalformedSSLFlag(t *testing.T) {
	for _, v := range []string{"yes", "off", "2"} {
		t.Run(v, func(t *testing.T) {
			env := validEnv()
			env["SERVER_USE_SSL"] = v
			expectRejectedNaming(t, env, "SERVER_USE_SSL")
		})
	}
}

func TestLoadRequiresTLSFilesWhenSSLIsOnByDefault(t *testing.T) {
	for _, key := range []string{"SERVER_TLS_CERT_PATH", "SERVER_TLS_KEY_PATH"} {
		t.Run(key, func(t *testing.T) {
			env := validEnv()
			delete(env, key)
			expectRejectedNaming(t, env, key)
		})
	}
}

func TestLoadAllowsPlainHTTPOnLoopback(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8443", "127.0.0.2:8443", "[::1]:8443", "localhost:8443"} {
		t.Run(addr, func(t *testing.T) {
			env := validEnv()
			env["SERVER_USE_SSL"] = "false"
			env["SERVER_LISTEN_ADDR"] = addr
			cfg, err := load(env)
			if err != nil {
				t.Fatalf("Load() error = %v, want nil", err)
			}
			if cfg.UseTLS || cfg.ListenAddr != addr {
				t.Errorf("got UseTLS=%v ListenAddr=%q, want UseTLS=false ListenAddr=%q", cfg.UseTLS, cfg.ListenAddr, addr)
			}
		})
	}
}

// An empty host (":8443") binds every interface, so it is not loopback.
func TestLoadRejectsPlainHTTPOffLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8443", ":8443", "10.0.0.5:8443", "[::]:8443", "example.com:8443"} {
		t.Run(addr, func(t *testing.T) {
			env := validEnv()
			env["SERVER_USE_SSL"] = "false"
			env["SERVER_LISTEN_ADDR"] = addr
			expectRejectedNaming(t, env, "SERVER_LISTEN_ADDR")
		})
	}
}

func TestLoadAllowsTLSOnAnyAddress(t *testing.T) {
	env := validEnv()
	env["SERVER_LISTEN_ADDR"] = "0.0.0.0:8443"
	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}
	if !cfg.UseTLS || cfg.ListenAddr != "0.0.0.0:8443" {
		t.Errorf("got UseTLS=%v ListenAddr=%q", cfg.UseTLS, cfg.ListenAddr)
	}
}

// SPA_DIR is optional: empty means the server serves the API only.
func TestLoadReadsOptionalSPADir(t *testing.T) {
	env := validEnv()
	env["SPA_DIR"] = "/srv/pentagi/web"
	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}
	if cfg.SPADir != "/srv/pentagi/web" {
		t.Errorf("SPADir = %q, want /srv/pentagi/web", cfg.SPADir)
	}

	cfg, err = load(validEnv())
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}
	if cfg.SPADir != "" {
		t.Errorf("SPADir = %q with SPA_DIR unset, want empty", cfg.SPADir)
	}
}

func TestLoadRejectsMalformedListenAddress(t *testing.T) {
	for _, addr := range []string{"8443", "127.0.0.1:99999", "127.0.0.1:0", "127.0.0.1:8443/../x"} {
		t.Run(addr, func(t *testing.T) {
			env := validEnv()
			env["SERVER_LISTEN_ADDR"] = addr
			expectRejectedNaming(t, env, "SERVER_LISTEN_ADDR")
		})
	}
}

// ADMIN_PASSWORD only creates the first admin. After that it is ignored, so a
// restart must not need it. A placeholder is still refused when it is set.
func TestLoadAcceptsAnAbsentAdminPassword(t *testing.T) {
	env := validEnv()
	delete(env, "ADMIN_PASSWORD")
	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load() without ADMIN_PASSWORD = %v, want nil", err)
	}
	if cfg.AdminPassword != "" {
		t.Errorf("AdminPassword = %q, want empty", cfg.AdminPassword)
	}
}
