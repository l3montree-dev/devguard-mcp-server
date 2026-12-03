package config

import (
	"testing"
)

func TestLoadHTTPAllowsMissingPATUntilValidate(t *testing.T) {
	t.Setenv("DEVGUARD_PAT", "")
	t.Setenv("MCP_TRANSPORT", "http")
	t.Setenv("MCP_HTTP_ADDR", "127.0.0.1:9090")
	t.Setenv("DEVGUARD_API_URL", "https://example.test/api/v1")

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Transport = TransportHTTP
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.PAT != "" {
		t.Fatalf("expected empty PAT, got %q", cfg.PAT)
	}
	if cfg.HTTPAddr != "127.0.0.1:9090" {
		t.Fatalf("addr=%q", cfg.HTTPAddr)
	}
}

func TestValidateStdioRequiresPAT(t *testing.T) {
	cfg := &Config{Transport: TransportStdio, PAT: ""}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestFlagOverrideToHTTPSkipsPAT(t *testing.T) {
	t.Setenv("DEVGUARD_PAT", "")
	t.Setenv("MCP_TRANSPORT", "stdio") // would fail if validated before override
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Transport = TransportHTTP
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}
