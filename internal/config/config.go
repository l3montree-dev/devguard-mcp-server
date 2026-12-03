package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/joho/godotenv"
)

const (
	TransportStdio = "stdio"
	TransportHTTP  = "http"
)

type Config struct {
	PAT        string // optional in HTTP mode when clients send a header
	APIBaseURL string
	Transport  string // stdio | http
	HTTPAddr   string // listen address for HTTP mode
}

// Load reads configuration from the environment / .env file.
// Call Validate after applying CLI flag overrides.
func Load() (*Config, error) {
	_ = godotenv.Load()

	transport := strings.ToLower(strings.TrimSpace(os.Getenv("MCP_TRANSPORT")))
	if transport == "" {
		transport = TransportStdio
	}

	baseURL := os.Getenv("DEVGUARD_API_URL")
	if baseURL == "" {
		baseURL = "https://api.devguard.org/api/v1"
	}

	httpAddr := strings.TrimSpace(os.Getenv("MCP_HTTP_ADDR"))
	if httpAddr == "" {
		httpAddr = "127.0.0.1:8080"
	}

	return &Config{
		PAT:        strings.TrimSpace(os.Getenv("DEVGUARD_PAT")),
		APIBaseURL: baseURL,
		Transport:  transport,
		HTTPAddr:   httpAddr,
	}, nil
}

// Validate checks transport and PAT rules after flag overrides are applied.
func (c *Config) Validate() error {
	c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	if c.Transport != TransportStdio && c.Transport != TransportHTTP {
		return fmt.Errorf("transport must be %q or %q, got %q", TransportStdio, TransportHTTP, c.Transport)
	}
	if c.Transport == TransportStdio && c.PAT == "" {
		return fmt.Errorf("DEVGUARD_PAT environment variable is required for stdio transport")
	}
	if c.HTTPAddr == "" {
		c.HTTPAddr = "127.0.0.1:8080"
	}
	return nil
}

func MustLoad() *Config {
	cfg, err := Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	return cfg
}
