package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/l3montree-dev/devguard-mcp-server/internal/api"
	mcpauth "github.com/l3montree-dev/devguard-mcp-server/internal/auth"
	"github.com/l3montree-dev/devguard-mcp-server/internal/config"
	"github.com/l3montree-dev/devguard-mcp-server/internal/mcpserver"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	transportFlag := flag.String("transport", "", "MCP transport: stdio or http (overrides MCP_TRANSPORT)")
	addrFlag := flag.String("addr", "", "HTTP listen address (overrides MCP_HTTP_ADDR, default :8080)")
	flag.Parse()

	cfg := config.MustLoad()
	if *transportFlag != "" {
		cfg.Transport = strings.ToLower(strings.TrimSpace(*transportFlag))
	}
	if *addrFlag != "" {
		cfg.HTTPAddr = *addrFlag
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}

	logger.Info("starting devguard-mcp-server",
		"apiBaseURL", cfg.APIBaseURL,
		"transport", cfg.Transport,
	)

	switch cfg.Transport {
	case config.TransportHTTP:
		if err := runHTTP(cfg, logger); err != nil {
			logger.Error("http server error", "err", err)
			os.Exit(1)
		}
	default:
		if err := runStdio(cfg, logger); err != nil {
			logger.Error("server error", "err", err)
			os.Exit(1)
		}
	}
}

func runStdio(cfg *config.Config, logger *slog.Logger) error {
	client := api.NewClient(cfg.APIBaseURL, cfg.PAT, logger)
	srv := mcpserver.New(client, logger)
	return srv.Run(context.Background(), &mcp.StdioTransport{})
}

func runHTTP(cfg *config.Config, logger *slog.Logger) error {
	getServer := func(req *http.Request) *mcp.Server {
		pat := mcpauth.ResolvePAT(req, cfg.PAT)
		if pat == "" {
			return nil
		}
		client := api.NewClient(cfg.APIBaseURL, pat, logger)
		return mcpserver.New(client, logger)
	}

	mcpHandler := mcp.NewStreamableHTTPHandler(getServer, &mcp.StreamableHTTPOptions{
		Logger: logger,
	})

	mux := http.NewServeMux()
	mux.Handle("/mcp", requirePAT(cfg.PAT, mcpHandler))
	mux.Handle("/mcp/", requirePAT(cfg.PAT, mcpHandler))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	logger.Info("listening for streamable HTTP MCP",
		"addr", cfg.HTTPAddr,
		"path", "/mcp",
		"auth", "Authorization: Bearer <DEVGUARD_PAT> or X-Devguard-Pat (env DEVGUARD_PAT as fallback)",
	)
	return http.ListenAndServe(cfg.HTTPAddr, mux)
}

// requirePAT rejects requests that have neither a PAT header nor an env fallback.
func requirePAT(envPAT string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mcpauth.ResolvePAT(r, envPAT) == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="devguard-mcp"`)
			http.Error(w, "missing DevGuard PAT: set Authorization: Bearer <token>, X-Devguard-Pat, or DEVGUARD_PAT", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
