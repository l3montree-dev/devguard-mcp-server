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
	addrFlag := flag.String("addr", "", "HTTP listen address (overrides MCP_HTTP_ADDR, default 127.0.0.1:8080)")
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
	srv := mcpserver.New(client, mcpserver.Options{
		PAT:        cfg.PAT,
		APIBaseURL: cfg.APIBaseURL,
	}, logger)
	return srv.Run(context.Background(), &mcp.StdioTransport{})
}

func runHTTP(cfg *config.Config, logger *slog.Logger) error {
	allowEnvFallback := mcpauth.ListenAllowsEnvPATFallback(cfg.HTTPAddr)
	if allowEnvFallback && cfg.PAT != "" {
		logger.Info("HTTP env PAT fallback enabled (loopback listen address)")
	} else if !allowEnvFallback {
		logger.Info("HTTP env PAT fallback disabled; clients must send Authorization or X-Devguard-Pat")
	}

	getServer := func(req *http.Request) *mcp.Server {
		pat := resolveHTTPPAT(req, cfg.PAT, allowEnvFallback)
		if pat == "" {
			return nil
		}
		client := api.NewClient(cfg.APIBaseURL, pat, logger)
		return mcpserver.New(client, mcpserver.Options{
			PAT:        pat,
			APIBaseURL: cfg.APIBaseURL,
		}, logger)
	}

	// Stateless: each request builds a server with that request's PAT, so
	// sessions cannot be resumed under a different credential.
	mcpHandler := mcp.NewStreamableHTTPHandler(getServer, &mcp.StreamableHTTPOptions{
		Logger:   logger,
		Stateless: true,
	})

	mux := http.NewServeMux()
	mux.Handle("/mcp", requirePAT(cfg.PAT, allowEnvFallback, mcpHandler))
	mux.Handle("/mcp/", requirePAT(cfg.PAT, allowEnvFallback, mcpHandler))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	logger.Info("listening for streamable HTTP MCP",
		"addr", cfg.HTTPAddr,
		"path", "/mcp",
		"stateless", true,
		"envPATFallback", allowEnvFallback,
	)
	return http.ListenAndServe(cfg.HTTPAddr, mux)
}

func resolveHTTPPAT(r *http.Request, envPAT string, allowEnvFallback bool) string {
	if tok := mcpauth.PATFromRequest(r); tok != "" {
		return tok
	}
	if allowEnvFallback {
		return strings.TrimSpace(envPAT)
	}
	return ""
}

func requirePAT(envPAT string, allowEnvFallback bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if resolveHTTPPAT(r, envPAT, allowEnvFallback) == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="devguard-mcp"`)
			msg := "missing DevGuard PAT: set Authorization: Bearer <token> or X-Devguard-Pat"
			if allowEnvFallback {
				msg += " (or DEVGUARD_PAT on loopback)"
			}
			http.Error(w, msg, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
