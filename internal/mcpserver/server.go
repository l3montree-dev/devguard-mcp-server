package mcpserver

import (
	"log/slog"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/l3montree-dev/devguard-mcp-server/internal/api"
	"github.com/l3montree-dev/devguard-mcp-server/internal/tool/asset"
	"github.com/l3montree-dev/devguard-mcp-server/internal/tool/org"
	"github.com/l3montree-dev/devguard-mcp-server/internal/tool/project"
	"github.com/l3montree-dev/devguard-mcp-server/internal/tool/registry"
	"github.com/l3montree-dev/devguard-mcp-server/internal/tool/scanner"
	"github.com/l3montree-dev/devguard-mcp-server/internal/tool/vuln"
)

// New builds a fully registered DevGuard MCP server for the given API client.
func New(client api.Client, logger *slog.Logger) *mcp.Server {
	_ = logger

	reg := registry.New()
	org.Register(reg, client)
	project.Register(reg, client)
	asset.Register(reg, client)
	vuln.Register(reg, client)
	scanner.Register(reg, client)

	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "devguard-mcp-server",
		Version: "0.0.1",
	}, nil)
	reg.RegisterAll(srv)
	return srv
}
