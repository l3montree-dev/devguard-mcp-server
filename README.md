# DevGuard MCP Server

> [!WARNING]  
> **Proof of Concept** This integration is not yet production-ready. It is intended for experimentation and feedback only. Share your thoughts in the [GitHub Discussion](https://github.com/l3montree-dev/devguard/discussions/1906).


A [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server that connects Claude and other MCP-compatible AI assistants to the [DevGuard](https://devguard.org) security platform.

It lets your AI assistant scan repositories for vulnerabilities, manage security findings, and triage risks — directly from the chat.

## Quick Start

| Step | What to do |
|------|------------|
| **1. Get a PAT** | Create a Personal Access Token in your [DevGuard account settings](https://app.devguard.org) |
| **2. Install the server** | Download the binary for your platform from the [Releases page](https://github.com/l3montree-dev/devguard-mcp-server/releases) |
| **3. Connect to your AI** | Add the server to any MCP-compatible AI client (Claude, Cursor, Copilot, etc.) with your PAT (see [Setup](#setup-in-claude-desktop) below) |

---

## What it can do

- List organizations, projects, and assets in DevGuard
- Run security scans: dependency (SCA), secrets, SAST, IaC, container images
- Upload SBOM, SARIF, and VEX documents
- List and assess vulnerabilities with detailed CVE/CVSS/EPSS data
- Accept risks or mark findings as false positives with justification

> [!WARNING]  
> **Use with caution in production projects.** AI assistants can make mistakes  especially when assessing vulnerabilities. Any risk acceptance, false-positive marking, or finding management done through the MCP server should be reviewed by a human before it is treated as final. We strongly recommend against letting an AI assistant make security decisions in production environments without human review.

## Requirements

- A [DevGuard](https://devguard.org) account with a Personal Access Token (PAT)
- Any MCP-compatible AI client — Claude Desktop, Cursor, GitHub Copilot, Windsurf, or any other tool that supports MCP

## Installation

### Download the binary

Download the latest binary for your platform from the [Releases](https://github.com/l3montree-dev/devguard-mcp-server/releases) page:

| Platform | File |
|----------|------|
| Linux amd64 | `devguard-mcp-linux-amd64` |
| Linux arm64 | `devguard-mcp-linux-arm64` |
| macOS amd64 | `devguard-mcp-darwin-amd64` |
| macOS arm64 | `devguard-mcp-darwin-arm64` |
| Windows amd64 | `devguard-mcp-windows-amd64.exe` |
| Windows arm64 | `devguard-mcp-windows-arm64.exe` |

Make the binary executable (Linux/macOS):

```bash
chmod +x devguard-mcp-linux-amd64
```

### Build from source

```bash
git clone https://github.com/l3montree-dev/devguard/mcp-server
cd mcp-server
go build -o devguard-mcp ./cmd/mcp-server
```

## Configuration

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DEVGUARD_PAT` | Stdio: yes · HTTP: optional* | — | DevGuard Personal Access Token |
| `DEVGUARD_API_URL` | No | `https://api.devguard.org/api/v1` | Custom API URL (for self-hosted instances) |
| `MCP_TRANSPORT` | No | `stdio` | Transport: `stdio` or `http` (streamable HTTP) |
| `MCP_HTTP_ADDR` | No | `127.0.0.1:8080` | Listen address when `MCP_TRANSPORT=http` (loopback by default) |

\* In HTTP mode prefer `Authorization: Bearer <token>` or `X-Devguard-Pat` on
each request. `DEVGUARD_PAT` is only accepted as a fallback when the server
listens on a loopback address. Binding `:8080` / `0.0.0.0` requires a per-request
header. HTTP mode is **stateless** (no resumable sessions) so each request uses
that request’s PAT.

You can set these as environment variables or in a `.env` file in the working directory.
Flags `--transport` and `--addr` override the env vars.

### HTTP streaming mode

```bash
MCP_TRANSPORT=http ./devguard-mcp
# or
./devguard-mcp --transport http --addr 127.0.0.1:8080
```

- MCP endpoint: `POST http://127.0.0.1:8080/mcp` (streamable HTTP, stateless)
- Health: `GET http://127.0.0.1:8080/healthz`
- Auth (per request, preferred): `Authorization: Bearer <DEVGUARD_PAT>`
- Auth (alternate header): `X-Devguard-Pat: <DEVGUARD_PAT>`
- Auth (loopback-only fallback): process env `DEVGUARD_PAT`

Example Cursor / client URL config (shape varies by client):

```json
{
  "mcpServers": {
    "devguard": {
      "url": "http://127.0.0.1:8080/mcp",
      "headers": {
        "Authorization": "Bearer your-pat-here"
      }
    }
  }
}
```

## Setup

The DevGuard MCP server works with any MCP-compatible AI client. The examples below show Claude Desktop and Claude Code (VS Code), but the same approach applies to Cursor, GitHub Copilot, Windsurf, and others — refer to your client's MCP documentation for the exact config location.

## Setup in Claude Desktop

Add the following to your Claude Desktop config file:
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "devguard": {
      "command": "/path/to/devguard-mcp-*"
      "env": {
        "DEVGUARD_PAT": "your-pat-here",
        "DEVGUARD_API_URL": "https://your-self-hosted-instance/api/v1"
      }
    }
  }
}
```

Restart Claude Desktop — the DevGuard tools will be available in your next conversation.

## Setup in VS Code (Claude Code)

Add the server to your project or user config via the Claude Code CLI:

```bash
claude mcp add devguard /path/to/devguard-mcp -e DEVGUARD_PAT=your-pat-here
```

Or add it manually to `~/.claude.json` in your user directory:

```json
{
  "mcpServers": {
    "devguard": {
      "command": "/path/to/devguard-mcp-*",
      "env": {
        "DEVGUARD_PAT": "your-pat-here",
        "DEVGUARD_API_URL": "https://your-self-hosted-instance/api/v1"
      }
    }
  }
}
```

To verify the server was added successfully, run:

```bash
claude mcp list
```

You should see `devguard` listed. The tools will be available in your next Claude Code session.
