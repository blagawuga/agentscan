// Command agentscan-mcp exposes agentscan as a Model Context Protocol server.
//
// This is how an AI coding agent checks itself: the agent calls scan_agent_configs
// before committing, and gets back the secrets it just wrote into its own config
// files.
//
// Read-only on purpose. An MCP tool that rewrites files can destroy work, and the
// agent calling it is exactly the thing we are auditing. `agentscan fix` stays a
// human-invoked CLI command.
//
// Wire it into Claude Code / Cursor / Codex:
//
//	{
//	  "mcpServers": {
//	    "agentscan": { "command": "agentscan-mcp" }
//	  }
//	}
package main

import (
	"context"
	"log"

	"github.com/blagawuga/agentscan/internal/mcpserver"
)

// version is injected at build time: -X main.version=…
var version = "0.1.0"

func main() {
	if err := mcpserver.Run(context.Background(), version); err != nil {
		log.Fatalf("agentscan-mcp: %v", err)
	}
}
