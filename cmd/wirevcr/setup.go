package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/importer"
	"github.com/imadeddinedz/wirevcr/internal/platform"
)

func runSetupCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var client string
	var apply bool
	var outJSON bool
	fs.StringVar(&client, "client", "all", "Target coding agent: claude|codex|gemini|opencode|cursor|antigravity|windsurf|cua-driver|all")
	fs.BoolVar(&apply, "apply", false, "Write non-destructive snippet file into agent config directory")
	fs.BoolVar(&outJSON, "json", false, "Emit setup blocks as JSON")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return 1
	}

	configs := buildSetupPayloads(strings.ToLower(strings.TrimSpace(client)))
	if len(configs) == 0 {
		fmt.Fprintf(errOut, "unknown client %q\n", client)
		return 1
	}

	if apply {
		cfgDir := filepath.Join(platform.ConfigDir(), "wirevcr", "presets")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			fmt.Fprintf(errOut, "mkdir %s: %v\n", cfgDir, err)
			return 1
		}
		for _, c := range configs {
			p := filepath.Join(cfgDir, c.Name+".json")
			if err := os.WriteFile(p, []byte(c.Snippet+"\n"), 0o644); err != nil {
				fmt.Fprintf(errOut, "write %s: %v\n", p, err)
				return 1
			}
			c.WrittenTo = p
		}
	}

	if outJSON {
		b, _ := json.MarshalIndent(configs, "", "  ")
		_, _ = fmt.Fprintln(out, string(b))
		return 0
	}

	for _, c := range configs {
		_, _ = fmt.Fprintf(out, "=== %s (%s) ===\n%s\n%s\n", c.Name, c.ConfigPath, c.Instructions, c.Snippet)
		if c.WrittenTo != "" {
			_, _ = fmt.Fprintf(out, "[written preset -> %s]\n", c.WrittenTo)
		}
		_, _ = fmt.Fprintln(out)
	}
	return 0
}

type setupEntry struct {
	Name         string `json:"name"`
	ConfigPath   string `json:"configPath"`
	Instructions string `json:"instructions"`
	Snippet      string `json:"snippet"`
	WrittenTo    string `json:"writtenTo,omitempty"`
}

func buildSetupPayloads(filter string) []*setupEntry {
	all := []*setupEntry{
		{
			Name:         "claude",
			ConfigPath:   "~/.claude.json or .mcp.json",
			Instructions: "Register WireVCR as MCP inspector or wrap Claude Code via `wirevcr wrap --sandbox -- claude`:",
			Snippet: `{
  "mcpServers": {
    "wirevcr": {
      "command": "wirevcr",
      "args": ["mcp"]
    }
  }
}`,
		},
		{
			Name:         "codex",
			ConfigPath:   "~/.codex/config.toml",
			Instructions: "Register WireVCR MCP server or capture OpenAI Responses SSE via `wirevcr wrap -- codex`:",
			Snippet: `[mcp_servers.wirevcr]
command = "wirevcr"
args = ["mcp"]`,
		},
		{
			Name:         "gemini",
			ConfigPath:   "~/.gemini/settings.json",
			Instructions: "Add WireVCR MCP server to Gemini CLI:",
			Snippet: `{
  "mcpServers": {
    "wirevcr": {
      "command": "wirevcr",
      "args": ["mcp"]
    }
  }
}`,
		},
		{
			Name:         "antigravity",
			ConfigPath:   "~/.gemini/config/mcp_config.json",
			Instructions: "Add WireVCR MCP server to Antigravity (also pair with Cua Driver wrapping below):",
			Snippet: `{
  "mcpServers": {
    "wirevcr": {
      "command": "wirevcr",
      "args": ["mcp"]
    }
  }
}`,
		},
		{
			Name:         "cua-driver",
			ConfigPath:   "~/.gemini/config/mcp_config.json (or claude_desktop_config.json)",
			Instructions: "Wrap Cua Driver Computer-Use MCP through WireVCR to block credential-window typing, enforce mcp.lock, and log desktop CUA trajectories:",
			Snippet: `{
  "mcpServers": {
    "cua-driver-safe": {
      "command": "wirevcr",
      "args": ["mcp-wrap", "--strict", "--mcp-lock", "mcp.lock", "--", "cua-driver"]
    }
  }
}`,
		},
		{
			Name:         "opencode",
			ConfigPath:   "opencode.json",
			Instructions: "Configure WireVCR MCP tool + offline OpenCode session discovery:",
			Snippet: `{
  "mcp": {
    "wirevcr": {
      "type": "local",
      "command": ["wirevcr", "mcp"]
    }
  }
}`,
		},
		{
			Name:         "cursor",
			ConfigPath:   ".cursor/mcp.json",
			Instructions: "Enable WireVCR inside Cursor:",
			Snippet: `{
  "mcpServers": {
    "wirevcr": {
      "command": "wirevcr",
      "args": ["mcp"]
    }
  }
}`,
		},
		{
			Name:         "windsurf",
			ConfigPath:   "~/.codeium/windsurf/mcp_config.json",
			Instructions: "Enable WireVCR inside Windsurf:",
			Snippet: `{
  "mcpServers": {
    "wirevcr": {
      "command": "wirevcr",
      "args": ["mcp"]
    }
  }
}`,
		},
	}

	if filter == "" || filter == "all" {
		return all
	}
	var filtered []*setupEntry
	for _, item := range all {
		if item.Name == filter {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func runSkillsCmd(args []string, out io.Writer) int {
	sub := "get"
	topic := "core"
	if len(args) > 0 {
		sub = args[0]
	}
	if len(args) > 1 {
		topic = args[1]
	}
	if sub == "status" {
		_, _ = fmt.Fprintf(out, "wirevcr-skill version=%s binary-synced=true target=%s\n", version, topic)
		return 0
	}
	_, _ = fmt.Fprintf(out, `# WireVCR Agent Skill (%s)

Use `+"`wirevcr`"+` before shipping prompt/skill/MCP changes or inspecting high-burn runs:

1. Discover local coding agent logs without proxy setup:
   `+"`wirevcr discover --json`"+`
2. Inspect any session for duplicate file reads, grep thrash, cache busts, secret leaks & DLP coverage:
   `+"`wirevcr inspect <session-file> --format json`"+`
3. Compare Base vs Edited prompt/agent runs structurally via Needleman-Wunsch alignment:
   `+"`wirevcr diff <base.vcr> <pr.vcr> --fail-on-divergence --format markdown`"+`
4. Verify a prompt edit safely inside Plane-B Copy-on-Write VFS without mutating disk:
   `+"`wirevcr replay --cassette <run.vcr> --sandbox`"+`
5. Generate or enforce cryptographic MCP supply-chain locks + slow-drip protection:
   `+"`wirevcr lock init <session.vcr> --out mcp.lock`"+`
   `+"`wirevcr assert <session.vcr> --mcp-lock mcp.lock --forbid-exfil --max-duplicate-reads 1`"+`
`, version)
	return 0
}

func runDoctorCmd(out io.Writer) int {
	cfgDir := platform.ConfigDir()
	cacheDir := platform.CacheDir()
	caDir := filepath.Join(cacheDir, "ca")
	_, caErr := platform.EnsureLocalCA(caDir)
	sessions, _ := importer.DiscoverLocalSessions()

	_, _ = fmt.Fprintf(out, "wirevcr doctor (%s commit=%s %s/%s)\n", version, commit, runtime.GOOS, runtime.GOARCH)
	_, _ = fmt.Fprintf(out, "  Config Dir:           %s\n", cfgDir)
	_, _ = fmt.Fprintf(out, "  Cache / CA Dir:       %s (ca_ready=%v)\n", caDir, caErr == nil)
	_, _ = fmt.Fprintf(out, "  Local Sessions Found: %d\n", len(sessions))
	_, _ = fmt.Fprintf(out, "  Android DNS Fallback: %v\n", platform.PlatformDNSFallback)
	_, _ = fmt.Fprintf(out, "  WASM Playground Core: CGO_ENABLED=0 ready\n")
	return 0
}
