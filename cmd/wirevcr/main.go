//go:build !js && !wasm

// Command wirevcr provides the single-binary AI coding-agent & MCP flight
// recorder, Plane-A/B CoW VFS sandbox replay engine, Needleman-Wunsch
// trajectory differ, Tokenflation/cache-bust profiler, capability firewall,
// interactive ANSI TUI, loopback web UI, and stdio MCP server.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/cassette"
	"github.com/imadeddinedz/wirevcr/internal/diff"
	"github.com/imadeddinedz/wirevcr/internal/friction"
	"github.com/imadeddinedz/wirevcr/internal/importer"
	"github.com/imadeddinedz/wirevcr/internal/mcp"
	"github.com/imadeddinedz/wirevcr/internal/mcpproxy"
	"github.com/imadeddinedz/wirevcr/internal/report"
	"github.com/imadeddinedz/wirevcr/internal/sandbox"
	"github.com/imadeddinedz/wirevcr/internal/security"
	"github.com/imadeddinedz/wirevcr/internal/server"
	"github.com/imadeddinedz/wirevcr/internal/tui"
	"github.com/imadeddinedz/wirevcr/internal/types"
	"github.com/imadeddinedz/wirevcr/internal/vfs"
)

var (
	version = "v0.1.0"
	commit  = "dev"
	date    = "unknown"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 0 {
		printUsage(out)
		return types.ExitOK
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "-h", "--help", "help":
		printUsage(out)
		return types.ExitOK
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(out, "wirevcr %s (commit=%s date=%s %s/%s)\n", version, commit, date, runtime.GOOS, runtime.GOARCH)
		return types.ExitOK
	case "doctor":
		return runDoctorCmd(out)
	case "setup":
		return runSetupCmd(rest, out, errOut)
	case "skills":
		return runSkillsCmd(rest, out)
	case "discover":
		return runDiscoverCmd(rest, out, errOut)
	case "import":
		return runImportCmd(rest, out, errOut)
	case "inspect", "audit":
		return runInspectCmd(rest, out, errOut)
	case "diff":
		return runDiffCmd(rest, out, errOut)
	case "replay":
		return runReplayCmd(ctx, rest, out, errOut)
	case "record", "wrap":
		return runRecordCmd(ctx, rest, out, errOut)
	case "mcp-wrap":
		return runMCPWrapCmd(ctx, rest, in, out, errOut)
	case "friction", "gain", "stats":
		return runGainCmd(rest, out, errOut)
	case "lock":
		return runLockCmd(rest, out, errOut)
	case "security-map":
		return runSecurityMapCmd(rest, out, errOut)
	case "assert":
		return runAssertCmd(rest, out, errOut)
	case "export":
		return runExportCmd(rest, out, errOut)
	case "tui":
		return runTUICmd(rest, in, out, errOut)
	case "serve":
		return runServeCmd(ctx, rest, out, errOut)
	case "mcp":
		if err := mcp.ServeStdio(ctx, in, out); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(errOut, "wirevcr mcp: %v\n", err)
			return types.ExitError
		}
		return types.ExitOK
	default:
		fmt.Fprintf(errOut, "unknown command %q\n\n", sub)
		printUsage(errOut)
		return types.ExitError
	}
}

func printUsage(w io.Writer) {
	_, _ = io.WriteString(w, `wirevcr — Wire-level AI coding-agent & MCP flight recorder, CoW sandbox replay,
Needleman-Wunsch trajectory diff, Tokenflation profiler, and capability firewall.

Usage:
  wirevcr <command> [flags]

Commands:
  discover      Scan local Claude Code, Codex, Gemini CLI, OpenCode, and Antigravity sessions
  import        Convert native session logs or raw wire traces into portable .vcr cassettes
  inspect       Audit a session for Tokenflation waste, cache-busts, and security violations
  diff          Compare Base vs PR agent trajectories using Needleman-Wunsch alignment
  replay        Execute safe Plane-B CoW VFS sandbox replay (or Plane-A mock proxy)
  record        Launch a wrapped command under HTTP/MITM + CoW workspace tracking
  mcp-wrap      Wrap an MCP stdio server with inline mcp.lock + SQL/Shell/DLP guardrails
  friction      Show cumulative local Tokenflation & waste savings ledger (alias: gain)
  lock          Generate or verify cryptographic mcp.lock supply-chain tool/UI pins
  security-map  Display per-host DLP & cloaking coverage map + capability findings
  assert        Enforce deterministic CI friction & security thresholds
  export        Export secret-sanitized .vcr cassette or self-contained portable HTML report
  tui           Launch interactive ANSI terminal inspector
  serve         Launch loopback web dashboard (127.0.0.1 only)
  mcp           Start JSON-RPC 2.0 MCP server over stdio
  setup         Print/write MCP + proxy setup presets for Claude, Codex, Gemini, Cua Driver, etc.
  skills        Print binary-synced agent usage instructions
  doctor        Check CA certs, runtime environment, and local session directories
  version       Print wirevcr build metadata
`)
}

func runDiscoverCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var asJSON bool
	var limit int
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	fs.IntVar(&limit, "limit", 30, "Maximum sessions to list")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}
	sessions, err := importer.DiscoverLocalSessions()
	if err != nil {
		fmt.Fprintf(errOut, "discover: %v\n", err)
		return types.ExitError
	}
	if limit > 0 && len(sessions) > limit {
		sessions = sessions[:limit]
	}
	if asJSON {
		b, _ := json.MarshalIndent(sessions, "", "  ")
		_, _ = fmt.Fprintln(out, string(b))
		return types.ExitOK
	}
	if len(sessions) == 0 {
		_, _ = fmt.Fprintln(out, "No local sessions found across Claude Code, Codex, Gemini CLI, OpenCode, or Antigravity.")
		return types.ExitOK
	}
	_, _ = fmt.Fprintf(out, "%-12s %-18s %-10s %s\n", "HARNESS", "ID", "SIZE", "PATH")
	for _, s := range sessions {
		_, _ = fmt.Fprintf(out, "%-12s %-18s %-10d %s\n", s.Harness, truncateCLI(s.ID, 18), s.SizeBytes, s.Path)
	}
	return types.ExitOK
}

func runImportCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var outPath, harnessOverride string
	var sanitize bool
	fs.StringVar(&outPath, "out", "", "Write .vcr JSONL output path (defaults to stdout)")
	fs.StringVar(&harnessOverride, "harness", "", "Override harness name")
	fs.BoolVar(&sanitize, "sanitize", false, "Redact secrets on export")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(errOut, "usage: wirevcr import <session-file> [--out session.vcr]")
		return types.ExitError
	}
	c, err := loadCassetteArg(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(errOut, "import %s: %v\n", fs.Arg(0), err)
		return types.ExitError
	}
	if harnessOverride != "" {
		c.Harness = harnessOverride
	}
	if sanitize {
		c = cassette.ExportSanitized(c, nil)
	}
	cassette.FinalizeSummary(c)
	var buf bytes.Buffer
	if err := cassette.WriteJSONL(&buf, c); err != nil {
		fmt.Fprintf(errOut, "write jsonl: %v\n", err)
		return types.ExitError
	}
	if outPath != "" {
		if err := writeFileClean(outPath, buf.Bytes()); err != nil {
			fmt.Fprintf(errOut, "write %s: %v\n", outPath, err)
			return types.ExitError
		}
		_, _ = fmt.Fprintf(out, "Imported %s (%s, %d turns, %d tools) -> %s\n", c.ID, c.Harness, len(c.Turns), c.Summary.ToolCallCount, outPath)
		return types.ExitOK
	}
	_, _ = out.Write(buf.Bytes())
	return types.ExitOK
}

func runInspectCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		format      string
		lockPath    string
		jsonOut     string
		markdownOut string
		sarifOut    string
		htmlOut     string
		svgOut      string
		noColor     bool
		noGain      bool
	)
	fs.StringVar(&format, "format", "terminal", "Output format: terminal|json|markdown|sarif|html|svg")
	fs.StringVar(&lockPath, "mcp-lock", "", "Optional path to mcp.lock pin file")
	fs.StringVar(&jsonOut, "json-out", "", "Also write JSON AuditBundle to path")
	fs.StringVar(&markdownOut, "markdown-out", "", "Also write Markdown summary to path")
	fs.StringVar(&sarifOut, "sarif-out", "", "Also write SARIF 2.1.0 to path")
	fs.StringVar(&htmlOut, "html-out", "", "Also write self-contained portable HTML to path")
	fs.StringVar(&svgOut, "svg-out", "", "Also write Tokenflation SVG card to path")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI terminal colors")
	fs.BoolVar(&noGain, "no-gain", false, "Skip appending to local gain ledger")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}

	var target string
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	} else {
		sessions, err := importer.DiscoverLocalSessions()
		if err != nil || len(sessions) == 0 {
			fmt.Fprintln(errOut, "usage: wirevcr inspect <cassette-or-session-file> (or no local sessions discovered)")
			return types.ExitError
		}
		target = sessions[0].Path
	}

	c, err := loadCassetteArg(target)
	if err != nil {
		fmt.Fprintf(errOut, "load %s: %v\n", target, err)
		return types.ExitError
	}
	lock, err := loadOptionalMCPLock(lockPath)
	if err != nil {
		fmt.Fprintf(errOut, "load mcp-lock %s: %v\n", lockPath, err)
		return types.ExitError
	}

	fr := friction.Analyze(c)
	sec := security.InspectCassette(c, types.DefaultPolicy(), lock)
	bundle := &types.AuditBundle{Cassette: c, Friction: fr, Security: sec}

	if !noGain {
		_ = friction.AppendGain(friction.DefaultLedgerPath(), c, fr, sec)
	}

	if jsonOut != "" {
		jb, _ := json.MarshalIndent(bundle, "", "  ")
		if err := writeFileClean(jsonOut, jb); err != nil {
			fmt.Fprintf(errOut, "write %s: %v\n", jsonOut, err)
			return types.ExitError
		}
	}
	if markdownOut != "" {
		if err := writeFileClean(markdownOut, []byte(report.RenderInspectMarkdown(bundle))); err != nil {
			fmt.Fprintf(errOut, "write %s: %v\n", markdownOut, err)
			return types.ExitError
		}
	}
	if sarifOut != "" {
		sr, err := report.RenderSARIF(bundle, nil)
		if err == nil {
			_ = writeFileClean(sarifOut, []byte(sr))
		}
	}
	if htmlOut != "" {
		if err := writeFileClean(htmlOut, []byte(report.RenderPortableHTML(bundle, nil))); err != nil {
			fmt.Fprintf(errOut, "write %s: %v\n", htmlOut, err)
			return types.ExitError
		}
	}
	if svgOut != "" {
		if err := writeFileClean(svgOut, []byte(report.RenderFrictionSVG(bundle))); err != nil {
			fmt.Fprintf(errOut, "write %s: %v\n", svgOut, err)
			return types.ExitError
		}
	}

	switch strings.ToLower(format) {
	case "json":
		b, _ := json.MarshalIndent(bundle, "", "  ")
		_, _ = fmt.Fprintln(out, string(b))
	case "markdown", "md":
		_, _ = io.WriteString(out, report.RenderInspectMarkdown(bundle))
	case "sarif":
		sr, err := report.RenderSARIF(bundle, nil)
		if err != nil {
			fmt.Fprintf(errOut, "sarif: %v\n", err)
			return types.ExitError
		}
		_, _ = io.WriteString(out, sr)
	case "html":
		_, _ = io.WriteString(out, report.RenderPortableHTML(bundle, nil))
	case "svg":
		_, _ = io.WriteString(out, report.RenderFrictionSVG(bundle))
	default:
		_, _ = io.WriteString(out, report.RenderInspectTerminal(bundle, !noColor))
	}
	return types.ExitOK
}

func runDiffCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		format            string
		maxTokenDeltaPct  float64
		maxWasteDeltaPct  float64
		failOnDivergence  bool
		failOnCacheBust   bool
		strictOrder       bool
		jsonOut           string
		markdownOut       string
		sarifOut          string
		svgOut            string
		noColor           bool
	)
	fs.StringVar(&format, "format", "terminal", "Output format: terminal|json|markdown|sarif|svg")
	fs.Float64Var(&maxTokenDeltaPct, "max-token-delta-pct", 0, "Fail CI gate if token growth exceeds percentage (>0)")
	fs.Float64Var(&maxWasteDeltaPct, "max-waste-delta-pct", 0, "Fail CI gate if waste % increases more than value (>0)")
	fs.BoolVar(&failOnDivergence, "fail-on-divergence", false, "Fail CI gate on structural trajectory divergence")
	fs.BoolVar(&failOnCacheBust, "fail-on-cache-bust", false, "Fail CI gate on prompt cache bust in PR run")
	fs.BoolVar(&strictOrder, "strict-order", false, "Strict step ordering")
	fs.StringVar(&jsonOut, "json-out", "", "Also write TrajectoryDiff JSON to path")
	fs.StringVar(&markdownOut, "markdown-out", "", "Also write Markdown diff to path")
	fs.StringVar(&sarifOut, "sarif-out", "", "Also write SARIF 2.1.0 to path")
	fs.StringVar(&svgOut, "svg-out", "", "Also write Diff SVG card to path")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI terminal colors")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}
	if fs.NArg() < 2 {
		fmt.Fprintln(errOut, "usage: wirevcr diff <base.vcr> <pr.vcr> [flags]")
		return types.ExitError
	}
	a, err := loadCassetteArg(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(errOut, "load base %s: %v\n", fs.Arg(0), err)
		return types.ExitError
	}
	b, err := loadCassetteArg(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(errOut, "load pr %s: %v\n", fs.Arg(1), err)
		return types.ExitError
	}

	opts := types.DiffOptions{
		MaxTokenDeltaPct: maxTokenDeltaPct,
		MaxWasteDeltaPct: maxWasteDeltaPct,
		FailOnDivergence: failOnDivergence,
		FailOnCacheBust:  failOnCacheBust,
		StrictOrder:      strictOrder,
	}
	d, err := diff.Compute(a, b, opts)
	if err != nil {
		fmt.Fprintf(errOut, "diff: %v\n", err)
		return types.ExitError
	}

	if jsonOut != "" {
		jb, _ := json.MarshalIndent(d, "", "  ")
		_ = writeFileClean(jsonOut, jb)
	}
	if markdownOut != "" {
		_ = writeFileClean(markdownOut, []byte(report.RenderDiffMarkdown(d)))
	}
	if sarifOut != "" {
		if sr, serr := report.RenderSARIF(nil, d); serr == nil {
			_ = writeFileClean(sarifOut, []byte(sr))
		}
	}
	if svgOut != "" {
		_ = writeFileClean(svgOut, []byte(report.RenderDiffSVG(d)))
	}

	switch strings.ToLower(format) {
	case "json":
		jb, _ := json.MarshalIndent(d, "", "  ")
		_, _ = fmt.Fprintln(out, string(jb))
	case "markdown", "md":
		_, _ = io.WriteString(out, report.RenderDiffMarkdown(d))
	case "sarif":
		sr, err := report.RenderSARIF(nil, d)
		if err != nil {
			fmt.Fprintf(errOut, "sarif: %v\n", err)
			return types.ExitError
		}
		_, _ = io.WriteString(out, sr)
	case "svg":
		_, _ = io.WriteString(out, report.RenderDiffSVG(d))
	default:
		_, _ = io.WriteString(out, report.RenderDiffTerminal(d, !noColor))
	}
	if !d.GatePassed {
		return types.ExitGateFailed
	}
	return types.ExitOK
}

func runReplayCmd(ctx context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		cassPath   string
		callsPath  string
		patchOut   string
		format     string
		fuzzy      float64
		sandboxRun bool
	)
	fs.StringVar(&cassPath, "cassette", "", "Path to recorded .vcr or session file")
	fs.StringVar(&callsPath, "calls", "", "Optional JSON file containing []ToolCall sequence to test")
	fs.StringVar(&patchOut, "patch-out", "", "Write simulated CoW unified patch to path")
	fs.StringVar(&format, "format", "terminal", "Output format: terminal|json|patch")
	fs.Float64Var(&fuzzy, "fuzzy", 0.5, "Normalized Jaccard threshold for Rung-3 fuzzy schema matching")
	fs.BoolVar(&sandboxRun, "sandbox", true, "Enforce Plane-B CoW VFS sandbox isolation")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}

	remaining := fs.Args()
	dashIdx := -1
	for i, a := range remaining {
		if a == "--" {
			dashIdx = i
			break
		}
	}
	if cassPath == "" && dashIdx != 0 && len(remaining) > 0 {
		cassPath = remaining[0]
	}
	if cassPath == "" {
		fmt.Fprintln(errOut, "usage: wirevcr replay --cassette <run.vcr> [--calls calls.json] [--patch-out cow.patch]")
		return types.ExitError
	}

	c, err := loadCassetteArg(cassPath)
	if err != nil {
		fmt.Fprintf(errOut, "load %s: %v\n", cassPath, err)
		return types.ExitError
	}

	// Optional Plane-A mocked-upstream CLI replay when `-- <cmd>` is supplied.
	if dashIdx >= 0 && dashIdx+1 < len(remaining) {
		cmdName := remaining[dashIdx+1]
		cmdArgs := remaining[dashIdx+2:]
		res, err := sandbox.RunWrapped(ctx, sandbox.WrapConfig{
			Command:        cmdName,
			Args:           cmdArgs,
			Harness:        c.Harness,
			SandboxCopy:    sandboxRun,
			ReplayCassette: c,
			Stdout:         out,
			Stderr:         errOut,
		})
		if err != nil {
			fmt.Fprintf(errOut, "plane-a replay: %v\n", err)
			return types.ExitError
		}
		if patchOut != "" && res.UnifiedDiff != "" {
			_ = writeFileClean(patchOut, []byte(res.UnifiedDiff))
		}
		return res.ExitCode
	}

	var calls []types.ToolCall
	if callsPath != "" {
		rawCalls, err := os.ReadFile(callsPath)
		if err != nil {
			fmt.Fprintf(errOut, "read calls %s: %v\n", callsPath, err)
			return types.ExitError
		}
		if err := json.Unmarshal(rawCalls, &calls); err != nil {
			fmt.Fprintf(errOut, "parse calls json: %v\n", err)
			return types.ExitError
		}
	} else {
		for _, t := range c.Turns {
			calls = append(calls, t.ToolCalls...)
		}
	}

	eng := vfs.NewReplayEngine(c, fuzzy)
	rep := eng.ReplayTrajectory(calls)
	if patchOut != "" && rep.UnifiedPatch != "" {
		_ = writeFileClean(patchOut, []byte(rep.UnifiedPatch))
	}

	switch strings.ToLower(format) {
	case "json":
		b, _ := json.MarshalIndent(rep, "", "  ")
		_, _ = fmt.Fprintln(out, string(b))
	case "patch":
		_, _ = io.WriteString(out, rep.UnifiedPatch)
	default:
		_, _ = fmt.Fprintf(out, "WireVCR Plane-B CoW Replay [%s]\n", rep.CassetteID)
		_, _ = fmt.Fprintf(out, "  Exact=%d  CoW-VFS=%d  Fuzzy=%d  Blocked=%d\n", rep.ExactHits, rep.VFSHits, rep.FuzzyHits, rep.BlockedCount)
		for _, st := range rep.Steps {
			_, _ = fmt.Fprintf(out, "  - [%-15s] %-16s target=%s blocked=%v\n", st.Rung.String(), st.ToolName, st.Target, st.Blocked)
		}
		if rep.UnifiedPatch != "" {
			_, _ = fmt.Fprintf(out, "\nSimulated CoW Patch:\n%s\n", rep.UnifiedPatch)
		}
	}
	return types.ExitOK
}

func runRecordCmd(ctx context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		outPath    string
		workspace  string
		harness    string
		sandboxCp  bool
		sanitize   bool
	)
	fs.StringVar(&outPath, "out", "session.vcr", "Output .vcr cassette path")
	fs.StringVar(&workspace, "workspace", "", "Workspace directory to snapshot/isolate")
	fs.StringVar(&harness, "harness", "cli", "Harness label (claude|codex|gemini|opencode|cli)")
	fs.BoolVar(&sandboxCp, "sandbox", true, "Run child inside isolated Plane-A CoW workspace copy")
	fs.BoolVar(&sanitize, "sanitize", true, "Redact sensitive tokens in saved cassette")

	cmdArgsIdx := -1
	for i, a := range args {
		if a == "--" {
			cmdArgsIdx = i
			break
		}
	}
	flagPart := args
	var childSlice []string
	if cmdArgsIdx >= 0 {
		flagPart = args[:cmdArgsIdx]
		childSlice = args[cmdArgsIdx+1:]
	}
	if err := parseFlagsPermissive(fs, flagPart); err != nil {
		return types.ExitError
	}
	if len(childSlice) == 0 {
		childSlice = fs.Args()
	}
	if len(childSlice) == 0 {
		fmt.Fprintln(errOut, "usage: wirevcr record --out session.vcr [--sandbox] -- <command> [args...]")
		return types.ExitError
	}

	res, err := sandbox.RunWrapped(ctx, sandbox.WrapConfig{
		Command:     childSlice[0],
		Args:        childSlice[1:],
		Workspace:   workspace,
		Harness:     harness,
		SandboxCopy: sandboxCp,
		Stdout:      out,
		Stderr:      errOut,
	})
	if err != nil {
		fmt.Fprintf(errOut, "record: %v\n", err)
		return types.ExitError
	}

	c := res.Cassette
	if sanitize {
		c = cassette.ExportSanitized(c, nil)
	}
	var buf bytes.Buffer
	if err := cassette.WriteJSONL(&buf, c); err != nil {
		fmt.Fprintf(errOut, "write cassette: %v\n", err)
		return types.ExitError
	}
	if err := writeFileClean(outPath, buf.Bytes()); err != nil {
		fmt.Fprintf(errOut, "save %s: %v\n", outPath, err)
		return types.ExitError
	}
	_, _ = fmt.Fprintf(errOut, "[wirevcr] saved cassette %s (%d turns, %d tools, cow_diffs=%d)\n", outPath, len(c.Turns), c.Summary.ToolCallCount, len(res.VFSDiffs))
	return res.ExitCode
}

func runMCPWrapCmd(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("mcp-wrap", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		serverName string
		lockPath   string
		strict     bool
		maxBytes   int
		outVCR     string
	)
	fs.StringVar(&serverName, "name", "mcp", "MCP server name")
	fs.StringVar(&lockPath, "mcp-lock", "", "Optional mcp.lock pin file path")
	fs.BoolVar(&strict, "strict", true, "Block policy/rug-pull/poisoning/SQL-mutation violations inline")
	fs.IntVar(&maxBytes, "max-response-bytes", 16384, "Clamp oversized MCP tool outputs")
	fs.StringVar(&outVCR, "out", "", "Optional cassette output path for captured MCP events")

	dash := -1
	for i, a := range args {
		if a == "--" {
			dash = i
			break
		}
	}
	flagPart := args
	var child []string
	if dash >= 0 {
		flagPart = args[:dash]
		child = args[dash+1:]
	}
	if err := parseFlagsPermissive(fs, flagPart); err != nil {
		return types.ExitError
	}
	if len(child) == 0 {
		child = fs.Args()
	}
	if len(child) == 0 {
		fmt.Fprintln(errOut, "usage: wirevcr mcp-wrap --strict [--mcp-lock mcp.lock] -- <mcp-cmd> [args...]")
		return types.ExitError
	}
	lock, err := loadOptionalMCPLock(lockPath)
	if err != nil {
		fmt.Fprintf(errOut, "load mcp-lock %s: %v\n", lockPath, err)
		return types.ExitError
	}

	ins, werr := mcpproxy.WrapStdio(ctx, in, out, errOut, mcpproxy.Config{
		ServerName:       serverName,
		Command:          child[0],
		Args:             child[1:],
		Policy:           types.DefaultPolicy(),
		Lock:             lock,
		Strict:           strict,
		MaxResponseBytes: maxBytes,
	})
	if outVCR != "" && ins != nil {
		c := &types.Cassette{
			Version:   types.CassetteVersion,
			ID:        "mcp-" + serverName,
			CreatedAt: time.Now().UTC(),
			Harness:   "mcp",
			MCPEvents: ins.Events(),
		}
		cassette.FinalizeSummary(c)
		var buf bytes.Buffer
		if cassette.WriteJSONL(&buf, c) == nil {
			_ = writeFileClean(outVCR, buf.Bytes())
		}
	}
	if werr != nil && !errors.Is(werr, context.Canceled) {
		var ee *os.PathError
		if errors.As(werr, &ee) {
			fmt.Fprintf(errOut, "mcp-wrap: %v\n", werr)
			return types.ExitError
		}
	}
	return types.ExitOK
}

func runGainCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("gain", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var asJSON bool
	var ledgerPath string
	var reset bool
	fs.BoolVar(&asJSON, "json", false, "Emit JSON ledger")
	fs.StringVar(&ledgerPath, "ledger", "", "Override gain ledger path")
	fs.BoolVar(&reset, "reset", false, "Clear gain ledger")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}
	if ledgerPath == "" {
		ledgerPath = friction.DefaultLedgerPath()
	}
	if reset {
		_ = os.Remove(ledgerPath)
		_, _ = fmt.Fprintln(out, "Cleared WireVCR gain ledger.")
		return types.ExitOK
	}
	ledger, err := friction.LoadLedger(ledgerPath)
	if err != nil {
		fmt.Fprintf(errOut, "load ledger %s: %v\n", ledgerPath, err)
		return types.ExitError
	}
	if asJSON {
		b, _ := json.MarshalIndent(ledger, "", "  ")
		_, _ = fmt.Fprintln(out, string(b))
		return types.ExitOK
	}
	_, _ = fmt.Fprintf(out, "WireVCR Cumulative Tokenflation Ledger (%s)\n", ledgerPath)
	_, _ = fmt.Fprintf(out, "  Sessions Audited:    %d\n", ledger.SessionsAudited)
	_, _ = fmt.Fprintf(out, "  Total Tokens Seen:   %d\n", ledger.TotalTokens)
	_, _ = fmt.Fprintf(out, "  Wasted Tokens Caught:%d (%.1f%%)\n", ledger.WastedTokens, ledger.AvgWastedPct)
	_, _ = fmt.Fprintf(out, "  Estimated Waste USD: $%.4f\n", ledger.EstimatedWasteUSD)
	_, _ = fmt.Fprintf(out, "  Security Blocks:     %d\n", ledger.BlockedFindings)
	return types.ExitOK
}

func runLockCmd(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errOut, "usage: wirevcr lock <init|verify> <cassette> [--lock mcp.lock] [--out mcp.lock]")
		return types.ExitError
	}
	action := args[0]
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var outPath, lockPath string
	fs.StringVar(&outPath, "out", "mcp.lock", "Output mcp.lock path")
	fs.StringVar(&lockPath, "lock", "mcp.lock", "Existing mcp.lock path for verify")
	if err := parseFlagsPermissive(fs, args[1:]); err != nil {
		return types.ExitError
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(errOut, "missing cassette file path")
		return types.ExitError
	}
	c, err := loadCassetteArg(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(errOut, "load %s: %v\n", fs.Arg(0), err)
		return types.ExitError
	}

	switch action {
	case "init":
		existing, _ := loadOptionalMCPLock(outPath)
		lock := security.GenerateMCPLock(c.MCPEvents, existing)
		b, err := security.WriteMCPLock(lock)
		if err != nil {
			fmt.Fprintf(errOut, "marshal lock: %v\n", err)
			return types.ExitError
		}
		if err := writeFileClean(outPath, b); err != nil {
			fmt.Fprintf(errOut, "write %s: %v\n", outPath, err)
			return types.ExitError
		}
		_, _ = fmt.Fprintf(out, "Wrote %s (%d server(s))\n", outPath, len(lock.Servers))
		return types.ExitOK
	case "verify":
		lock, err := loadOptionalMCPLock(lockPath)
		if err != nil || lock == nil {
			fmt.Fprintf(errOut, "load lock %s: %v\n", lockPath, err)
			return types.ExitError
		}
		findings, drift, slowB := security.VerifyMCPLock(c.MCPEvents, lock)
		_, _ = fmt.Fprintf(out, "mcp.lock verify: findings=%d drift=%d slowDripBytes=%d\n", len(findings), len(drift), slowB)
		for _, d := range drift {
			_, _ = fmt.Fprintf(out, "  [DRIFT] %s\n", d)
		}
		for _, f := range findings {
			_, _ = fmt.Fprintf(out, "  [%s] %s: %s\n", f.Severity, f.RuleID, f.Snippet)
		}
		if len(drift) > 0 || len(findings) > 0 {
			return types.ExitSecurityBlocked
		}
		return types.ExitOK
	default:
		fmt.Fprintf(errOut, "unknown lock action %q (use init|verify)\n", action)
		return types.ExitError
	}
}

func runSecurityMapCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("security-map", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var lockPath, format string
	fs.StringVar(&lockPath, "mcp-lock", "", "Optional mcp.lock path")
	fs.StringVar(&format, "format", "terminal", "terminal|json")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(errOut, "usage: wirevcr security-map <cassette> [--mcp-lock mcp.lock]")
		return types.ExitError
	}
	c, err := loadCassetteArg(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(errOut, "load %s: %v\n", fs.Arg(0), err)
		return types.ExitError
	}
	lock, err := loadOptionalMCPLock(lockPath)
	if err != nil {
		fmt.Fprintf(errOut, "load lock: %v\n", err)
		return types.ExitError
	}
	rep := security.InspectCassette(c, types.DefaultPolicy(), lock)
	if format == "json" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		_, _ = fmt.Fprintln(out, string(b))
		return types.ExitOK
	}
	_, _ = fmt.Fprintf(out, "Per-Host DLP & Cloaking Coverage (%s)  passed=%v  risk=%d/100\n", c.ID, rep.Passed, rep.RiskScore)
	_, _ = fmt.Fprintf(out, "%-30s %-14s %-8s %-8s %s\n", "HOST", "MODE", "RULES", "CLOAKED", "NOTE")
	for _, r := range rep.CoverageMap {
		_, _ = fmt.Fprintf(out, "%-30s %-14s %-8d %-8d %s\n", r.Host, r.Mode, r.MatchedRuleCount, r.CloakCount, r.Note)
	}
	if !rep.Passed {
		return types.ExitSecurityBlocked
	}
	return types.ExitOK
}

func runAssertCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("assert", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfg := types.AssertConfig{
		MaxDuplicateReads: -1,
		MaxGrepThrash:     -1,
	}
	fs.IntVar(&cfg.MaxDuplicateReads, "max-duplicate-reads", -1, "Maximum allowed unchanged duplicate file reads (-1 disables)")
	fs.IntVar(&cfg.MaxGrepThrash, "max-grep-thrash", -1, "Maximum allowed grep thrash clusters (-1 disables)")
	fs.Float64Var(&cfg.MaxSchemaRatio, "max-schema-ratio", 0, "Maximum allowed schema/input ratio (0 disables)")
	fs.Float64Var(&cfg.MaxWastedPct, "max-wasted-pct", 0, "Maximum allowed wasted token percentage (0 disables)")
	fs.BoolVar(&cfg.ForbidExfil, "forbid-exfil", false, "Fail on exfiltration / secret egress / taint / slow-drip findings")
	fs.BoolVar(&cfg.ForbidSecurity, "forbid-security", false, "Fail on any security or mcp.lock violation")
	fs.StringVar(&cfg.MCPLockPath, "mcp-lock", "", "Optional mcp.lock pin file path")
	var format string
	fs.StringVar(&format, "format", "terminal", "terminal|json")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(errOut, "usage: wirevcr assert <cassette> [flags]")
		return types.ExitError
	}
	c, err := loadCassetteArg(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(errOut, "load %s: %v\n", fs.Arg(0), err)
		return types.ExitError
	}
	lock, err := loadOptionalMCPLock(cfg.MCPLockPath)
	if err != nil {
		fmt.Fprintf(errOut, "load lock: %v\n", err)
		return types.ExitError
	}
	sec := security.InspectCassette(c, types.DefaultPolicy(), lock)
	res := friction.Assert(c, sec, cfg)
	if format == "json" {
		b, _ := json.MarshalIndent(res, "", "  ")
		_, _ = fmt.Fprintln(out, string(b))
	} else {
		_, _ = fmt.Fprintf(out, "wirevcr assert [%s]: passed=%v exitCode=%d\n", c.ID, res.Passed, res.ExitCode)
		for _, v := range res.Violations {
			_, _ = fmt.Fprintf(out, "  - VIOLATION: %s\n", v)
		}
	}
	return res.ExitCode
}

func runExportCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		outPath  string
		htmlOut  string
		sanitize bool
		stripCSV string
	)
	fs.StringVar(&outPath, "out", "", "Output .vcr cassette path")
	fs.StringVar(&htmlOut, "html", "", "Export portable zero-CDN HTML report")
	fs.BoolVar(&sanitize, "sanitize", true, "Scrub secrets and high-entropy credentials")
	fs.StringVar(&stripCSV, "strip", "", "Comma-separated custom secrets to scrub")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(errOut, "usage: wirevcr export <cassette> [--sanitize] [--out clean.vcr] [--html share.html]")
		return types.ExitError
	}
	c, err := loadCassetteArg(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(errOut, "load %s: %v\n", fs.Arg(0), err)
		return types.ExitError
	}
	if sanitize {
		c = cassette.ExportSanitized(c, splitCSV(stripCSV))
	}
	if htmlOut != "" {
		b := &types.AuditBundle{
			Cassette: c,
			Friction: friction.Analyze(c),
			Security: security.InspectCassette(c, types.DefaultPolicy(), nil),
		}
		if err := writeFileClean(htmlOut, []byte(report.RenderPortableHTML(b, nil))); err != nil {
			fmt.Fprintf(errOut, "write %s: %v\n", htmlOut, err)
			return types.ExitError
		}
		_, _ = fmt.Fprintf(out, "Exported portable HTML report -> %s\n", htmlOut)
	}
	if outPath != "" {
		var buf bytes.Buffer
		if err := cassette.WriteJSONL(&buf, c); err != nil {
			fmt.Fprintf(errOut, "encode: %v\n", err)
			return types.ExitError
		}
		if err := writeFileClean(outPath, buf.Bytes()); err != nil {
			fmt.Fprintf(errOut, "write %s: %v\n", outPath, err)
			return types.ExitError
		}
		_, _ = fmt.Fprintf(out, "Exported clean cassette -> %s (sanitized=%v)\n", outPath, c.Sanitized)
	}
	if htmlOut == "" && outPath == "" {
		_ = cassette.WriteJSONL(out, c)
	}
	return types.ExitOK
}

func runTUICmd(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var noColor bool
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI escape codes")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}
	var bundle *types.AuditBundle
	var diffRes *types.TrajectoryDiff
	if fs.NArg() >= 1 {
		c, err := loadCassetteArg(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(errOut, "load %s: %v\n", fs.Arg(0), err)
			return types.ExitError
		}
		bundle = &types.AuditBundle{
			Cassette: c,
			Friction: friction.Analyze(c),
			Security: security.InspectCassette(c, types.DefaultPolicy(), nil),
		}
		if fs.NArg() >= 2 {
			c2, err := loadCassetteArg(fs.Arg(1))
			if err != nil {
				fmt.Fprintf(errOut, "load %s: %v\n", fs.Arg(1), err)
				return types.ExitError
			}
			diffRes, _ = diff.Compute(c, c2, types.DiffOptions{})
		}
	}
	m := tui.NewModel(bundle, diffRes, !noColor)
	if err := tui.Run(m, in, out); err != nil {
		fmt.Fprintf(errOut, "tui: %v\n", err)
		return types.ExitError
	}
	return types.ExitOK
}

func runServeCmd(ctx context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var addr string
	fs.StringVar(&addr, "addr", "127.0.0.1:8090", "Loopback bind address")
	if err := parseFlagsPermissive(fs, args); err != nil {
		return types.ExitError
	}
	var cassettes []*types.Cassette
	for _, p := range fs.Args() {
		c, err := loadCassetteArg(p)
		if err != nil {
			fmt.Fprintf(errOut, "load %s: %v\n", p, err)
			return types.ExitError
		}
		cassettes = append(cassettes, c)
	}
	srv, err := server.New(server.Config{Addr: addr, Cassettes: cassettes})
	if err != nil {
		fmt.Fprintf(errOut, "serve: %v\n", err)
		return types.ExitError
	}
	if err := srv.Start(); err != nil {
		fmt.Fprintf(errOut, "serve start: %v\n", err)
		return types.ExitError
	}
	_, _ = fmt.Fprintf(out, "WireVCR Inspector running on http://%s (127.0.0.1 loopback only; Ctrl+C to stop)\n", srv.Addr())
	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	return types.ExitOK
}

func loadCassetteArg(path string) (*types.Cassette, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := importer.AutoDetectAndImport(raw, path)
	if err != nil {
		return nil, err
	}
	cassette.FinalizeSummary(c)
	return c, nil
}

func loadOptionalMCPLock(path string) (*types.MCPLockFile, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return security.ReadMCPLock(b)
}

func writeFileClean(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func truncateCLI(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

// parseFlagsPermissive lets positional arguments appear anywhere alongside flags.
func parseFlagsPermissive(fs *flag.FlagSet, args []string) error {
	var flagsOnly, posOnly []string
	defined := make(map[string]*flag.Flag)
	fs.VisitAll(func(f *flag.Flag) {
		defined[f.Name] = f
	})

	isBoolFlag := func(name string) bool {
		f := defined[name]
		if f == nil {
			return false
		}
		type boolFlagger interface{ IsBoolFlag() bool }
		bf, ok := f.Value.(boolFlagger)
		return ok && bf.IsBoolFlag()
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posOnly = append(posOnly, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flagsOnly = append(flagsOnly, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				continue
			}
			if !isBoolFlag(name) && i+1 < len(args) {
				i++
				flagsOnly = append(flagsOnly, args[i])
			}
			continue
		}
		posOnly = append(posOnly, a)
	}

	if err := fs.Parse(append(flagsOnly, posOnly...)); err != nil {
		return err
	}
	return nil
}
