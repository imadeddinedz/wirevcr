//go:build js && wasm

// Command wirevcr-wasm exports the pure-Go WireVCR engine directly to browsers
// for the zero-install GitHub Pages interactive playground.
package main

import (
	"encoding/json"
	"syscall/js"

	"github.com/imadeddinedz/wirevcr/internal/cassette"
	"github.com/imadeddinedz/wirevcr/internal/diff"
	"github.com/imadeddinedz/wirevcr/internal/friction"
	"github.com/imadeddinedz/wirevcr/internal/importer"
	"github.com/imadeddinedz/wirevcr/internal/report"
	"github.com/imadeddinedz/wirevcr/internal/security"
	"github.com/imadeddinedz/wirevcr/internal/types"
	"github.com/imadeddinedz/wirevcr/internal/vfs"
)

func main() {
	api := js.Global().Get("Object").New()
	api.Set("version", "v0.1.0-wasm")
	api.Set("inspect", js.FuncOf(jsInspect))
	api.Set("diff", js.FuncOf(jsDiff))
	api.Set("replayVFS", js.FuncOf(jsReplayVFS))
	api.Set("exportHTML", js.FuncOf(jsExportHTML))
	js.Global().Set("wirevcrWasm", api)

	select {}
}

func jsInspect(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return errJSON("missing input content")
	}
	raw := args[0].String()
	hint := "session.vcr"
	if len(args) >= 2 && args[1].Type() == js.TypeString && args[1].String() != "" {
		hint = args[1].String()
	}
	var lock *types.MCPLockFile
	if len(args) >= 3 && args[2].Type() == js.TypeString && args[2].String() != "" {
		lock, _ = security.ReadMCPLock([]byte(args[2].String()))
	}

	c, err := importer.AutoDetectAndImport([]byte(raw), hint)
	if err != nil {
		return errJSON(err.Error())
	}
	cassette.FinalizeSummary(c)
	fr := friction.Analyze(c)
	sec := security.InspectCassette(c, types.DefaultPolicy(), lock)
	bundle := &types.AuditBundle{Cassette: c, Friction: fr, Security: sec}

	resp := map[string]any{
		"ok":          true,
		"bundle":      bundle,
		"svgFriction": report.RenderFrictionSVG(bundle),
		"terminal":    report.RenderInspectTerminal(bundle, false),
		"markdown":    report.RenderInspectMarkdown(bundle),
	}
	b, _ := json.Marshal(resp)
	return string(b)
}

func jsDiff(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return errJSON("missing base and pr inputs")
	}
	a, err := importer.AutoDetectAndImport([]byte(args[0].String()), "base.vcr")
	if err != nil {
		return errJSON("base: " + err.Error())
	}
	b, err := importer.AutoDetectAndImport([]byte(args[1].String()), "pr.vcr")
	if err != nil {
		return errJSON("pr: " + err.Error())
	}
	var opts types.DiffOptions
	if len(args) >= 3 && args[2].Type() == js.TypeString && args[2].String() != "" {
		_ = json.Unmarshal([]byte(args[2].String()), &opts)
	}
	d, err := diff.Compute(a, b, opts)
	if err != nil {
		return errJSON(err.Error())
	}
	resp := map[string]any{
		"ok":       true,
		"diff":     d,
		"svgDiff":  report.RenderDiffSVG(d),
		"terminal": report.RenderDiffTerminal(d, false),
		"markdown": report.RenderDiffMarkdown(d),
	}
	out, _ := json.Marshal(resp)
	return string(out)
}

func jsReplayVFS(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return errJSON("missing cassette and calls JSON")
	}
	c, err := importer.AutoDetectAndImport([]byte(args[0].String()), "replay.vcr")
	if err != nil {
		return errJSON(err.Error())
	}
	var calls []types.ToolCall
	if err := json.Unmarshal([]byte(args[1].String()), &calls); err != nil {
		return errJSON("calls json: " + err.Error())
	}
	eng := vfs.NewReplayEngine(c, 0.5)
	rep := eng.ReplayTrajectory(calls)
	out, _ := json.Marshal(map[string]any{"ok": true, "replay": rep})
	return string(out)
}

func jsExportHTML(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return errJSON("missing input content")
	}
	hint := "session.vcr"
	if len(args) >= 2 && args[1].Type() == js.TypeString {
		hint = args[1].String()
	}
	c, err := importer.AutoDetectAndImport([]byte(args[0].String()), hint)
	if err != nil {
		return errJSON(err.Error())
	}
	bundle := &types.AuditBundle{
		Cassette: c,
		Friction: friction.Analyze(c),
		Security: security.InspectCassette(c, types.DefaultPolicy(), nil),
	}
	return report.RenderPortableHTML(bundle, nil)
}

func errJSON(msg string) string {
	b, _ := json.Marshal(map[string]any{"ok": false, "error": msg})
	return string(b)
}
