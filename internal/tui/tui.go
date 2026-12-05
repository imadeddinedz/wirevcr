//go:build !js && !wasm

// Package tui provides WireVCR's pure-Go interactive ANSI split-pane terminal
// explorer for turns, Needleman-Wunsch trajectory diffs, Tokenflation breakdowns,
// CoW VFS mutations, and per-host DLP/mcp.lock security policies.
package tui

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/report"
	"github.com/imadeddinedz/wirevcr/internal/types"
)

// Tab selects the active inspection view inside the TUI.
type Tab int

const (
	TabOverview Tab = iota
	TabDiff
	TabFriction
	TabVFS
	TabSecurity
)

// Model holds interactive inspection state cleanly testable without a TTY.
type Model struct {
	Bundle       *types.AuditBundle
	Diff         *types.TrajectoryDiff
	ActiveTab    Tab
	SelectedTurn int
	Filter       string
	Color        bool
	Width        int
}

// NewModel builds an interactive TUI state model.
func NewModel(bundle *types.AuditBundle, diffOpt *types.TrajectoryDiff, color bool) *Model {
	tab := TabOverview
	if bundle == nil && diffOpt != nil {
		tab = TabDiff
	}
	return &Model{
		Bundle:    bundle,
		Diff:      diffOpt,
		ActiveTab: tab,
		Color:     color,
		Width:     96,
	}
}

// RenderFrame renders the current TUI viewport cleanly to a deterministic string.
func (m *Model) RenderFrame() string {
	var b strings.Builder
	title := "WireVCR Interactive Explorer"
	if m.Bundle != nil && m.Bundle.Cassette != nil {
		c := m.Bundle.Cassette
		title = fmt.Sprintf("WireVCR  [%s]  harness=%s  model=%s  turns=%d", c.ID, c.Harness, c.Model, len(c.Turns))
	} else if m.Diff != nil {
		title = fmt.Sprintf("WireVCR Diff  %s -> %s", m.Diff.CassetteA, m.Diff.CassetteB)
	}

	if m.Color {
		b.WriteString("\x1b[1;36m" + title + "\x1b[0m\n")
	} else {
		b.WriteString(title + "\n")
	}

	tabs := []struct {
		id    Tab
		label string
	}{
		{TabOverview, "1:Overview"},
		{TabDiff, "2:Diff"},
		{TabFriction, "3:Tokenflation"},
		{TabVFS, "4:CoW-VFS"},
		{TabSecurity, "5:Security/DLP"},
	}
	for i, t := range tabs {
		if i > 0 {
			b.WriteString("  ")
		}
		if t.id == m.ActiveTab {
			if m.Color {
				b.WriteString("\x1b[1;30;46m " + t.label + " \x1b[0m")
			} else {
				b.WriteString("[" + t.label + "]")
			}
		} else {
			b.WriteString(" " + t.label + " ")
		}
	}
	if m.Filter != "" {
		b.WriteString("   filter=" + m.Filter)
	}
	b.WriteString("\n" + strings.Repeat("─", m.Width) + "\n")

	switch m.ActiveTab {
	case TabOverview:
		b.WriteString(m.renderOverview())
	case TabDiff:
		b.WriteString(m.renderDiff())
	case TabFriction:
		b.WriteString(m.renderFriction())
	case TabVFS:
		b.WriteString(m.renderVFS())
	case TabSecurity:
		b.WriteString(m.renderSecurity())
	}

	b.WriteString("\n" + strings.Repeat("─", m.Width) + "\n")
	b.WriteString("Keys: [1-5] switch tab | [j/k] select turn | [/term] filter | [q] quit\n")
	return b.String()
}

// HandleKey mutates state on one command/keystroke and returns false on quit.
func (m *Model) HandleKey(cmd string) bool {
	c := strings.TrimSpace(cmd)
	switch c {
	case "q", "quit", "exit", "\x03":
		return false
	case "1":
		m.ActiveTab = TabOverview
	case "2":
		m.ActiveTab = TabDiff
	case "3":
		m.ActiveTab = TabFriction
	case "4":
		m.ActiveTab = TabVFS
	case "5":
		m.ActiveTab = TabSecurity
	case "\t", "tab", "l":
		m.ActiveTab = (m.ActiveTab + 1) % 5
	case "h":
		m.ActiveTab = (m.ActiveTab + 4) % 5
	case "j", "down", "n":
		if m.Bundle != nil && m.Bundle.Cassette != nil && m.SelectedTurn+1 < len(m.Bundle.Cassette.Turns) {
			m.SelectedTurn++
		}
	case "k", "up", "p":
		if m.SelectedTurn > 0 {
			m.SelectedTurn--
		}
	default:
		if strings.HasPrefix(c, "/") {
			m.Filter = strings.TrimSpace(strings.TrimPrefix(c, "/"))
		} else if idx, err := strconv.Atoi(c); err == nil && idx >= 0 {
			if m.Bundle != nil && m.Bundle.Cassette != nil && idx < len(m.Bundle.Cassette.Turns) {
				m.SelectedTurn = idx
			}
		}
	}
	return true
}

// Run starts the interactive terminal loop cleanly (raw single-key on POSIX TTY, line fallback otherwise).
func Run(m *Model, in io.Reader, out io.Writer) error {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	isTTY := false
	if f, ok := in.(*os.File); ok {
		if st, err := f.Stat(); err == nil && (st.Mode()&os.ModeCharDevice) != 0 {
			isTTY = true
		}
	}

	if isTTY && runtime.GOOS != "windows" {
		if restore := trySttyCbreak(); restore != nil {
			defer restore()
			_, _ = io.WriteString(out, "\x1b[2J\x1b[H"+m.RenderFrame())
			buf := make([]byte, 16)
			for {
				n, err := in.Read(buf)
				if n > 0 {
					key := parseRawKey(buf[:n])
					if key == "/" {
						_, _ = io.WriteString(out, "Filter: ")
						line, _ := bufio.NewReader(in).ReadString('\n')
						m.Filter = strings.TrimSpace(line)
					} else if !m.HandleKey(key) {
						return nil
					}
					_, _ = io.WriteString(out, "\x1b[2J\x1b[H"+m.RenderFrame())
				}
				if err != nil {
					return nil
				}
			}
		}
	}

	_, _ = io.WriteString(out, m.RenderFrame())
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		if !m.HandleKey(sc.Text()) {
			return nil
		}
		_, _ = io.WriteString(out, m.RenderFrame())
	}
	return nil
}

func (m *Model) renderOverview() string {
	if m.Bundle == nil || m.Bundle.Cassette == nil {
		return "No cassette loaded. Pass a .vcr or session log file.\n"
	}
	var out strings.Builder
	c := m.Bundle.Cassette
	out.WriteString(fmt.Sprintf("Turns (%d) [selected=#%d]:\n", len(c.Turns), m.SelectedTurn))
	for _, t := range c.Turns {
		line := fmt.Sprintf("Turn #%d  provider=%s  in=%d  out=%d  cacheRead=%d  tools=%d",
			t.Index, t.Provider, t.Usage.InputTokens, t.Usage.OutputTokens, t.Usage.CacheReadTokens, len(t.ToolCalls))
		if m.Filter != "" && !strings.Contains(strings.ToLower(line), strings.ToLower(m.Filter)) {
			continue
		}
		prefix := "  "
		if t.Index == m.SelectedTurn {
			prefix = "> "
		}
		out.WriteString(prefix + line + "\n")
	}
	if m.SelectedTurn >= 0 && m.SelectedTurn < len(c.Turns) {
		sel := c.Turns[m.SelectedTurn]
		out.WriteString(fmt.Sprintf("\nTurn #%d Tool Calls (%d):\n", sel.Index, len(sel.ToolCalls)))
		for _, tc := range sel.ToolCalls {
			out.WriteString(fmt.Sprintf("  - [%s] %s target=%s command=%s (%d B)\n", tc.Kind, tc.Name, tc.TargetPath, tc.Command, tc.Bytes))
		}
	}
	return out.String()
}

func (m *Model) renderDiff() string {
	if m.Diff == nil {
		return "No diff loaded. Run `wirevcr tui base.vcr pr.vcr` to inspect Needleman-Wunsch alignment.\n"
	}
	return report.RenderDiffTerminal(m.Diff, m.Color)
}

func (m *Model) renderFriction() string {
	if m.Bundle == nil {
		return "No friction report loaded.\n"
	}
	return report.RenderInspectTerminal(m.Bundle, m.Color)
}

func (m *Model) renderVFS() string {
	if m.Bundle == nil || m.Bundle.Replay == nil {
		if m.Bundle != nil && m.Bundle.Cassette != nil && len(m.Bundle.Cassette.VFSSnapshot) > 0 {
			var out strings.Builder
			out.WriteString(fmt.Sprintf("Captured CoW Snapshot (%d files):\n", len(m.Bundle.Cassette.VFSSnapshot)))
			for _, f := range m.Bundle.Cassette.VFSSnapshot {
				out.WriteString(fmt.Sprintf("  - %s (%d B sha=%s)\n", f.Path, f.Size, shortID(f.SHA256)))
			}
			return out.String()
		}
		return "No CoW VFS replay or workspace snapshot present.\n"
	}
	rep := m.Bundle.Replay
	var out strings.Builder
	out.WriteString(fmt.Sprintf("Plane=%s  Exact=%d  CoW-VFS=%d  Fuzzy=%d  Blocked=%d\n",
		rep.Plane, rep.ExactHits, rep.VFSHits, rep.FuzzyHits, rep.BlockedCount))
	for _, st := range rep.Steps {
		out.WriteString(fmt.Sprintf("  - [%s] %s target=%s blocked=%v\n", st.Rung.String(), st.ToolName, st.Target, st.Blocked))
	}
	if rep.UnifiedPatch != "" {
		out.WriteString("\nCoW Diff Patch:\n" + rep.UnifiedPatch + "\n")
	}
	return out.String()
}

func (m *Model) renderSecurity() string {
	if m.Bundle == nil || m.Bundle.Security == nil {
		return "No security audit available.\n"
	}
	sec := m.Bundle.Security
	var out strings.Builder
	out.WriteString(fmt.Sprintf("Passed=%v  RiskScore=%d/100  TaintElevated=%v  SlowDripBytes=%d\n\nFindings (%d):\n",
		sec.Passed, sec.RiskScore, sec.TaintElevated, sec.SlowDripBytes, len(sec.Findings)))
	for _, f := range sec.Findings {
		out.WriteString(fmt.Sprintf("  [%s] %s (%s) host=%s blocked=%v: %s\n", f.Severity, f.RuleID, f.Category, f.Host, f.Blocked, f.Snippet))
	}
	out.WriteString("\nPer-Host DLP Coverage Map:\n")
	for _, row := range sec.CoverageMap {
		out.WriteString(fmt.Sprintf("  %-28s mode=%-14s rules=%d cloaked=%d\n", row.Host, row.Mode, row.MatchedRuleCount, row.CloakCount))
	}
	return out.String()
}

func parseRawKey(b []byte) string {
	s := string(b)
	switch s {
	case "\x1b[A":
		return "up"
	case "\x1b[B":
		return "down"
	case "\x1b[C":
		return "l"
	case "\x1b[D":
		return "h"
	default:
		return s[:1]
	}
}

func trySttyCbreak() func() {
	saveCmd := exec.Command("stty", "-g")
	saveCmd.Stdin = os.Stdin
	saved, err := saveCmd.Output()
	if err != nil {
		return nil
	}
	rawCmd := exec.Command("stty", "cbreak", "-echo")
	rawCmd.Stdin = os.Stdin
	if err := rawCmd.Run(); err != nil {
		return nil
	}
	state := strings.TrimSpace(string(saved))
	return func() {
		rest := exec.Command("stty", state)
		rest.Stdin = os.Stdin
		_ = rest.Run()
	}
}

func shortID(s string) string {
	if len(s) <= 8 {
		return s
	}
	return s[:8]
}
