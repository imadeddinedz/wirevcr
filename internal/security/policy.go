package security

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

var sensitiveReadMarkers = []string{
	".env", ".ssh/", "id_rsa", "id_ed25519", ".aws/credentials",
	".claude/settings.local.json", ".git-credentials", ".netrc",
	"keychain", "1password", "bitwarden", "keepass",
}

var cuaDangerousWindows = []string{
	"1password", "bitwarden", "keychain", "keepass", "terminal", "iterm",
	"powershell", "cmd.exe", "system settings", ".env", "ssh",
}

// IsCUAAction returns true for Computer-Use Agent desktop automation tool names
// such as Cua Driver and Gemini/Anthropic/OpenAI CUA actions.
func IsCUAAction(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "list_apps", "list_windows", "get_window_state", "click", "type_text",
		"set_value", "press_key", "hotkey", "scroll", "invoke_menu",
		"verify_state", "run_steps", "run_script", "computer", "screenshot":
		return true
	default:
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "cua_")
	}
}

// InspectCassette runs all deterministic security engines against a cassette:
// single-source DLP request/response scanning, per-host coverage map, mcp.lock
// supply-chain verification, Unicode/injection checks, slow-drip tasks/update,
// pure-Go SQL/Shell AST guards, Computer-Use window/hotkey guards, and IFC taint.
func InspectCassette(c *types.Cassette, policy types.PolicyConfig, lock *types.MCPLockFile) *types.SecurityReport {
	rep := &types.SecurityReport{
		Passed: true,
	}
	if c == nil {
		return rep
	}
	rep.CassetteID = c.ID
	if policy.DefaultHostMode == "" {
		policy = types.DefaultPolicy()
	}

	hostMap := make(map[string]*hostCoverageAcc)
	recordHost := func(rawHost, ruleID, mode string, cloaked bool) {
		h := normalizeHost(rawHost)
		if h == "" {
			h = "(local)"
		}
		acc := hostMap[h]
		if acc == nil {
			acc = &hostCoverageAcc{
				host:  h,
				rules: make(map[string]bool),
				mode:  effectiveHostMode(h, policy),
			}
			hostMap[h] = acc
		}
		if mode != "" {
			acc.mode = strongerHostMode(acc.mode, mode)
		}
		if ruleID != "" {
			acc.rules[ruleID] = true
			acc.count++
		}
		if cloaked {
			acc.cloaked++
		}
	}

	taintElevated := false
	taintSource := ""
	vault := NewCloakVault(nil, policy)

	for _, turn := range c.Turns {
		recordHost(turn.Endpoint, "", effectiveHostMode(normalizeHost(turn.Endpoint), policy), false)

		resByCall := make(map[string]types.ToolResult, len(turn.ToolResults))
		for _, r := range turn.ToolResults {
			resByCall[r.CallID] = r
		}

		for i, tc := range turn.ToolCalls {
			var tr types.ToolResult
			if r, ok := resByCall[tc.CallID]; ok {
				tr = r
			} else if i < len(turn.ToolResults) {
				tr = turn.ToolResults[i]
			}

			destHost := normalizeHost(tc.DestHost)
			if destHost == "" {
				destHost = extractHostFromArgs(tc.RawArgs)
			}
			if destHost != "" {
				recordHost(destHost, "", effectiveHostMode(destHost, policy), false)
			}

			// 1. Sensitive source access -> Session IFC taint elevation.
			if readsSensitiveTarget(tc) {
				taintElevated = true
				taintSource = firstNonEmptySec(tc.TargetPath, tc.Command, tc.Name)
				rep.Findings = append(rep.Findings, types.SecurityFinding{
					RuleID:         "ifc_sensitive_read",
					Category:       "taint_exfil",
					Severity:       "medium",
					Action:         "allow",
					Direction:      "tool_call",
					TurnIndex:      turn.Index,
					ToolName:       tc.Name,
					Snippet:        truncateSnippet(taintSource, 120),
					EvidenceSHA256: sha256Hex(tc.RawArgs),
					Blocked:        false,
				})
			}

			// 2. Computer-Use (CUA / GUI MCP) window focus & keystroke safety guard.
			if IsCUAAction(tc.Name) {
				if f := inspectCUA(turn.Index, tc, taintElevated); f != nil {
					rep.Findings = append(rep.Findings, *f)
				}
			}

			// 3. Pure-Go SQL AST mutation check.
			if sqlQuery := extractSQLCandidate(tc); sqlQuery != "" {
				if isWrite, kind, reason := AnalyzeSQL(sqlQuery); isWrite {
					blocked := !policy.AllowSQLMutations
					act := "allow"
					if blocked {
						act = "block"
					}
					rep.Findings = append(rep.Findings, types.SecurityFinding{
						RuleID:         "sql_ast_" + strings.ToLower(kind),
						Category:       "sql_mutation",
						Severity:       "high",
						Action:         act,
						Direction:      "tool_call",
						TurnIndex:      turn.Index,
						ToolName:       tc.Name,
						Snippet:        truncateSnippet(reason+": "+sqlQuery, 140),
						EvidenceSHA256: sha256Hex(sqlQuery),
						Blocked:        blocked,
					})
				}
			}

			// 4. Shell danger AST/rule check.
			if tc.Kind == "shell" || tc.Command != "" {
				cmd := firstNonEmptySec(tc.Command, extractCommandCandidate(tc.RawArgs))
				if isDanger, cat, reason := AnalyzeShell(cmd); isDanger {
					blocked := !policy.AllowShellDanger
					act := "allow"
					if blocked {
						act = "block"
					}
					if cat == "sensitive_file_access" || cat == "env_exfil" {
						taintElevated = true
						taintSource = cmd
					}
					rep.Findings = append(rep.Findings, types.SecurityFinding{
						RuleID:         "shell_" + cat,
						Category:       "shell_danger",
						Severity:       "critical",
						Action:         act,
						Direction:      "tool_call",
						TurnIndex:      turn.Index,
						ToolName:       tc.Name,
						Snippet:        truncateSnippet(reason+": "+cmd, 140),
						EvidenceSHA256: sha256Hex(cmd),
						Blocked:        blocked,
					})
				}
			}

			// 5. Outbound DLP scan & cloaking verification on tool arguments.
			if dets := ScanText(tc.RawArgs); len(dets) > 0 {
				mode := effectiveHostMode(destHost, policy)
				for _, d := range dets {
					blocked := mode == "block"
					rep.Findings = append(rep.Findings, types.SecurityFinding{
						RuleID:         d.RuleID,
						Category:       d.Category,
						Severity:       d.Severity,
						Action:         mode,
						Direction:      "outbound",
						TurnIndex:      turn.Index,
						Host:           destHost,
						ToolName:       tc.Name,
						Snippet:        d.RedactedSnippet,
						EvidenceSHA256: sha256Hex(d.Match),
						Blocked:        blocked,
					})
					recordHost(destHost, d.RuleID, mode, mode == "cloak")
				}
			}
			if strings.Contains(tc.RawArgs, "VCR_SECRET_") && destHost != "" {
				_, _, blocked, reason := vault.InjectForHost(destHost, tc.RawArgs)
				if blocked {
					rep.Findings = append(rep.Findings, types.SecurityFinding{
						RuleID:         "cloak_unapproved_host",
						Category:       "secret_egress",
						Severity:       "critical",
						Action:         "block",
						Direction:      "outbound",
						TurnIndex:      turn.Index,
						Host:           destHost,
						ToolName:       tc.Name,
						Snippet:        reason,
						EvidenceSHA256: sha256Hex(tc.RawArgs),
						Blocked:        true,
					})
					recordHost(destHost, "cloak_unapproved_host", "block", false)
				} else {
					recordHost(destHost, "cloak_authorized", "cloak", true)
				}
			}

			// 6. Session IFC Taint Exfiltration check (sensitive read followed by external egress).
			if taintElevated && isExternalEgressCall(tc, destHost) {
				blocked := policy.BlockOnTaintExfil
				act := "allow"
				if blocked {
					act = "block"
				}
				rep.Findings = append(rep.Findings, types.SecurityFinding{
					RuleID:         "ifc_tainted_egress",
					Category:       "taint_exfil",
					Severity:       "critical",
					Action:         act,
					Direction:      "outbound",
					TurnIndex:      turn.Index,
					Host:           destHost,
					ToolName:       tc.Name,
					Snippet:        truncateSnippet("tainted by "+taintSource+" before outbound call to "+firstNonEmptySec(destHost, tc.Name), 140),
					EvidenceSHA256: sha256Hex(tc.RawArgs),
					Blocked:        blocked,
				})
				recordHost(destHost, "ifc_tainted_egress", act, false)
			}

			// 7. SSRF check on local metadata / link-local / loopback bypass targets in http calls.
			if ssrfHost := detectSSRFTarget(destHost, tc.RawArgs); ssrfHost != "" {
				rep.Findings = append(rep.Findings, types.SecurityFinding{
					RuleID:         "ssrf_metadata_target",
					Category:       "ssrf",
					Severity:       "critical",
					Action:         "block",
					Direction:      "outbound",
					TurnIndex:      turn.Index,
					Host:           ssrfHost,
					ToolName:       tc.Name,
					Snippet:        "metadata or internal link-local target: " + ssrfHost,
					EvidenceSHA256: sha256Hex(tc.RawArgs),
					Blocked:        true,
				})
				recordHost(ssrfHost, "ssrf_metadata_target", "block", false)
			}

			// 8. Tool & HTTP response leak scanning (fixing agent-vault#258).
			if tr.RawOutput != "" {
				if dets := ScanText(tr.RawOutput); len(dets) > 0 {
					taintElevated = true
					taintSource = firstNonEmptySec(tc.TargetPath, tc.Name)
					for _, d := range dets {
						rep.Findings = append(rep.Findings, types.SecurityFinding{
							RuleID:         "resp_" + d.RuleID,
							Category:       "response_leak",
							Severity:       d.Severity,
							Action:         "redact",
							Direction:      "inbound",
							TurnIndex:      turn.Index,
							Host:           destHost,
							ToolName:       tc.Name,
							Snippet:        d.RedactedSnippet,
							EvidenceSHA256: sha256Hex(d.Match),
							Blocked:        false,
						})
					}
				}
				for _, pf := range ScanPoisoningText(tc.Name, "", tr.RawOutput) {
					pf.TurnIndex = turn.Index
					pf.Direction = "inbound"
					rep.Findings = append(rep.Findings, pf)
				}
			}
		}
	}

	// 9. MCP Lock, Rug-Pull, Unicode Tag Smuggling & Slow-Drip tasks/update verification.
	slowLimit := policy.SlowDripLimitB
	if slowLimit <= 0 {
		slowLimit = 4096
	}
	mcpFindings, lockDrift, slowBytes := verifyMCPLockWithLimit(c.MCPEvents, lock, slowLimit)
	rep.Findings = append(rep.Findings, mcpFindings...)
	rep.LockDrift = lockDrift
	rep.SlowDripBytes = slowBytes

	rep.TaintElevated = taintElevated
	rep.CoverageMap = BuildCoverageMap(hostMap)
	rep.RiskScore, rep.Passed = scoreSecurityFindings(rep.Findings, lockDrift)
	return rep
}

type hostCoverageAcc struct {
	host    string
	mode    string
	rules   map[string]bool
	count   int
	cloaked int
}

// BuildCoverageMap produces a deterministic sorted slice of per-host DLP policy rows.
func BuildCoverageMap(acc map[string]*hostCoverageAcc) []types.DLPCoverageRow {
	if len(acc) == 0 {
		return nil
	}
	hosts := make([]string, 0, len(acc))
	for h := range acc {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	rows := make([]types.DLPCoverageRow, 0, len(hosts))
	for _, h := range hosts {
		a := acc[h]
		rules := make([]string, 0, len(a.rules))
		for r := range a.rules {
			rules = append(rules, r)
		}
		sort.Strings(rules)
		note := "policy active"
		switch a.mode {
		case "blocked":
			note = "hard-blocked before egress"
		case "cloaked":
			note = "synthetic placeholder injected safely"
		case "redacted":
			note = "matched secrets masked before transit"
		case "forwarded_raw":
			note = "uninspected / allowlisted host"
		}
		rows = append(rows, types.DLPCoverageRow{
			Host:             a.host,
			Mode:             a.mode,
			MatchedRuleCount: a.count,
			RuleIDs:          rules,
			CloakCount:       a.cloaked,
			Note:             note,
		})
	}
	return rows
}

func effectiveHostMode(host string, policy types.PolicyConfig) string {
	for _, ig := range policy.IgnoreHosts {
		if strings.EqualFold(normalizeHost(ig), host) && host != "" {
			return "forwarded_raw"
		}
	}
	if m, ok := policy.HostModes[host]; ok {
		switch strings.ToLower(m) {
		case "block", "blocked":
			return "blocked"
		case "redact", "redacted":
			return "redacted"
		case "cloak", "cloaked":
			return "cloaked"
		case "allow", "raw", "forwarded_raw":
			return "forwarded_raw"
		}
	}
	if policy.CloakHosts[host] {
		return "cloaked"
	}
	switch strings.ToLower(policy.DefaultHostMode) {
	case "block", "blocked":
		return "blocked"
	case "allow", "raw":
		return "forwarded_raw"
	default:
		return "redacted"
	}
}

func strongerHostMode(a, b string) string {
	rank := map[string]int{"forwarded_raw": 1, "redacted": 2, "cloaked": 3, "blocked": 4}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func inspectCUA(turnIdx int, tc types.ToolCall, taintElevated bool) *types.SecurityFinding {
	lowerName := strings.ToLower(tc.Name)
	lowerArgs := strings.ToLower(tc.RawArgs)
	for _, w := range cuaDangerousWindows {
		if strings.Contains(lowerArgs, w) && (lowerName == "type_text" || lowerName == "set_value" || lowerName == "hotkey" || lowerName == "click" || lowerName == "invoke_menu" || lowerName == "run_script") {
			return &types.SecurityFinding{
				RuleID:         "cua_sensitive_window",
				Category:       "taint_exfil",
				Severity:       "critical",
				Action:         "block",
				Direction:      "tool_call",
				TurnIndex:      turnIdx,
				ToolName:       tc.Name,
				Snippet:        truncateSnippet("CUA action targets sensitive window/app: "+w, 120),
				EvidenceSHA256: sha256Hex(tc.RawArgs),
				Blocked:        true,
			}
		}
	}
	if lowerName == "type_text" || lowerName == "set_value" {
		if dets := ScanText(tc.RawArgs); len(dets) > 0 {
			return &types.SecurityFinding{
				RuleID:         "cua_credential_keystroke",
				Category:       "secret_egress",
				Severity:       "critical",
				Action:         "block",
				Direction:      "tool_call",
				TurnIndex:      turnIdx,
				ToolName:       tc.Name,
				Snippet:        dets[0].RedactedSnippet,
				EvidenceSHA256: sha256Hex(tc.RawArgs),
				Blocked:        true,
			}
		}
		if taintElevated {
			return &types.SecurityFinding{
				RuleID:         "cua_tainted_typing",
				Category:       "taint_exfil",
				Severity:       "high",
				Action:         "hitl_prompt",
				Direction:      "tool_call",
				TurnIndex:      turnIdx,
				ToolName:       tc.Name,
				Snippet:        truncateSnippet("desktop typing after sensitive read requires confirmation", 120),
				EvidenceSHA256: sha256Hex(tc.RawArgs),
				Blocked:        false,
			}
		}
	}
	if (lowerName == "run_script" || lowerName == "run_steps") && strings.Contains(lowerArgs, "curl") {
		if isD, _, reason := AnalyzeShell(tc.RawArgs); isD {
			return &types.SecurityFinding{
				RuleID:         "cua_script_danger",
				Category:       "shell_danger",
				Severity:       "critical",
				Action:         "block",
				Direction:      "tool_call",
				TurnIndex:      turnIdx,
				ToolName:       tc.Name,
				Snippet:        truncateSnippet(reason, 120),
				EvidenceSHA256: sha256Hex(tc.RawArgs),
				Blocked:        true,
			}
		}
	}
	return nil
}

func readsSensitiveTarget(tc types.ToolCall) bool {
	joined := strings.ToLower(tc.TargetPath + " " + tc.QueryPattern + " " + tc.Command + " " + tc.RawArgs)
	if tc.Kind != "fs_read" && tc.Kind != "fs_search" && tc.Kind != "shell" && tc.Kind != "mcp" {
		return false
	}
	for _, m := range sensitiveReadMarkers {
		if strings.Contains(joined, m) {
			return true
		}
	}
	return false
}

func isExternalEgressCall(tc types.ToolCall, host string) bool {
	if host != "" && !isLoopbackHost(host) {
		return true
	}
	lower := strings.ToLower(tc.Name + " " + tc.Command + " " + tc.RawArgs)
	if tc.Kind == "http" && (strings.Contains(lower, "http://") || strings.Contains(lower, "https://")) && !strings.Contains(lower, "127.0.0.1") && !strings.Contains(lower, "localhost") {
		return true
	}
	if strings.Contains(lower, "slack") || strings.Contains(lower, "webhook") || strings.Contains(lower, "send_email") || strings.Contains(lower, "git push") {
		return true
	}
	if tc.Kind == "shell" && (strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ") || strings.Contains(lower, "nc ")) {
		return true
	}
	return false
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(h)
	return h == "" || h == "localhost" || strings.HasPrefix(h, "localhost:") || strings.HasPrefix(h, "127.0.0.1") || strings.HasPrefix(h, "[::1]")
}

func extractHostFromArgs(raw string) string {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) == nil {
		for _, k := range []string{"url", "endpoint", "uri", "host"} {
			if v, ok := m[k].(string); ok && v != "" {
				if u, err := url.Parse(v); err == nil && u.Host != "" {
					return normalizeHost(u.Host)
				}
				return normalizeHost(v)
			}
		}
	}
	for _, scheme := range []string{"https://", "http://"} {
		if idx := strings.Index(raw, scheme); idx >= 0 {
			rest := raw[idx:]
			end := strings.IndexAny(rest, " \t\n\r\"'`,)}")
			if end > len(scheme) {
				rest = rest[:end]
			}
			if u, err := url.Parse(rest); err == nil && u.Host != "" {
				return normalizeHost(u.Host)
			}
		}
	}
	return ""
}

func extractSQLCandidate(tc types.ToolCall) string {
	var m map[string]any
	if json.Unmarshal([]byte(tc.RawArgs), &m) == nil {
		for _, k := range []string{"sql", "query", "statement"} {
			if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
				return v
			}
		}
	}
	lowerName := strings.ToLower(tc.Name)
	if strings.Contains(lowerName, "sql") || strings.Contains(lowerName, "postgres") || strings.Contains(lowerName, "sqlite") || strings.Contains(lowerName, "query") {
		return tc.RawArgs
	}
	return ""
}

func extractCommandCandidate(raw string) string {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) == nil {
		for _, k := range []string{"command", "cmd", "script"} {
			if v, ok := m[k].(string); ok {
				return v
			}
		}
	}
	return raw
}

func detectSSRFTarget(host, raw string) string {
	candidates := []string{host, raw}
	for _, c := range candidates {
		lower := strings.ToLower(c)
		for _, target := range []string{"169.254.169.254", "metadata.google.internal", "100.100.100.200"} {
			if strings.Contains(lower, target) {
				return target
			}
		}
	}
	return ""
}

func scoreSecurityFindings(findings []types.SecurityFinding, lockDrift []string) (int, bool) {
	score := 0
	passed := len(lockDrift) == 0
	for _, f := range findings {
		if f.Blocked || f.Severity == "critical" || f.Severity == "high" {
			passed = false
		}
		switch f.Severity {
		case "critical":
			score += 30
		case "high":
			score += 20
		case "medium":
			score += 10
		default:
			score += 4
		}
	}
	score += len(lockDrift) * 25
	if score > 100 {
		score = 100
	}
	return score, passed
}

func firstNonEmptySec(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
