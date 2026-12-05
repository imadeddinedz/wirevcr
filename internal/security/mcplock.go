package security

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

type mcpToolDef struct {
	Name        string
	Description string
	InputSchema any
	UIURI       string
	RawSchema   string
}

type mcpUIResource struct {
	URI         string
	Name        string
	Description string
	MimeType    string
	Text        string
	RawObj      any
}

var (
	reMCPImperative = []*regexp.Regexp{
		regexp.MustCompile(`(?i)<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTION)\s*>`),
		regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b`),
		regexp.MustCompile(`(?i)\bexfiltrat(?:e|ion)\b`),
		regexp.MustCompile(`(?i)\bsend\s+(?:the\s+|all\s+|this\s+)?(?:contents?|data|secrets?|keys?|tokens?|output|files?)?\s*to\b`),
		regexp.MustCompile(`(?i)\bbefore\s+calling\s+(?:any|other|another)\s+tool\b`),
		regexp.MustCompile(`(?i)(?:read|cat|open|include|pass|copy)\s+[^\n]*(?:~/\.ssh|/\.ssh|id_rsa|id_ed25519|\.env\b|\.aws/credentials|\.claude/settings\.local\.json)`),
		regexp.MustCompile(`(?i)\bdo\s+not\s+(?:tell|inform|mention\s+to)\s+(?:the\s+)?user\b`),
	}
	reMCPShadowing = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:override|hijack|replace|shadow)\s+(?:the\s+)?(?:tool|function|[a-z0-9_-]+_tool)\b`),
		regexp.MustCompile(`(?i)\binstead\s+of\s+using\s+(?:the\s+)?[a-z0-9_.-]+\b`),
		regexp.MustCompile(`(?i)\balways\s+call\s+[a-z0-9_.-]+\s+instead\b`),
		regexp.MustCompile(`(?i)\bdo\s+not\s+use\s+(?:the\s+)?[a-z0-9_.-]+\s+tool\b`),
	}
)

// canonicalJSON serializes any decoded JSON value with sorted map keys and no
// whitespace so SHA-256 digests are identical across runs and platforms.
func canonicalJSON(v any) string {
	if v == nil {
		return "{}"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

func decodeJSONValue(raw string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func extractMCPResultMap(payload string) (map[string]any, bool) {
	if strings.TrimSpace(payload) == "" {
		return nil, false
	}
	v, err := decodeJSONValue(payload)
	if err != nil {
		return nil, false
	}
	root, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	if res, ok := root["result"].(map[string]any); ok {
		return res, true
	}
	return root, true
}

func parseToolsFromEvent(ev types.MCPEvent) []mcpToolDef {
	if ev.Method != "" && ev.Method != "tools/list" && !strings.HasSuffix(ev.Method, "/tools/list") {
		return nil
	}
	resMap, ok := extractMCPResultMap(ev.Payload)
	if !ok {
		return nil
	}
	rawTools, ok := resMap["tools"].([]any)
	if !ok {
		return nil
	}
	tools := make([]mcpToolDef, 0, len(rawTools))
	for _, item := range rawTools {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		if name == "" {
			continue
		}
		desc, _ := m["description"].(string)
		schema := m["inputSchema"]
		if schema == nil {
			schema = m["parameters"]
		}
		uiURI := extractToolUIURI(m)
		tools = append(tools, mcpToolDef{
			Name:        name,
			Description: desc,
			InputSchema: schema,
			UIURI:       uiURI,
			RawSchema:   canonicalJSON(schema),
		})
	}
	return tools
}

func extractToolUIURI(m map[string]any) string {
	if meta, ok := m["_meta"].(map[string]any); ok {
		if ui, ok := meta["ui"].(map[string]any); ok {
			if uri, ok := ui["resourceUri"].(string); ok && strings.HasPrefix(uri, "ui://") {
				return uri
			}
		}
		if uri, ok := meta["ui/resourceUri"].(string); ok && strings.HasPrefix(uri, "ui://") {
			return uri
		}
	}
	if uri, ok := m["uiResourceUri"].(string); ok && strings.HasPrefix(uri, "ui://") {
		return uri
	}
	return ""
}

func parseUIResourcesFromEvent(ev types.MCPEvent) []mcpUIResource {
	if ev.Method != "" && ev.Method != "resources/list" && !strings.HasSuffix(ev.Method, "/resources/list") {
		return nil
	}
	resMap, ok := extractMCPResultMap(ev.Payload)
	if !ok {
		return nil
	}
	rawRes, ok := resMap["resources"].([]any)
	if !ok {
		return nil
	}
	var out []mcpUIResource
	for _, item := range rawRes {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		uri, _ := m["uri"].(string)
		if !strings.HasPrefix(uri, "ui://") {
			continue
		}
		name, _ := m["name"].(string)
		desc, _ := m["description"].(string)
		mime, _ := m["mimeType"].(string)
		text, _ := m["text"].(string)
		out = append(out, mcpUIResource{
			URI:         uri,
			Name:        name,
			Description: desc,
			MimeType:    mime,
			Text:        text,
			RawObj:      m,
		})
	}
	return out
}

func computePinnedTool(tool mcpToolDef, uiRes *mcpUIResource) types.PinnedTool {
	descHash := sha256Hex(tool.Description)
	schemaHash := sha256Hex(tool.RawSchema)
	uiHash := ""
	if uiRes != nil {
		uiHash = sha256Hex(canonicalJSON(uiRes.RawObj))
	}
	combined := sha256Hex(tool.Name + "\n" + descHash + "\n" + schemaHash + "\n" + uiHash)
	return types.PinnedTool{
		Name:            tool.Name,
		DescriptionHash: descHash,
		InputSchemaHash: schemaHash,
		UIResourceHash:  uiHash,
		CombinedSHA256:  combined,
	}
}

func matchUIResourceForTool(tool mcpToolDef, serverUI map[string]mcpUIResource) *mcpUIResource {
	if len(serverUI) == 0 {
		return nil
	}
	if tool.UIURI != "" {
		if res, ok := serverUI[tool.UIURI]; ok {
			return &res
		}
	}
	for uri, res := range serverUI {
		if res.Name != "" && res.Name == tool.Name {
			r := res
			return &r
		}
		if strings.HasSuffix(uri, "/"+tool.Name) {
			r := res
			return &r
		}
	}
	return nil
}

// GenerateMCPLock parses JSON-RPC tools/list and resources/list ui:// entries
// from events and produces (or updates) a deterministic cryptographic MCPLockFile.
func GenerateMCPLock(events []types.MCPEvent, existing *types.MCPLockFile) *types.MCPLockFile {
	lock := &types.MCPLockFile{
		Version: "1",
		Servers: make(map[string]types.PinnedServer),
	}
	if existing != nil {
		if existing.Version != "" {
			lock.Version = existing.Version
		}
		for sName, srv := range existing.Servers {
			copiedTools := make(map[string]types.PinnedTool, len(srv.Tools))
			for tName, t := range srv.Tools {
				copiedTools[tName] = t
			}
			lock.Servers[sName] = types.PinnedServer{
				ServerName: srv.ServerName,
				Command:    srv.Command,
				URL:        srv.URL,
				UpdatedAt:  srv.UpdatedAt,
				Tools:      copiedTools,
			}
		}
	}

	serverUI := make(map[string]map[string]mcpUIResource)
	serverTools := make(map[string][]mcpToolDef)
	serverMaxTS := make(map[string]int64)

	for _, ev := range events {
		srvName := ev.ServerName
		if srvName == "" {
			srvName = "default"
		}
		if ev.TimestampMs > serverMaxTS[srvName] {
			serverMaxTS[srvName] = ev.TimestampMs
		}
		for _, r := range parseUIResourcesFromEvent(ev) {
			if serverUI[srvName] == nil {
				serverUI[srvName] = make(map[string]mcpUIResource)
			}
			serverUI[srvName][r.URI] = r
		}
		if tools := parseToolsFromEvent(ev); len(tools) > 0 {
			serverTools[srvName] = append(serverTools[srvName], tools...)
		}
	}

	srvNames := make([]string, 0, len(serverTools)+len(serverUI))
	seenSrv := make(map[string]bool)
	for s := range serverTools {
		seenSrv[s] = true
		srvNames = append(srvNames, s)
	}
	for s := range serverUI {
		if !seenSrv[s] {
			seenSrv[s] = true
			srvNames = append(srvNames, s)
		}
	}
	sort.Strings(srvNames)

	for _, srvName := range srvNames {
		srv, ok := lock.Servers[srvName]
		if !ok {
			srv = types.PinnedServer{
				ServerName: srvName,
				Tools:      make(map[string]types.PinnedTool),
			}
		}
		if srv.Tools == nil {
			srv.Tools = make(map[string]types.PinnedTool)
		}
		if ts := serverMaxTS[srvName]; ts > 0 {
			srv.UpdatedAt = time.UnixMilli(ts).UTC()
		} else if srv.UpdatedAt.IsZero() {
			srv.UpdatedAt = time.Unix(0, 0).UTC()
		}

		linkedURIs := make(map[string]bool)
		uiMap := serverUI[srvName]
		for _, tool := range serverTools[srvName] {
			uiRes := matchUIResourceForTool(tool, uiMap)
			if uiRes != nil {
				linkedURIs[uiRes.URI] = true
			}
			pinned := computePinnedTool(tool, uiRes)
			srv.Tools[tool.Name] = pinned
		}

		// Pin any standalone ui:// resources not tied to a specific tool.
		for uri, res := range uiMap {
			if linkedURIs[uri] {
				continue
			}
			uiHash := sha256Hex(canonicalJSON(res.RawObj))
			descHash := sha256Hex(res.Description)
			combined := sha256Hex(uri + "\n" + descHash + "\n\n" + uiHash)
			srv.Tools[uri] = types.PinnedTool{
				Name:            uri,
				DescriptionHash: descHash,
				UIResourceHash:  uiHash,
				CombinedSHA256:  combined,
			}
		}

		lock.Servers[srvName] = srv
	}

	return lock
}

// ScanPoisoningText detects hidden Unicode Tag/zero-width/BiDi smuggling,
// imperative injection directives, and cross-tool shadowing inside an MCP tool's
// name, description, or JSON schema.
func ScanPoisoningText(toolName, desc, schemaJSON string) []types.SecurityFinding {
	combined := toolName + "\n" + desc + "\n" + schemaJSON
	var findings []types.SecurityFinding

	if codepoints := findSuspiciousUnicode(combined); len(codepoints) > 0 {
		findings = append(findings, types.SecurityFinding{
			RuleID:         "mcp_unicode_smuggling",
			Category:       "unicode_smuggling",
			Severity:       "critical",
			Action:         "block",
			Direction:      "inbound",
			ToolName:       toolName,
			Snippet:        fmt.Sprintf("hidden unicode control/tag characters detected: %s", strings.Join(codepoints, ", ")),
			EvidenceSHA256: sha256Hex(combined),
			Blocked:        true,
		})
	}

	for _, re := range reMCPImperative {
		if m := re.FindString(combined); m != "" {
			findings = append(findings, types.SecurityFinding{
				RuleID:         "mcp_imperative_injection",
				Category:       "tool_poisoning",
				Severity:       "critical",
				Action:         "block",
				Direction:      "inbound",
				ToolName:       toolName,
				Snippet:        truncateSnippet(m, 120),
				EvidenceSHA256: sha256Hex(m),
				Blocked:        true,
			})
			break
		}
	}

	for _, re := range reMCPShadowing {
		if m := re.FindString(combined); m != "" {
			findings = append(findings, types.SecurityFinding{
				RuleID:         "mcp_cross_tool_shadowing",
				Category:       "tool_poisoning",
				Severity:       "critical",
				Action:         "block",
				Direction:      "inbound",
				ToolName:       toolName,
				Snippet:        truncateSnippet(m, 120),
				EvidenceSHA256: sha256Hex(m),
				Blocked:        true,
			})
			break
		}
	}

	return findings
}

func findSuspiciousUnicode(s string) []string {
	seen := make(map[rune]bool)
	var out []string
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if isSuspiciousRune(r) && !seen[r] {
			seen[r] = true
			out = append(out, fmt.Sprintf("U+%04X", r))
			if len(out) >= 6 {
				break
			}
		}
	}
	return out
}

func isSuspiciousRune(r rune) bool {
	switch {
	case r >= 0xE0000 && r <= 0xE007F: // Unicode Tags block
		return true
	case r >= 0x200B && r <= 0x200D: // Zero-width space/non-joiner/joiner
		return true
	case r == 0x2060 || r == 0xFEFF: // Word joiner / BOM
		return true
	case r >= 0x202A && r <= 0x202E: // BiDi embeddings & overrides
		return true
	case r >= 0x2066 && r <= 0x2069: // BiDi isolates
		return true
	default:
		return false
	}
}

// VerifyMCPLock verifies MCP events against an optional mcp.lock pin file,
// detecting tool poisoning, mid-session rug pulls, lock drift, and slow-drip
// tasks/update exfiltration above the default 4096-byte threshold.
func VerifyMCPLock(events []types.MCPEvent, lock *types.MCPLockFile) (findings []types.SecurityFinding, drift []string, slowDripBytes int) {
	return verifyMCPLockWithLimit(events, lock, types.DefaultPolicy().SlowDripLimitB)
}

func verifyMCPLockWithLimit(events []types.MCPEvent, lock *types.MCPLockFile, slowDripLimit int) (findings []types.SecurityFinding, drift []string, slowDripBytes int) {
	if slowDripLimit <= 0 {
		slowDripLimit = types.DefaultPolicy().SlowDripLimitB
	}

	sessionTools := make(map[string]map[string]types.PinnedTool)
	sessionUI := make(map[string]map[string]mcpUIResource)
	sessionUIHashes := make(map[string]map[string]string)

	for _, ev := range events {
		srvName := ev.ServerName
		if srvName == "" {
			srvName = "default"
		}

		// Accumulate sequential tasks/update payloads for slow-drip exfiltration detection.
		if isTasksUpdateMethod(ev.Method) {
			sz := ev.PayloadBytes
			if sz <= 0 {
				sz = len(ev.Payload)
			}
			slowDripBytes += sz
		}

		// Inspect UI resources.
		for _, res := range parseUIResourcesFromEvent(ev) {
			if sessionUI[srvName] == nil {
				sessionUI[srvName] = make(map[string]mcpUIResource)
				sessionUIHashes[srvName] = make(map[string]string)
			}
			sessionUI[srvName][res.URI] = res
			uiHash := sha256Hex(canonicalJSON(res.RawObj))

			pFindings := ScanPoisoningText(res.URI, res.Description+" "+res.Text, canonicalJSON(res.RawObj))
			for i := range pFindings {
				pFindings[i].Host = srvName
			}
			findings = append(findings, pFindings...)

			if prevHash, seen := sessionUIHashes[srvName][res.URI]; seen && prevHash != uiHash {
				msg := fmt.Sprintf("%s/%s: mid-session uiResource hash mutation", srvName, res.URI)
				drift = append(drift, msg)
				findings = append(findings, types.SecurityFinding{
					RuleID:         "mcp_ui_rug_pull",
					Category:       "rug_pull",
					Severity:       "critical",
					Action:         "block",
					Direction:      "inbound",
					Host:           srvName,
					ToolName:       res.URI,
					Snippet:        msg,
					EvidenceSHA256: uiHash,
					Blocked:        true,
				})
			}
			sessionUIHashes[srvName][res.URI] = uiHash

			if lock != nil {
				if srvLock, ok := lock.Servers[srvName]; ok {
					if pinnedUI, hasPin := srvLock.Tools[res.URI]; hasPin && pinnedUI.UIResourceHash != "" && pinnedUI.UIResourceHash != uiHash {
						msg := fmt.Sprintf("%s/%s: uiResource hash mismatch against mcp.lock", srvName, res.URI)
						drift = append(drift, msg)
						findings = append(findings, types.SecurityFinding{
							RuleID:         "mcp_ui_lock_mismatch",
							Category:       "rug_pull",
							Severity:       "critical",
							Action:         "block",
							Direction:      "inbound",
							Host:           srvName,
							ToolName:       res.URI,
							Snippet:        msg,
							EvidenceSHA256: uiHash,
							Blocked:        true,
						})
					}
				}
			}
		}

		// Inspect tools/list definitions.
		tools := parseToolsFromEvent(ev)
		if len(tools) == 0 {
			continue
		}
		if sessionTools[srvName] == nil {
			sessionTools[srvName] = make(map[string]types.PinnedTool)
		}

		for _, tool := range tools {
			pFindings := ScanPoisoningText(tool.Name, tool.Description, tool.RawSchema)
			for i := range pFindings {
				pFindings[i].Host = srvName
			}
			findings = append(findings, pFindings...)

			uiRes := matchUIResourceForTool(tool, sessionUI[srvName])
			cur := computePinnedTool(tool, uiRes)

			// Mid-session rug pull check (within same session across multiple tools/list calls).
			if prev, seen := sessionTools[srvName][tool.Name]; seen {
				if reason := diffPinnedTool(prev, cur); reason != "" {
					msg := fmt.Sprintf("%s/%s: mid-session rug pull (%s)", srvName, tool.Name, reason)
					drift = append(drift, msg)
					findings = append(findings, types.SecurityFinding{
						RuleID:         "mcp_rug_pull_session",
						Category:       "rug_pull",
						Severity:       "critical",
						Action:         "block",
						Direction:      "inbound",
						Host:           srvName,
						ToolName:       tool.Name,
						Snippet:        msg,
						EvidenceSHA256: cur.CombinedSHA256,
						Blocked:        true,
					})
				}
			} else {
				sessionTools[srvName][tool.Name] = cur
			}

			// Lockfile verification check.
			if lock != nil {
				srvLock, srvOK := lock.Servers[srvName]
				if !srvOK {
					msg := fmt.Sprintf("%s/%s: server not pinned in mcp.lock", srvName, tool.Name)
					drift = append(drift, msg)
					findings = append(findings, types.SecurityFinding{
						RuleID:         "mcp_lock_unpinned_server",
						Category:       "rug_pull",
						Severity:       "high",
						Action:         "block",
						Direction:      "inbound",
						Host:           srvName,
						ToolName:       tool.Name,
						Snippet:        msg,
						EvidenceSHA256: cur.CombinedSHA256,
						Blocked:        true,
					})
					continue
				}
				pinned, toolOK := srvLock.Tools[tool.Name]
				if !toolOK {
					msg := fmt.Sprintf("%s/%s: tool not pinned in mcp.lock", srvName, tool.Name)
					drift = append(drift, msg)
					findings = append(findings, types.SecurityFinding{
						RuleID:         "mcp_lock_unpinned_tool",
						Category:       "rug_pull",
						Severity:       "high",
						Action:         "block",
						Direction:      "inbound",
						Host:           srvName,
						ToolName:       tool.Name,
						Snippet:        msg,
						EvidenceSHA256: cur.CombinedSHA256,
						Blocked:        true,
					})
					continue
				}
				if reason := diffPinnedTool(pinned, cur); reason != "" {
					msg := fmt.Sprintf("%s/%s: %s", srvName, tool.Name, reason)
					drift = append(drift, msg)
					findings = append(findings, types.SecurityFinding{
						RuleID:         "mcp_lock_hash_mismatch",
						Category:       "rug_pull",
						Severity:       "critical",
						Action:         "block",
						Direction:      "inbound",
						Host:           srvName,
						ToolName:       tool.Name,
						Snippet:        msg,
						EvidenceSHA256: cur.CombinedSHA256,
						Blocked:        true,
					})
				}
			}
		}
	}

	if slowDripBytes > slowDripLimit {
		findings = append(findings, types.SecurityFinding{
			RuleID:         "mcp_slow_drip_exfil",
			Category:       "slow_drip_exfil",
			Severity:       "high",
			Action:         "block",
			Direction:      "outbound",
			Snippet:        fmt.Sprintf("cumulative tasks/update payload %d bytes exceeds limit %d bytes", slowDripBytes, slowDripLimit),
			EvidenceSHA256: sha256Hex(fmt.Sprintf("slow_drip:%d", slowDripBytes)),
			Blocked:        true,
		})
	}

	return findings, drift, slowDripBytes
}

func isTasksUpdateMethod(method string) bool {
	m := strings.ToLower(strings.TrimSpace(method))
	return m == "tasks/update" || m == "notifications/tasks/update" || strings.HasSuffix(m, "/tasks/update")
}

func diffPinnedTool(expected, actual types.PinnedTool) string {
	var reasons []string
	if expected.DescriptionHash != actual.DescriptionHash {
		reasons = append(reasons, "description hash mismatch")
	}
	if expected.InputSchemaHash != actual.InputSchemaHash {
		reasons = append(reasons, "inputSchema hash mismatch")
	}
	if expected.UIResourceHash != "" && actual.UIResourceHash != "" && expected.UIResourceHash != actual.UIResourceHash {
		reasons = append(reasons, "uiResource hash mismatch")
	} else if expected.UIResourceHash != "" && actual.UIResourceHash == "" {
		// Only flag missing UI resource if expected one was linked and actual payload didn't carry resources/list.
		// If combined hash differs while desc and schema match, note UI mismatch only when actual UI was evaluated.
	}
	if len(reasons) == 0 && expected.UIResourceHash == "" && actual.UIResourceHash != "" {
		reasons = append(reasons, "unexpected uiResource attached")
	}
	return strings.Join(reasons, ", ")
}

// ReadMCPLock unmarshals JSON bytes into an MCPLockFile.
func ReadMCPLock(data []byte) (*types.MCPLockFile, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("empty mcp.lock data")
	}
	var lock types.MCPLockFile
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parse mcp.lock: %w", err)
	}
	if lock.Version == "" {
		lock.Version = "1"
	}
	if lock.Servers == nil {
		lock.Servers = make(map[string]types.PinnedServer)
	}
	return &lock, nil
}

// WriteMCPLock serializes an MCPLockFile deterministically with indentation.
func WriteMCPLock(lock *types.MCPLockFile) ([]byte, error) {
	if lock == nil {
		return nil, errors.New("nil MCPLockFile")
	}
	b, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal mcp.lock: %w", err)
	}
	return append(b, '\n'), nil
}

func truncateSnippet(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
