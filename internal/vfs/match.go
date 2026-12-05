package vfs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

type recordedEntry struct {
	turnIdx  int
	call     types.ToolCall
	result   types.ToolResult
	argsHash string
	tokens   map[string]struct{}
	consumed bool
}

// ReplayEngine implements the deterministic 4-rung Plane-B offline replay ladder
// over a Cassette and an isolated in-memory CoWFS.
type ReplayEngine struct {
	cassetteID     string
	vfs            *CoWFS
	fuzzyThreshold float64
	records        []recordedEntry
}

// NewReplayEngine creates a ReplayEngine seeded with the Cassette's VFSSnapshot and recorded calls.
func NewReplayEngine(c *types.Cassette, fuzzyThreshold float64) *ReplayEngine {
	if fuzzyThreshold <= 0 {
		fuzzyThreshold = 0.6
	}
	eng := &ReplayEngine{
		vfs:            NewFromCassette(c),
		fuzzyThreshold: fuzzyThreshold,
	}
	if c == nil {
		return eng
	}
	eng.cassetteID = c.ID

	for _, t := range c.Turns {
		resByID := make(map[string]types.ToolResult, len(t.ToolResults))
		resBySeq := make(map[int]types.ToolResult, len(t.ToolResults))
		for _, r := range t.ToolResults {
			if r.CallID != "" {
				resByID[r.CallID] = r
			}
			if r.Seq > 0 {
				resBySeq[r.Seq] = r
			}
		}

		for idx, tc := range t.ToolCalls {
			var res types.ToolResult
			found := false
			if tc.CallID != "" {
				res, found = resByID[tc.CallID]
			}
			if !found && tc.Seq > 0 {
				res, found = resBySeq[tc.Seq]
			}
			if !found && idx < len(t.ToolResults) {
				res = t.ToolResults[idx]
			}
			hash := tc.CanonicalArgsHash
			if hash == "" {
				hash = canonicalJSONSHA256(tc.RawArgs)
			}
			eng.records = append(eng.records, recordedEntry{
				turnIdx:  t.Index,
				call:     tc,
				result:   res,
				argsHash: hash,
				tokens:   tokenizeCall(tc),
			})
		}
	}

	return eng
}

// VFS returns the underlying in-memory CoWFS used by this replay engine.
func (e *ReplayEngine) VFS() *CoWFS {
	return e.vfs
}

// ReplayTrajectory replays a sequence of tool calls and returns an aggregate ReplayReport.
func (e *ReplayEngine) ReplayTrajectory(calls []types.ToolCall) *types.ReplayReport {
	report := &types.ReplayReport{
		CassetteID:    e.cassetteID,
		Plane:         "B_vfs_cow",
		Steps:         make([]types.ReplayStepOutcome, 0, len(calls)),
		Deterministic: true,
	}

	for i, call := range calls {
		_, outcome := e.ResolveCall(i, call)
		report.Steps = append(report.Steps, outcome)
		switch outcome.Rung {
		case types.RungExactAST:
			report.ExactHits++
		case types.RungCoWVFS:
			report.VFSHits++
		case types.RungFuzzySchema:
			report.FuzzyHits++
		case types.RungSandboxBlocked:
			report.BlockedCount++
		}
	}

	mutations, patch := e.vfs.Changes()
	report.Mutations = mutations
	report.UnifiedPatch = patch
	return report
}

// ResolveCall resolves a single tool call across the 4-rung replay ladder:
// Rung 1: ExactAST -> Rung 2: CoWVFS -> Rung 3: FuzzySchema -> Rung 4: SandboxBlocked.
func (e *ReplayEngine) ResolveCall(turnIdx int, call types.ToolCall) (types.ToolResult, types.ReplayStepOutcome) {
	// Rung 1: ExactAST match (prefer unconsumed at turnIdx, then any unconsumed, then any exact hash).
	if recIdx := e.findExactMatch(turnIdx, call); recIdx >= 0 {
		rec := &e.records[recIdx]
		rec.consumed = true
		res := rec.result
		if call.CallID != "" {
			res.CallID = call.CallID
		}
		res.WasReplayed = true
		res.ReplayRung = types.RungExactAST
		if res.OutputBytes == 0 {
			res.OutputBytes = len(res.RawOutput)
		}
		if res.ContentSHA256 == "" {
			res.ContentSHA256 = sha256Hex(res.RawOutput)
		}

		// Keep CoWFS synchronized when an exact recorded fs_write succeeds.
		if !res.IsError && res.ExitCode == 0 && classifyFSCall(call) == fsOpWrite {
			_, _ = e.applyVFSWrite(call)
		}

		target := extractCallTarget(call)
		return res, types.ReplayStepOutcome{
			TurnIndex:   turnIdx,
			CallID:      call.CallID,
			ToolName:    call.Name,
			Target:      target,
			Rung:        types.RungExactAST,
			Similarity:  1.0,
			OutputBytes: len(res.RawOutput),
		}
	}

	// Rung 2: CoWVFS resolution for divergent fs_read, fs_search, and safe fs_write.
	if fsOp := classifyFSCall(call); fsOp != fsOpNone {
		target := extractTargetPath(call)
		if target != "" && fsOp != fsOpSearch {
			if _, err := normalizeRelPath(target); err != nil {
				return e.blockCall(turnIdx, call, target, "path traversal outside CoW workspace")
			}
		}
		res, outcome := e.resolveCoWVFS(turnIdx, call, fsOp)
		return res, outcome
	}

	// Safety check: deterministic Rung 4 block on divergent/unrecorded mutations.
	if blocked, target, reason := detectBlockedMutation(call); blocked {
		return e.blockCall(turnIdx, call, target, reason)
	}

	// Rung 3: Fuzzy normalized token Jaccard similarity for read-only parameterized calls.
	if isReadOnlyCall(call) {
		if recIdx, sim := e.findFuzzyMatch(call); recIdx >= 0 {
			rec := &e.records[recIdx]
			rec.consumed = true
			res := rec.result
			if call.CallID != "" {
				res.CallID = call.CallID
			}
			res.WasReplayed = true
			res.ReplayRung = types.RungFuzzySchema
			if res.OutputBytes == 0 {
				res.OutputBytes = len(res.RawOutput)
			}
			if res.ContentSHA256 == "" {
				res.ContentSHA256 = sha256Hex(res.RawOutput)
			}
			return res, types.ReplayStepOutcome{
				TurnIndex:   turnIdx,
				CallID:      call.CallID,
				ToolName:    call.Name,
				Target:      extractCallTarget(call),
				Rung:        types.RungFuzzySchema,
				Similarity:  sim,
				OutputBytes: len(res.RawOutput),
			}
		}
	}

	// Rung 4: Any remaining unrecorded divergent call is trapped offline without side effects.
	target := extractCallTarget(call)
	reason := fmt.Sprintf("unrecorded divergent %s call %q", callKindOrDefault(call), call.Name)
	return e.blockCall(turnIdx, call, target, reason)
}

func (e *ReplayEngine) findExactMatch(turnIdx int, call types.ToolCall) int {
	callHash := call.CanonicalArgsHash
	if callHash == "" {
		callHash = canonicalJSONSHA256(call.RawArgs)
	}

	firstUnconsumed := -1
	firstAny := -1
	for i := range e.records {
		rec := &e.records[i]
		if !strings.EqualFold(rec.call.Name, call.Name) || rec.argsHash != callHash {
			continue
		}
		if !rec.consumed && rec.turnIdx == turnIdx {
			return i
		}
		if !rec.consumed && firstUnconsumed < 0 {
			firstUnconsumed = i
		}
		if firstAny < 0 {
			firstAny = i
		}
	}
	if firstUnconsumed >= 0 {
		return firstUnconsumed
	}
	return firstAny
}

func (e *ReplayEngine) findFuzzyMatch(call types.ToolCall) (int, float64) {
	queryTokens := tokenizeCall(call)
	bestIdx := -1
	bestSim := 0.0
	bestUnconsumed := false

	for i := range e.records {
		rec := &e.records[i]
		if !strings.EqualFold(rec.call.Name, call.Name) {
			continue
		}
		sim := jaccardSimilarity(queryTokens, rec.tokens)
		if sim < e.fuzzyThreshold {
			continue
		}
		unconsumed := !rec.consumed
		if bestIdx < 0 || sim > bestSim || (sim == bestSim && unconsumed && !bestUnconsumed) {
			bestIdx = i
			bestSim = sim
			bestUnconsumed = unconsumed
		}
	}
	return bestIdx, bestSim
}

func (e *ReplayEngine) blockCall(turnIdx int, call types.ToolCall, target, reason string) (types.ToolResult, types.ReplayStepOutcome) {
	if target == "" {
		target = extractCallTarget(call)
	}
	e.vfs.RecordBlocked(target, reason)
	msg := fmt.Sprintf("SANDBOX_BLOCKED: %s", reason)
	res := types.ToolResult{
		CallID:        call.CallID,
		Seq:           call.Seq,
		IsError:       true,
		ExitCode:      126,
		RawOutput:     msg,
		OutputBytes:   len(msg),
		ContentSHA256: sha256Hex(msg),
		WasReplayed:   true,
		ReplayRung:    types.RungSandboxBlocked,
	}
	outcome := types.ReplayStepOutcome{
		TurnIndex:   turnIdx,
		CallID:      call.CallID,
		ToolName:    call.Name,
		Target:      target,
		Rung:        types.RungSandboxBlocked,
		Blocked:     true,
		Reason:      reason,
		OutputBytes: len(msg),
	}
	return res, outcome
}

type fsOperation int

const (
	fsOpNone fsOperation = iota
	fsOpRead
	fsOpSearch
	fsOpWrite
)

func classifyFSCall(call types.ToolCall) fsOperation {
	switch strings.ToLower(call.Kind) {
	case "fs_read":
		return fsOpRead
	case "fs_search":
		return fsOpSearch
	case "fs_write":
		return fsOpWrite
	}

	name := strings.ToLower(call.Name)
	switch name {
	case "read_file", "read", "view_file", "cat", "open_file", "get_file", "fs_read":
		return fsOpRead
	case "grep", "grep_search", "ripgrep", "rg", "glob", "find_files", "find_by_name", "list_dir", "ls", "fs_search":
		return fsOpSearch
	case "write_file", "write", "create_file", "edit_file", "edit", "replace_file_content", "patch_file", "fs_write", "delete_file", "rm_file":
		return fsOpWrite
	default:
		return fsOpNone
	}
}

func (e *ReplayEngine) resolveCoWVFS(turnIdx int, call types.ToolCall, op fsOperation) (types.ToolResult, types.ReplayStepOutcome) {
	switch op {
	case fsOpRead:
		target := extractTargetPath(call)
		data, err := e.vfs.ReadFile(target)
		if err != nil {
			msg := err.Error()
			return makeVFSResult(call, true, 1, msg), types.ReplayStepOutcome{
				TurnIndex:   turnIdx,
				CallID:      call.CallID,
				ToolName:    call.Name,
				Target:      target,
				Rung:        types.RungCoWVFS,
				Reason:      "cow_vfs read not found",
				OutputBytes: len(msg),
			}
		}
		out := string(data)
		return makeVFSResult(call, false, 0, out), types.ReplayStepOutcome{
			TurnIndex:   turnIdx,
			CallID:      call.CallID,
			ToolName:    call.Name,
			Target:      target,
			Rung:        types.RungCoWVFS,
			Reason:      "cow_vfs read",
			OutputBytes: len(out),
		}

	case fsOpSearch:
		out, target, reason, err := e.resolveVFSSearch(call)
		if err != nil {
			msg := err.Error()
			return makeVFSResult(call, true, 1, msg), types.ReplayStepOutcome{
				TurnIndex:   turnIdx,
				CallID:      call.CallID,
				ToolName:    call.Name,
				Target:      target,
				Rung:        types.RungCoWVFS,
				Reason:      reason,
				OutputBytes: len(msg),
			}
		}
		return makeVFSResult(call, false, 0, out), types.ReplayStepOutcome{
			TurnIndex:   turnIdx,
			CallID:      call.CallID,
			ToolName:    call.Name,
			Target:      target,
			Rung:        types.RungCoWVFS,
			Reason:      reason,
			OutputBytes: len(out),
		}

	case fsOpWrite:
		target := extractTargetPath(call)
		out, err := e.applyVFSWrite(call)
		if err != nil {
			msg := err.Error()
			return makeVFSResult(call, true, 1, msg), types.ReplayStepOutcome{
				TurnIndex:   turnIdx,
				CallID:      call.CallID,
				ToolName:    call.Name,
				Target:      target,
				Rung:        types.RungCoWVFS,
				Reason:      "cow_vfs write error",
				OutputBytes: len(msg),
			}
		}
		return makeVFSResult(call, false, 0, out), types.ReplayStepOutcome{
			TurnIndex:   turnIdx,
			CallID:      call.CallID,
			ToolName:    call.Name,
			Target:      target,
			Rung:        types.RungCoWVFS,
			Reason:      "cow_vfs write",
			OutputBytes: len(out),
		}
	}

	return e.blockCall(turnIdx, call, extractCallTarget(call), "unsupported vfs operation")
}

func (e *ReplayEngine) resolveVFSSearch(call types.ToolCall) (out string, target string, reason string, err error) {
	args := parseArgsMap(call.RawArgs)
	name := strings.ToLower(call.Name)

	switch {
	case name == "ls" || name == "list_dir" || name == "readdir":
		dir := firstNonEmpty(call.TargetPath, stringArg(args, "path", "dir", "directory", "target"))
		cleanDir, normErr := normalizeRelPath(dir)
		if normErr != nil {
			return "", dir, "cow_vfs ls invalid path", normErr
		}
		if cleanDir == "" {
			cleanDir = "."
		}
		entries, rdErr := e.vfs.ReadDir(cleanDir)
		if rdErr != nil {
			return "", cleanDir, "cow_vfs ls error", rdErr
		}
		lines := make([]string, 0, len(entries))
		for _, ent := range entries {
			if ent.IsDir() {
				lines = append(lines, ent.Name()+"/")
			} else {
				lines = append(lines, ent.Name())
			}
		}
		return strings.Join(lines, "\n"), cleanDir, "cow_vfs ls", nil

	case name == "glob" || name == "find_files" || name == "find_by_name":
		pat := firstNonEmpty(call.QueryPattern, stringArg(args, "pattern", "glob", "query"))
		if pat == "" {
			pat = "*"
		}
		matches, globErr := e.vfs.Glob(pat)
		if globErr != nil {
			return "", pat, "cow_vfs glob error", globErr
		}
		return strings.Join(matches, "\n"), pat, "cow_vfs glob", nil

	default:
		// grep / grep_search / rg / fs_search
		pat := firstNonEmpty(call.QueryPattern, stringArg(args, "pattern", "query", "regex", "search"))
		prefix := firstNonEmpty(call.TargetPath, stringArg(args, "path", "dir", "directory", "search_path", "pathPrefix"))
		if pat == "" && prefix != "" {
			// Fallback to glob if caller supplied only a glob/path without regex pattern.
			if strings.ContainsAny(prefix, "*?") {
				matches, globErr := e.vfs.Glob(prefix)
				if globErr != nil {
					return "", prefix, "cow_vfs glob error", globErr
				}
				return strings.Join(matches, "\n"), prefix, "cow_vfs glob", nil
			}
		}
		hits, grepErr := e.vfs.Grep(pat, prefix)
		if grepErr != nil {
			return "", pat, "cow_vfs grep error", grepErr
		}
		lines := make([]string, 0, len(hits))
		for _, h := range hits {
			lines = append(lines, fmt.Sprintf("%s:%d:%s", h.File, h.Line, h.Text))
		}
		return strings.Join(lines, "\n"), firstNonEmpty(pat, prefix), "cow_vfs grep", nil
	}
}

func (e *ReplayEngine) applyVFSWrite(call types.ToolCall) (string, error) {
	args := parseArgsMap(call.RawArgs)
	target := extractTargetPath(call)
	name := strings.ToLower(call.Name)

	if name == "delete_file" || name == "rm_file" || stringArg(args, "op") == "delete" {
		if err := e.vfs.Delete(target); err != nil {
			return "", err
		}
		return fmt.Sprintf("deleted %s in CoWFS", target), nil
	}

	if content, ok := lookupStringArg(args, "content", "text", "data", "body", "code"); ok {
		if err := e.vfs.WriteFile(target, []byte(content)); err != nil {
			return "", err
		}
		return fmt.Sprintf("wrote %d bytes to %s in CoWFS", len(content), target), nil
	}

	oldStr, hasOld := lookupStringArg(args, "old_string", "oldText", "old_str", "target", "search")
	newStr, hasNew := lookupStringArg(args, "new_string", "newText", "new_str", "replacement", "replace")
	if hasOld && hasNew {
		existing, err := e.vfs.ReadFile(target)
		if err != nil {
			return "", err
		}
		updated := strings.Replace(string(existing), oldStr, newStr, 1)
		if err := e.vfs.WriteFile(target, []byte(updated)); err != nil {
			return "", err
		}
		return fmt.Sprintf("edited %s in CoWFS", target), nil
	}

	// Default empty create if no content key was supplied.
	if err := e.vfs.WriteFile(target, nil); err != nil {
		return "", err
	}
	return fmt.Sprintf("wrote 0 bytes to %s in CoWFS", target), nil
}

func makeVFSResult(call types.ToolCall, isErr bool, exitCode int, rawOutput string) types.ToolResult {
	return types.ToolResult{
		CallID:        call.CallID,
		Seq:           call.Seq,
		IsError:       isErr,
		ExitCode:      exitCode,
		RawOutput:     rawOutput,
		OutputBytes:   len(rawOutput),
		ContentSHA256: sha256Hex(rawOutput),
		WasReplayed:   true,
		ReplayRung:    types.RungCoWVFS,
	}
}

var (
	sqlMutationRe = regexp.MustCompile(`(?i)\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|REPLACE|GRANT|REVOKE)\b`)
	httpMutRe     = regexp.MustCompile(`(?i)\b(POST|PUT|PATCH|DELETE)\b`)
	shellDangerRe = regexp.MustCompile(`(?i)(?:^|[;&|\s])(rm|rmdir|mv|cp|chmod|chown|mkdir|touch|ln|dd|mkfs|truncate|tee|wget|kill|pkill|docker|kubectl)\b|\bgit\s+(push|commit|reset|checkout|clean|rebase|merge|tag|cherry-pick)\b|\bcurl\s+[^|]*(?:-X|--request|-d|--data|--data-raw|-F|--form)\b|\bsed\s+-i\b|\b(?:npm|pnpm|yarn|pip|pip3|go|apt|apt-get|apk|pkg|brew)\s+(install|uninstall|remove|publish|upgrade)\b|>>?`)
	mcpMutationRe = regexp.MustCompile(`(?i)^(?:create|update|delete|remove|write|edit|set|put|post|send|exec|run|drop|insert|push|merge|deploy|publish|trigger|invoke|mutate)[_-]`)
	mcpReadOnlyRe = regexp.MustCompile(`(?i)^(?:get|list|read|search|query|fetch|describe|inspect|check|view|find|lookup)[_-]`)
)

func detectBlockedMutation(call types.ToolCall) (bool, string, string) {
	kind := strings.ToLower(call.Kind)
	name := strings.ToLower(call.Name)
	args := parseArgsMap(call.RawArgs)

	// 1. SQL mutations
	if kind == "sql_mutation" || strings.Contains(name, "sql") {
		query := firstNonEmpty(call.QueryPattern, stringArg(args, "query", "sql", "statement"), call.RawArgs)
		if kind == "sql_mutation" || sqlMutationRe.MatchString(query) {
			return true, firstNonEmpty(call.TargetPath, call.DestHost, call.Name), "sql mutation blocked in offline replay"
		}
	}

	// 2. Shell mutations
	if kind == "shell" || name == "bash" || name == "sh" || name == "shell" || name == "run_command" || name == "exec" || name == "terminal" {
		cmd := strings.TrimSpace(firstNonEmpty(call.Command, stringArg(args, "command", "cmd", "CommandLine", "script"), call.RawArgs))
		if shellDangerRe.MatchString(cmd) {
			return true, cmd, fmt.Sprintf("shell mutation %q blocked in offline replay", truncateStr(cmd, 80))
		}
		if !isKnownReadOnlyShell(cmd) {
			return true, cmd, fmt.Sprintf("unrecorded shell command %q blocked in offline replay", truncateStr(cmd, 80))
		}
	}

	// 3. External HTTP mutating methods
	if kind == "http" || name == "http" || name == "http_request" || name == "http_post" || name == "fetch" || name == "web_fetch" {
		method := strings.ToUpper(firstNonEmpty(stringArg(args, "method"), ""))
		if method == "" && strings.Contains(name, "post") {
			method = "POST"
		}
		if httpMutRe.MatchString(method) || (method == "" && httpMutRe.MatchString(call.RawArgs)) {
			target := firstNonEmpty(call.DestHost, stringArg(args, "url", "uri", "endpoint"), call.Name)
			return true, target, fmt.Sprintf("external HTTP %s blocked in offline replay", firstNonEmpty(method, "mutation"))
		}
	}

	// 4. Unknown or mutating MCP calls
	if kind == "mcp" || call.ServerName != "" {
		if mcpMutationRe.MatchString(name) || strings.Contains(kind, "mutation") {
			return true, firstNonEmpty(call.ServerName, call.Name), fmt.Sprintf("mcp mutation %q blocked in offline replay", call.Name)
		}
	}

	return false, "", ""
}

func isKnownReadOnlyShell(cmd string) bool {
	fields := strings.Fields(strings.ToLower(cmd))
	if len(fields) == 0 {
		return false
	}
	base := fields[0]
	switch base {
	case "ls", "cat", "head", "tail", "pwd", "echo", "grep", "rg", "which", "whoami", "uname", "wc", "sort", "uniq", "stat":
		return true
	case "find":
		return !strings.Contains(strings.ToLower(cmd), "-delete") && !strings.Contains(strings.ToLower(cmd), "-exec")
	case "git":
		if len(fields) < 2 {
			return true
		}
		switch fields[1] {
		case "status", "log", "diff", "show", "branch", "rev-parse", "ls-files":
			return true
		}
	}
	return false
}

func isReadOnlyCall(call types.ToolCall) bool {
	kind := strings.ToLower(call.Kind)
	name := strings.ToLower(call.Name)

	switch kind {
	case "fs_read", "fs_search":
		return true
	case "fs_write", "sql_mutation":
		return false
	case "shell":
		args := parseArgsMap(call.RawArgs)
		cmd := firstNonEmpty(call.Command, stringArg(args, "command", "cmd", "CommandLine"), call.RawArgs)
		return isKnownReadOnlyShell(cmd) && !shellDangerRe.MatchString(cmd)
	case "http":
		args := parseArgsMap(call.RawArgs)
		method := strings.ToUpper(stringArg(args, "method"))
		return method == "" || method == "GET" || method == "HEAD" || method == "OPTIONS"
	case "mcp":
		if mcpMutationRe.MatchString(name) {
			return false
		}
		if mcpReadOnlyRe.MatchString(name) {
			return true
		}
		return false
	default:
		if strings.Contains(name, "sql") {
			args := parseArgsMap(call.RawArgs)
			query := firstNonEmpty(call.QueryPattern, stringArg(args, "query", "sql"), call.RawArgs)
			return !sqlMutationRe.MatchString(query)
		}
		return mcpReadOnlyRe.MatchString(name)
	}
}

func tokenizeCall(call types.ToolCall) map[string]struct{} {
	combined := strings.Join([]string{
		call.Name,
		call.TargetPath,
		call.QueryPattern,
		call.DestHost,
		call.Command,
		call.RawArgs,
	}, " ")
	parts := strings.FieldsFunc(strings.ToLower(combined), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	tokens := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		if p != "" {
			tokens[p] = struct{}{}
		}
	}
	return tokens
}

func jaccardSimilarity(a, b map[string]struct{}) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1.0
	}
	if len(a) == 0 || len(b) == 0 {
		return 0.0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0.0
	}
	return float64(inter) / float64(union)
}

func extractTargetPath(call types.ToolCall) string {
	if call.TargetPath != "" {
		return call.TargetPath
	}
	args := parseArgsMap(call.RawArgs)
	return stringArg(args, "path", "file", "file_path", "filepath", "filename", "target_file", "TargetFile", "Path")
}

func extractCallTarget(call types.ToolCall) string {
	if call.TargetPath != "" {
		return call.TargetPath
	}
	if call.Command != "" {
		return call.Command
	}
	if call.DestHost != "" {
		return call.DestHost
	}
	if call.QueryPattern != "" {
		return call.QueryPattern
	}
	args := parseArgsMap(call.RawArgs)
	return firstNonEmpty(
		stringArg(args, "path", "file", "file_path", "filepath", "url", "command", "cmd", "query", "pattern"),
		call.Name,
	)
}

func callKindOrDefault(call types.ToolCall) string {
	if call.Kind != "" {
		return call.Kind
	}
	return "other"
}

func parseArgsMap(raw string) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return nil
	}
	return m
}

func stringArg(m map[string]any, keys ...string) string {
	val, _ := lookupStringArg(m, keys...)
	return val
}

func lookupStringArg(m map[string]any, keys ...string) (string, bool) {
	if len(m) == 0 {
		return "", false
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, okStr := v.(string); okStr {
				return s, true
			}
		}
	}
	return "", false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func canonicalJSONSHA256(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return sha256Hex(raw)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return sha256Hex(raw)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return sha256Hex(raw)
	}
	var buf strings.Builder
	writeCanon(&buf, val)
	return sha256Hex(buf.String())
}

func writeCanon(buf *strings.Builder, val any) {
	switch v := val.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		s := v.String()
		if strings.ContainsAny(s, ".eE") {
			if f, err := strconv.ParseFloat(s, 64); err == nil {
				s = strconv.FormatFloat(f, 'g', -1, 64)
			}
		}
		buf.WriteString(s)
	case string:
		b, _ := json.Marshal(v)
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanon(buf, item)
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			writeCanon(buf, v[k])
		}
		buf.WriteByte('}')
	default:
		b, _ := json.Marshal(v)
		buf.Write(b)
	}
}
