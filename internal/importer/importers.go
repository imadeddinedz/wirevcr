package importer

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

// DiscoveredSession describes a locally discovered agent transcript file.
type DiscoveredSession struct {
	Harness      string `json:"harness"`
	ID           string `json:"id"`
	Path         string `json:"path"`
	Project      string `json:"project"`
	SizeBytes    int64  `json:"sizeBytes"`
	ModifiedUnix int64  `json:"modifiedUnix"`
}

const sqliteHeaderPrefix = "SQLite format 3\x00"

// readLines reads lines of arbitrary length cleanly from r.
func readLines(r io.Reader) ([][]byte, error) {
	if r == nil {
		return nil, errors.New("nil reader")
	}
	br := bufio.NewReaderSize(r, 64*1024)
	var lines [][]byte
	for {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			lines = append(lines, trimmed)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
	}
	return lines, nil
}

func parseTimestamp(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func unixMsToTime(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	// Handle seconds vs milliseconds heuristically.
	if ms < 1_000_000_000_000 {
		return time.Unix(ms, 0).UTC()
	}
	return time.UnixMilli(ms).UTC()
}

func deriveIDFromHint(hint, fallback string) string {
	h := strings.TrimSpace(hint)
	if h == "" {
		return fallback
	}
	h = strings.ReplaceAll(h, "\\", "/")
	base := path.Base(h)
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "" || stem == "." || stem == "/" {
		return fallback
	}
	return stem
}

// estimateTurnCostUSD provides a deterministic USD estimate when a transcript
// does not explicitly record cost.
func estimateTurnCostUSD(model string, u types.TokenUsage) float64 {
	if u.EstimatedCostUSD > 0 {
		return u.EstimatedCostUSD
	}
	m := strings.ToLower(model)
	inRate, outRate, cacheReadRate, cacheWriteRate := 3.0, 15.0, 0.30, 3.75 // default mid-tier $/1M
	switch {
	case strings.Contains(m, "opus"):
		inRate, outRate, cacheReadRate, cacheWriteRate = 15.0, 75.0, 1.50, 18.75
	case strings.Contains(m, "haiku"):
		inRate, outRate, cacheReadRate, cacheWriteRate = 0.80, 4.0, 0.08, 1.00
	case strings.Contains(m, "flash"):
		inRate, outRate, cacheReadRate, cacheWriteRate = 0.15, 0.60, 0.0375, 0.15
	case strings.Contains(m, "gemini"):
		inRate, outRate, cacheReadRate, cacheWriteRate = 1.25, 10.0, 0.31, 1.25
	case strings.Contains(m, "gpt-4o-mini") || strings.Contains(m, "o4-mini") || strings.Contains(m, "o3-mini"):
		inRate, outRate, cacheReadRate, cacheWriteRate = 0.60, 2.40, 0.15, 0.60
	case strings.Contains(m, "gpt") || strings.Contains(m, "codex") || strings.Contains(m, "o3"):
		inRate, outRate, cacheReadRate, cacheWriteRate = 2.0, 8.0, 0.50, 2.0
	}
	cost := (float64(u.InputTokens)*inRate +
		float64(u.OutputTokens)*outRate +
		float64(u.CacheReadTokens)*cacheReadRate +
		float64(u.CacheCreationTokens)*cacheWriteRate +
		float64(u.ReasoningTokens)*outRate) / 1_000_000.0
	return cost
}

// ComputeSummary recalculates canonical CassetteSummary totals from Turns and MCPEvents.
func ComputeSummary(c *types.Cassette) types.CassetteSummary {
	var s types.CassetteSummary
	if c == nil {
		return s
	}
	s.TurnCount = len(c.Turns)
	s.MCPEventCount = len(c.MCPEvents)
	for i := range c.Turns {
		t := &c.Turns[i]
		t.Index = i
		if t.Usage.EstimatedCostUSD == 0 {
			t.Usage.EstimatedCostUSD = estimateTurnCostUSD(t.Model, t.Usage)
		}
		s.ToolCallCount += len(t.ToolCalls)
		s.InputTokens += t.Usage.InputTokens
		s.OutputTokens += t.Usage.OutputTokens
		s.CacheCreationTokens += t.Usage.CacheCreationTokens
		s.CacheReadTokens += t.Usage.CacheReadTokens
		s.ReasoningTokens += t.Usage.ReasoningTokens
		s.EstimatedCostUSD += t.Usage.EstimatedCostUSD
		s.TotalLatencyMs += t.LatencyMs
		if t.StatusCode >= 400 {
			s.ErrorCount++
		}
		for _, res := range t.ToolResults {
			if res.IsError {
				s.ErrorCount++
			}
		}
		if t.CacheStatus == "bust" {
			s.CacheBustCount++
		}
	}
	return s
}

func finalizeCassette(c *types.Cassette, id, harness, defaultProvider string) {
	if c.Version == "" {
		c.Version = types.CassetteVersion
	}
	if c.ID == "" {
		c.ID = id
	}
	if c.ID == "" {
		c.ID = harness + "-session"
	}
	if c.Harness == "" {
		c.Harness = harness
	}
	if c.Provider == "" {
		c.Provider = defaultProvider
	}
	for i := range c.Turns {
		if c.Turns[i].Provider == "" {
			c.Turns[i].Provider = c.Provider
		}
		if c.Model == "" && c.Turns[i].Model != "" {
			c.Model = c.Turns[i].Model
		}
		if c.CreatedAt.IsZero() && !c.Turns[i].Timestamp.IsZero() {
			c.CreatedAt = c.Turns[i].Timestamp
		}
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	c.Summary = ComputeSummary(c)
}

func attachToolResult(turns []types.Turn, callToTurn map[string]int, res types.ToolResult) {
	if len(turns) == 0 {
		return
	}
	targetIdx := len(turns) - 1
	if res.CallID != "" {
		if idx, ok := callToTurn[res.CallID]; ok {
			targetIdx = idx
		}
	}
	res.Seq = len(turns[targetIdx].ToolResults)
	turns[targetIdx].ToolResults = append(turns[targetIdx].ToolResults, res)
}

func extractContentString(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return s
	}
	var arr []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(trimmed, &arr); err == nil {
		var sb strings.Builder
		for _, item := range arr {
			if item.Text != "" {
				if sb.Len() > 0 {
					sb.WriteByte('\n')
				}
				sb.WriteString(item.Text)
			}
		}
		if sb.Len() > 0 {
			return sb.String()
		}
	}
	return string(trimmed)
}

// ImportClaudeCode parses Claude Code JSONL transcripts (~/.claude/projects/*/*.jsonl).
func ImportClaudeCode(r io.Reader, id string) (*types.Cassette, error) {
	lines, err := readLines(r)
	if err != nil {
		return nil, fmt.Errorf("claude code: read lines: %w", err)
	}
	if len(lines) == 0 {
		return nil, errors.New("claude code: empty transcript")
	}

	c := &types.Cassette{
		Version:  types.CassetteVersion,
		ID:       id,
		Harness:  "claude",
		Provider: "anthropic",
	}

	type rawBlock struct {
		Type      string          `json:"type"`
		ID        string          `json:"id"`
		Name      string          `json:"name"`
		Text      string          `json:"text"`
		Thinking  string          `json:"thinking"`
		Signature string          `json:"signature"`
		Input     json.RawMessage `json:"input"`
		ToolUseID string          `json:"tool_use_id"`
		Content   json.RawMessage `json:"content"`
		IsError   bool            `json:"is_error"`
	}
	type rawMsg struct {
		ID      string          `json:"id"`
		Role    string          `json:"role"`
		Model   string          `json:"model"`
		Content json.RawMessage `json:"content"`
		Usage   *struct {
			InputTokens              int `json:"input_tokens"`
			OutputTokens             int `json:"output_tokens"`
			CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
			CacheReadInputTokens     int `json:"cache_read_input_tokens"`
		} `json:"usage"`
	}

	callToTurn := make(map[string]int)
	msgIDToTurn := make(map[string]int)
	seenCallIDs := make(map[string]bool)

	for _, line := range lines {
		var rec struct {
			Type      string  `json:"type"`
			Timestamp string  `json:"timestamp"`
			SessionID string  `json:"sessionId"`
			Cwd       string  `json:"cwd"`
			GitBranch string  `json:"gitBranch"`
			Message   *rawMsg `json:"message"`
			// Flat fallback fields
			Role    string          `json:"role"`
			Model   string          `json:"model"`
			Content json.RawMessage `json:"content"`
			Usage   *struct {
				InputTokens              int `json:"input_tokens"`
				OutputTokens             int `json:"output_tokens"`
				CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
				CacheReadInputTokens     int `json:"cache_read_input_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		if c.ID == "" && rec.SessionID != "" {
			c.ID = rec.SessionID
		}
		if c.Workspace == "" && rec.Cwd != "" {
			c.Workspace = rec.Cwd
		}
		if c.GitCommit == "" && rec.GitBranch != "" {
			c.GitCommit = rec.GitBranch
		}
		ts := parseTimestamp(rec.Timestamp)
		if c.CreatedAt.IsZero() && !ts.IsZero() {
			c.CreatedAt = ts
		}

		msg := rec.Message
		if msg == nil && (rec.Role != "" || len(rec.Content) > 0) {
			msg = &rawMsg{
				Role:    rec.Role,
				Model:   rec.Model,
				Content: rec.Content,
				Usage:   rec.Usage,
			}
		}
		if msg == nil {
			continue
		}

		role := strings.ToLower(msg.Role)
		if role == "" {
			role = strings.ToLower(rec.Type)
		}

		var blocks []rawBlock
		trimmedContent := bytes.TrimSpace(msg.Content)
		if len(trimmedContent) > 0 && trimmedContent[0] == '[' {
			_ = json.Unmarshal(trimmedContent, &blocks)
		} else if len(trimmedContent) > 0 && trimmedContent[0] == '"' {
			var s string
			if json.Unmarshal(trimmedContent, &s) == nil && s != "" {
				blocks = []rawBlock{{Type: "text", Text: s}}
			}
		}

		if role == "assistant" || rec.Type == "assistant" {
			var turnIdx int
			var exists bool
			if msg.ID != "" {
				turnIdx, exists = msgIDToTurn[msg.ID]
			}
			if !exists {
				t := types.Turn{
					ID:        msg.ID,
					Timestamp: ts,
					Provider:  "anthropic",
					Model:     msg.Model,
				}
				if t.Timestamp.IsZero() {
					t.Timestamp = time.Now().UTC()
				}
				c.Turns = append(c.Turns, t)
				turnIdx = len(c.Turns) - 1
				if msg.ID != "" {
					msgIDToTurn[msg.ID] = turnIdx
				}
			}

			t := &c.Turns[turnIdx]
			if msg.Model != "" {
				t.Model = msg.Model
			}
			if msg.Usage != nil {
				if msg.Usage.InputTokens > t.Usage.InputTokens {
					t.Usage.InputTokens = msg.Usage.InputTokens
				}
				if msg.Usage.OutputTokens > t.Usage.OutputTokens {
					t.Usage.OutputTokens = msg.Usage.OutputTokens
				}
				if msg.Usage.CacheCreationInputTokens > t.Usage.CacheCreationTokens {
					t.Usage.CacheCreationTokens = msg.Usage.CacheCreationInputTokens
				}
				if msg.Usage.CacheReadInputTokens > t.Usage.CacheReadTokens {
					t.Usage.CacheReadTokens = msg.Usage.CacheReadInputTokens
				}
			}

			for _, blk := range blocks {
				switch blk.Type {
				case "text":
					if blk.Text != "" {
						if t.TextPreview != "" {
							t.TextPreview += "\n"
						}
						t.TextPreview += blk.Text
					}
				case "thinking":
					if blk.Thinking != "" {
						if t.ReasoningPreview != "" {
							t.ReasoningPreview += "\n"
						}
						t.ReasoningPreview += blk.Thinking
					}
					if blk.Signature != "" {
						t.ThoughtSignature = blk.Signature
					}
				case "tool_use":
					callID := blk.ID
					if callID == "" {
						callID = fmt.Sprintf("claude_call_%d_%d", turnIdx, len(t.ToolCalls))
					}
					if seenCallIDs[callID] {
						continue
					}
					seenCallIDs[callID] = true
					tc := buildToolCall(callID, len(t.ToolCalls), blk.Name, string(blk.Input))
					t.ToolCalls = append(t.ToolCalls, tc)
					callToTurn[callID] = turnIdx
				}
			}
		} else if role == "user" || rec.Type == "user" {
			for _, blk := range blocks {
				if blk.Type == "tool_result" {
					out := extractContentString(blk.Content)
					res := buildToolResult(blk.ToolUseID, 0, out, blk.IsError)
					attachToolResult(c.Turns, callToTurn, res)
				}
			}
		}
	}

	if len(c.Turns) == 0 {
		return nil, errors.New("claude code: no assistant turns found")
	}
	finalizeCassette(c, id, "claude", "anthropic")
	return c, nil
}

// ImportCodex parses Codex CLI rollout JSONL transcripts (~/.codex/sessions/**/rollout-*.jsonl).
func ImportCodex(r io.Reader, id string) (*types.Cassette, error) {
	lines, err := readLines(r)
	if err != nil {
		return nil, fmt.Errorf("codex: read lines: %w", err)
	}
	if len(lines) == 0 {
		return nil, errors.New("codex: empty transcript")
	}

	c := &types.Cassette{
		Version:  types.CassetteVersion,
		ID:       id,
		Harness:  "codex",
		Provider: "openai",
	}

	callToTurn := make(map[string]int)
	currentModel := ""
	needNewTurn := true
	var prevTotalIn, prevTotalOut, prevTotalCached, prevTotalReason int

	ensureTurn := func(ts time.Time) int {
		if needNewTurn || len(c.Turns) == 0 {
			if ts.IsZero() {
				ts = time.Now().UTC()
			}
			c.Turns = append(c.Turns, types.Turn{
				Timestamp: ts,
				Provider:  c.Provider,
				Model:     currentModel,
			})
			needNewTurn = false
		}
		idx := len(c.Turns) - 1
		if c.Turns[idx].Model == "" && currentModel != "" {
			c.Turns[idx].Model = currentModel
		}
		return idx
	}

	for _, line := range lines {
		var env struct {
			Timestamp string          `json:"timestamp"`
			Type      string          `json:"type"`
			Payload   json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal(line, &env); err != nil {
			continue
		}
		ts := parseTimestamp(env.Timestamp)
		if c.CreatedAt.IsZero() && !ts.IsZero() {
			c.CreatedAt = ts
		}

		payloadBytes := bytes.TrimSpace(env.Payload)
		if len(payloadBytes) == 0 {
			payloadBytes = line
		}

		switch env.Type {
		case "session_meta":
			var meta struct {
				ID            string `json:"id"`
				Cwd           string `json:"cwd"`
				Model         string `json:"model"`
				ModelProvider string `json:"model_provider"`
				Git           *struct {
					CommitHash string `json:"commit_hash"`
					Branch     string `json:"branch"`
				} `json:"git"`
			}
			if json.Unmarshal(payloadBytes, &meta) == nil {
				if c.ID == "" && meta.ID != "" {
					c.ID = meta.ID
				}
				if c.Workspace == "" && meta.Cwd != "" {
					c.Workspace = meta.Cwd
				}
				if meta.Model != "" {
					currentModel = meta.Model
				}
				if meta.ModelProvider != "" {
					c.Provider = meta.ModelProvider
				}
				if meta.Git != nil {
					if meta.Git.CommitHash != "" {
						c.GitCommit = meta.Git.CommitHash
					} else if meta.Git.Branch != "" {
						c.GitCommit = meta.Git.Branch
					}
				}
			}
		case "turn_context":
			var tc struct {
				Model string `json:"model"`
				Cwd   string `json:"cwd"`
			}
			if json.Unmarshal(payloadBytes, &tc) == nil {
				if tc.Model != "" {
					currentModel = tc.Model
				}
				if c.Workspace == "" && tc.Cwd != "" {
					c.Workspace = tc.Cwd
				}
			}
		case "response_item":
			var item struct {
				Type      string `json:"type"`
				Role      string `json:"role"`
				CallID    string `json:"call_id"`
				Name      string `json:"name"`
				Arguments string `json:"arguments"`
				Input     string `json:"input"`
				Output    any    `json:"output"`
				Content   []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
				Summary []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"summary"`
			}
			if json.Unmarshal(payloadBytes, &item) != nil {
				continue
			}
			switch item.Type {
			case "message":
				if item.Role == "user" {
					needNewTurn = true
					continue
				}
				idx := ensureTurn(ts)
				for _, part := range item.Content {
					if part.Text != "" {
						if c.Turns[idx].TextPreview != "" {
							c.Turns[idx].TextPreview += "\n"
						}
						c.Turns[idx].TextPreview += part.Text
					}
				}
			case "reasoning":
				idx := ensureTurn(ts)
				for _, s := range item.Summary {
					if s.Text != "" {
						if c.Turns[idx].ReasoningPreview != "" {
							c.Turns[idx].ReasoningPreview += "\n"
						}
						c.Turns[idx].ReasoningPreview += s.Text
					}
				}
				for _, part := range item.Content {
					if part.Text != "" {
						if c.Turns[idx].ReasoningPreview != "" {
							c.Turns[idx].ReasoningPreview += "\n"
						}
						c.Turns[idx].ReasoningPreview += part.Text
					}
				}
			case "function_call", "custom_tool_call":
				idx := ensureTurn(ts)
				rawArgs := item.Arguments
				if rawArgs == "" {
					rawArgs = item.Input
				}
				callID := item.CallID
				if callID == "" {
					callID = fmt.Sprintf("codex_call_%d_%d", idx, len(c.Turns[idx].ToolCalls))
				}
				tc := buildToolCall(callID, len(c.Turns[idx].ToolCalls), item.Name, rawArgs)
				c.Turns[idx].ToolCalls = append(c.Turns[idx].ToolCalls, tc)
				callToTurn[callID] = idx
			case "function_call_output", "custom_tool_call_output":
				var outStr string
				switch v := item.Output.(type) {
				case string:
					outStr = v
				default:
					if b, err := json.Marshal(v); err == nil {
						outStr = string(b)
					}
				}
				res := buildToolResult(item.CallID, 0, outStr, false)
				attachToolResult(c.Turns, callToTurn, res)
			}
		case "event_msg":
			var ev struct {
				Type    string `json:"type"`
				Message string `json:"message"`
				Text    string `json:"text"`
				Info    *struct {
					LastTokenUsage *struct {
						InputTokens           int `json:"input_tokens"`
						CachedInputTokens     int `json:"cached_input_tokens"`
						OutputTokens          int `json:"output_tokens"`
						ReasoningOutputTokens int `json:"reasoning_output_tokens"`
					} `json:"last_token_usage"`
					TotalTokenUsage *struct {
						InputTokens           int `json:"input_tokens"`
						CachedInputTokens     int `json:"cached_input_tokens"`
						OutputTokens          int `json:"output_tokens"`
						ReasoningOutputTokens int `json:"reasoning_output_tokens"`
					} `json:"total_token_usage"`
				} `json:"info"`
			}
			if json.Unmarshal(payloadBytes, &ev) != nil {
				continue
			}
			switch ev.Type {
			case "token_count":
				if ev.Info != nil && len(c.Turns) > 0 {
					idx := len(c.Turns) - 1
					if ev.Info.LastTokenUsage != nil {
						u := ev.Info.LastTokenUsage
						c.Turns[idx].Usage.InputTokens = u.InputTokens
						c.Turns[idx].Usage.CacheReadTokens = u.CachedInputTokens
						c.Turns[idx].Usage.OutputTokens = u.OutputTokens
						c.Turns[idx].Usage.ReasoningTokens = u.ReasoningOutputTokens
					} else if ev.Info.TotalTokenUsage != nil {
						tot := ev.Info.TotalTokenUsage
						if tot.InputTokens >= prevTotalIn {
							c.Turns[idx].Usage.InputTokens = tot.InputTokens - prevTotalIn
							prevTotalIn = tot.InputTokens
						}
						if tot.CachedInputTokens >= prevTotalCached {
							c.Turns[idx].Usage.CacheReadTokens = tot.CachedInputTokens - prevTotalCached
							prevTotalCached = tot.CachedInputTokens
						}
						if tot.OutputTokens >= prevTotalOut {
							c.Turns[idx].Usage.OutputTokens = tot.OutputTokens - prevTotalOut
							prevTotalOut = tot.OutputTokens
						}
						if tot.ReasoningOutputTokens >= prevTotalReason {
							c.Turns[idx].Usage.ReasoningTokens = tot.ReasoningOutputTokens - prevTotalReason
							prevTotalReason = tot.ReasoningOutputTokens
						}
					}
					// Next response_item after token_count starts a new turn.
					needNewTurn = true
				}
			case "agent_message":
				if ev.Message != "" {
					idx := ensureTurn(ts)
					if c.Turns[idx].TextPreview == "" {
						c.Turns[idx].TextPreview = ev.Message
					}
				}
			case "agent_reasoning":
				if ev.Text != "" {
					idx := ensureTurn(ts)
					if c.Turns[idx].ReasoningPreview == "" {
						c.Turns[idx].ReasoningPreview = ev.Text
					}
				}
			}
		}
	}

	if len(c.Turns) == 0 {
		return nil, errors.New("codex: no turns found")
	}
	finalizeCassette(c, id, "codex", "openai")
	return c, nil
}

type openCodePart struct {
	ID        string `json:"id"`
	MessageID string `json:"messageID"`
	SessionID string `json:"sessionID"`
	Type      string `json:"type"`
	Text      string `json:"text"`
	Tool      string `json:"tool"`
	CallID    string `json:"callID"`
	State     *struct {
		Status string          `json:"status"`
		Input  json.RawMessage `json:"input"`
		Output string          `json:"output"`
		Error  string          `json:"error"`
		Time   *struct {
			Start int64 `json:"start"`
			End   int64 `json:"end"`
		} `json:"time"`
	} `json:"state"`
	Tokens *struct {
		Input     int `json:"input"`
		Output    int `json:"output"`
		Reasoning int `json:"reasoning"`
		Cache     *struct {
			Read  int `json:"read"`
			Write int `json:"write"`
		} `json:"cache"`
	} `json:"tokens"`
	Cost float64 `json:"cost"`
}

type openCodeMsg struct {
	ID         string `json:"id"`
	SessionID  string `json:"sessionID"`
	Role       string `json:"role"`
	ModelID    string `json:"modelID"`
	Model      string `json:"model"`
	ProviderID string `json:"providerID"`
	Provider   string `json:"provider"`
	Cost       float64 `json:"cost"`
	Time       *struct {
		Created   int64 `json:"created"`
		Completed int64 `json:"completed"`
	} `json:"time"`
	Tokens *struct {
		Input     int `json:"input"`
		Output    int `json:"output"`
		Reasoning int `json:"reasoning"`
		Cache     *struct {
			Read  int `json:"read"`
			Write int `json:"write"`
		} `json:"cache"`
	} `json:"tokens"`
	Info  *openCodeMsg   `json:"info"`
	Parts []openCodePart `json:"parts"`
}

// ImportOpenCode parses OpenCode JSON session exports AND extracts embedded
// JSON session/message/part records from binary SQLite .db files using pure stdlib scanning.
func ImportOpenCode(data []byte, id string) (*types.Cassette, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("opencode: empty input")
	}

	if bytes.HasPrefix(data, []byte(sqliteHeaderPrefix)) {
		return importOpenCodeSQLiteBinary(data, id)
	}

	c := &types.Cassette{
		Version:  types.CassetteVersion,
		ID:       id,
		Harness:  "opencode",
		Provider: "opencode",
	}

	var msgs []openCodeMsg

	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &msgs); err != nil {
			return nil, fmt.Errorf("opencode: decode messages array: %w", err)
		}
	} else if trimmed[0] == '{' {
		var doc struct {
			ID        string `json:"id"`
			Title     string `json:"title"`
			Directory string `json:"directory"`
			Session   *struct {
				ID        string `json:"id"`
				Title     string `json:"title"`
				Directory string `json:"directory"`
			} `json:"session"`
			Messages []openCodeMsg `json:"messages"`
		}
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("opencode: decode session object: %w", err)
		}
		if doc.Session != nil {
			if c.ID == "" {
				c.ID = doc.Session.ID
			}
			if c.Label == "" {
				c.Label = doc.Session.Title
			}
			if c.Workspace == "" {
				c.Workspace = doc.Session.Directory
			}
		}
		if c.ID == "" && doc.ID != "" {
			c.ID = doc.ID
		}
		if c.Label == "" && doc.Title != "" {
			c.Label = doc.Title
		}
		if c.Workspace == "" && doc.Directory != "" {
			c.Workspace = doc.Directory
		}
		msgs = doc.Messages
	} else {
		return nil, errors.New("opencode: unsupported input format")
	}

	for _, rawMsg := range msgs {
		m := rawMsg
		if rawMsg.Info != nil {
			m = *rawMsg.Info
			m.Parts = rawMsg.Parts
		}
		if strings.ToLower(m.Role) != "assistant" && len(m.Parts) == 0 {
			continue
		}
		if strings.ToLower(m.Role) == "user" {
			continue
		}

		model := m.ModelID
		if model == "" {
			model = m.Model
		}
		prov := m.ProviderID
		if prov == "" {
			prov = m.Provider
		}
		if prov == "" {
			prov = "opencode"
		}

		var ts time.Time
		var latency int64
		if m.Time != nil {
			ts = unixMsToTime(m.Time.Created)
			if m.Time.Completed > m.Time.Created && m.Time.Created > 0 {
				latency = m.Time.Completed - m.Time.Created
			}
		}

		turn := types.Turn{
			ID:        m.ID,
			Timestamp: ts,
			Provider:  prov,
			Model:     model,
			LatencyMs: latency,
		}
		if m.Tokens != nil {
			turn.Usage.InputTokens = m.Tokens.Input
			turn.Usage.OutputTokens = m.Tokens.Output
			turn.Usage.ReasoningTokens = m.Tokens.Reasoning
			if m.Tokens.Cache != nil {
				turn.Usage.CacheReadTokens = m.Tokens.Cache.Read
				turn.Usage.CacheCreationTokens = m.Tokens.Cache.Write
			}
		}
		if m.Cost > 0 {
			turn.Usage.EstimatedCostUSD = m.Cost
		}

		var textOut, reasonOut strings.Builder
		for _, p := range m.Parts {
			switch p.Type {
			case "text":
				if p.Text != "" {
					if textOut.Len() > 0 {
						textOut.WriteByte('\n')
					}
					textOut.WriteString(p.Text)
				}
			case "reasoning":
				if p.Text != "" {
					if reasonOut.Len() > 0 {
						reasonOut.WriteByte('\n')
					}
					reasonOut.WriteString(p.Text)
				}
			case "tool", "tool-invocation":
				callID := p.CallID
				if callID == "" {
					callID = fmt.Sprintf("opencode_call_%d", len(turn.ToolCalls))
				}
				var rawArgs string
				if p.State != nil && len(bytes.TrimSpace(p.State.Input)) > 0 {
					rawArgs = string(bytes.TrimSpace(p.State.Input))
				}
				tc := buildToolCall(callID, len(turn.ToolCalls), p.Tool, rawArgs)
				turn.ToolCalls = append(turn.ToolCalls, tc)

				if p.State != nil && (p.State.Output != "" || p.State.Error != "" || p.State.Status == "completed" || p.State.Status == "error") {
					out := p.State.Output
					isErr := p.State.Status == "error" || p.State.Error != ""
					if out == "" && p.State.Error != "" {
						out = p.State.Error
					}
					res := buildToolResult(callID, len(turn.ToolResults), out, isErr)
					if p.State.Time != nil && p.State.Time.End > p.State.Time.Start && p.State.Time.Start > 0 {
						res.DurationMs = p.State.Time.End - p.State.Time.Start
					}
					turn.ToolResults = append(turn.ToolResults, res)
				}
			case "step-finish":
				if p.Tokens != nil && turn.Usage.InputTokens == 0 && turn.Usage.OutputTokens == 0 {
					turn.Usage.InputTokens = p.Tokens.Input
					turn.Usage.OutputTokens = p.Tokens.Output
					turn.Usage.ReasoningTokens = p.Tokens.Reasoning
					if p.Tokens.Cache != nil {
						turn.Usage.CacheReadTokens = p.Tokens.Cache.Read
						turn.Usage.CacheCreationTokens = p.Tokens.Cache.Write
					}
				}
				if p.Cost > 0 && turn.Usage.EstimatedCostUSD == 0 {
					turn.Usage.EstimatedCostUSD = p.Cost
				}
			}
		}

		turn.TextPreview = textOut.String()
		turn.ReasoningPreview = reasonOut.String()
		c.Turns = append(c.Turns, turn)
	}

	if len(c.Turns) == 0 {
		return nil, errors.New("opencode: no assistant turns found")
	}
	finalizeCassette(c, id, "opencode", "opencode")
	return c, nil
}

// extractEmbeddedJSONObjects scans binary data (such as a SQLite .db file) for
// balanced UTF-8 JSON object slices `{...}` and returns unique valid objects.
func extractEmbeddedJSONObjects(data []byte) [][]byte {
	var objs [][]byte
	seen := make(map[string]bool)
	n := len(data)
	for i := 0; i < n; i++ {
		if data[i] != '{' {
			continue
		}
		depth := 0
		inString := false
		escaped := false
		end := -1
		// Bound scan length to 512KB per candidate object to stay fast on large DBs.
		limit := i + 512*1024
		if limit > n {
			limit = n
		}
		for j := i; j < limit; j++ {
			b := data[j]
			if inString {
				if escaped {
					escaped = false
					continue
				}
				if b == '\\' {
					escaped = true
					continue
				}
				if b == '"' {
					inString = false
				}
				continue
			}
			if b == '"' {
				inString = true
				continue
			}
			if b == '{' {
				depth++
			} else if b == '}' {
				depth--
				if depth == 0 {
					end = j + 1
					break
				}
			}
		}
		if end > i {
			cand := data[i:end]
			if json.Valid(cand) {
				key := ContentSHA256(string(cand))
				if !seen[key] {
					seen[key] = true
					objs = append(objs, cand)
				}
				i = end - 1
			}
		}
	}
	return objs
}

func importOpenCodeSQLiteBinary(data []byte, id string) (*types.Cassette, error) {
	objs := extractEmbeddedJSONObjects(data)
	if len(objs) == 0 {
		return nil, errors.New("opencode sqlite: no embedded JSON session/part records found")
	}

	c := &types.Cassette{
		Version:  types.CassetteVersion,
		ID:       id,
		Harness:  "opencode",
		Provider: "opencode",
	}

	var parts []openCodePart
	var msgs []openCodeMsg

	for _, raw := range objs {
		var probe struct {
			Type      string `json:"type"`
			Role      string `json:"role"`
			Tool      string `json:"tool"`
			Directory string `json:"directory"`
			Title     string `json:"title"`
			Messages  []openCodeMsg `json:"messages"`
		}
		if err := json.Unmarshal(raw, &probe); err != nil {
			continue
		}
		if len(probe.Messages) > 0 {
			return ImportOpenCode(raw, id)
		}
		if probe.Directory != "" && c.Workspace == "" {
			c.Workspace = probe.Directory
		}
		if probe.Title != "" && c.Label == "" {
			c.Label = probe.Title
		}
		if probe.Role == "assistant" {
			var m openCodeMsg
			if json.Unmarshal(raw, &m) == nil {
				msgs = append(msgs, m)
			}
			continue
		}
		if probe.Type == "tool" || probe.Type == "tool-invocation" || probe.Type == "text" || probe.Type == "reasoning" || probe.Type == "step-finish" || probe.Tool != "" {
			var p openCodePart
			if json.Unmarshal(raw, &p) == nil {
				parts = append(parts, p)
			}
		}
	}

	if len(msgs) > 0 {
		msgMap := make(map[string]*openCodeMsg, len(msgs))
		for i := range msgs {
			if msgs[i].ID != "" {
				msgMap[msgs[i].ID] = &msgs[i]
			}
		}
		var orphanParts []openCodePart
		for _, p := range parts {
			if p.MessageID != "" {
				if m, ok := msgMap[p.MessageID]; ok {
					m.Parts = append(m.Parts, p)
					continue
				}
			}
			orphanParts = append(orphanParts, p)
		}
		if len(orphanParts) > 0 {
			msgs[len(msgs)-1].Parts = append(msgs[len(msgs)-1].Parts, orphanParts...)
		}
		wrapped, _ := json.Marshal(msgs)
		res, err := ImportOpenCode(wrapped, id)
		if err == nil {
			if c.Workspace != "" && res.Workspace == "" {
				res.Workspace = c.Workspace
			}
			if c.Label != "" && res.Label == "" {
				res.Label = c.Label
			}
			return res, nil
		}
	}

	if len(parts) > 0 {
		synthetic := []openCodeMsg{{
			ID:         "sqlite_recovered_turn",
			Role:       "assistant",
			ProviderID: "opencode",
			Parts:      parts,
		}}
		wrapped, _ := json.Marshal(synthetic)
		res, err := ImportOpenCode(wrapped, id)
		if err == nil {
			if c.Workspace != "" && res.Workspace == "" {
				res.Workspace = c.Workspace
			}
			if c.Label != "" && res.Label == "" {
				res.Label = c.Label
			}
			return res, nil
		}
	}

	return nil, errors.New("opencode sqlite: no assistant messages or tool parts decoded")
}

// ImportGeminiCLI parses Gemini CLI session JSON files (~/.gemini/tmp/*/chats/session-*.json).
func ImportGeminiCLI(data []byte, id string) (*types.Cassette, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("gemini cli: empty input")
	}

	var doc struct {
		SessionID   string `json:"sessionId"`
		ProjectHash string `json:"projectHash"`
		StartTime   string `json:"startTime"`
		Messages    []struct {
			ID        string          `json:"id"`
			Timestamp string          `json:"timestamp"`
			Type      string          `json:"type"`
			Model     string          `json:"model"`
			Content   json.RawMessage `json:"content"`
			Thoughts  []struct {
				Subject     string `json:"subject"`
				Description string `json:"description"`
			} `json:"thoughts"`
			Tokens *struct {
				Input    int `json:"input"`
				Output   int `json:"output"`
				Cached   int `json:"cached"`
				Thoughts int `json:"thoughts"`
				Tool     int `json:"tool"`
				Total    int `json:"total"`
			} `json:"tokens"`
			ToolCalls []struct {
				ID     string          `json:"id"`
				Name   string          `json:"name"`
				Args   json.RawMessage `json:"args"`
				Status string          `json:"status"`
				Result json.RawMessage `json:"result"`
			} `json:"toolCalls"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("gemini cli: decode json: %w", err)
	}

	c := &types.Cassette{
		Version:   types.CassetteVersion,
		ID:        id,
		CreatedAt: parseTimestamp(doc.StartTime),
		Harness:   "gemini",
		Provider:  "gemini",
	}
	if c.ID == "" && doc.SessionID != "" {
		c.ID = doc.SessionID
	}
	if doc.ProjectHash != "" {
		c.Tags = map[string]string{"projectHash": doc.ProjectHash}
	}

	for _, msg := range doc.Messages {
		isModelMsg := msg.Type == "gemini" || msg.Type == "model" || msg.Type == "assistant" || len(msg.ToolCalls) > 0 || msg.Tokens != nil
		if !isModelMsg {
			continue
		}

		turn := types.Turn{
			ID:          msg.ID,
			Timestamp:   parseTimestamp(msg.Timestamp),
			Provider:    "gemini",
			Model:       msg.Model,
			TextPreview: extractContentString(msg.Content),
		}

		if len(msg.Thoughts) > 0 {
			var rsb strings.Builder
			for _, th := range msg.Thoughts {
				if rsb.Len() > 0 {
					rsb.WriteByte('\n')
				}
				if th.Subject != "" && th.Description != "" {
					rsb.WriteString(th.Subject + ": " + th.Description)
				} else if th.Description != "" {
					rsb.WriteString(th.Description)
				} else {
					rsb.WriteString(th.Subject)
				}
			}
			turn.ReasoningPreview = rsb.String()
		}

		if msg.Tokens != nil {
			turn.Usage = types.TokenUsage{
				InputTokens:     msg.Tokens.Input,
				OutputTokens:    msg.Tokens.Output,
				CacheReadTokens: msg.Tokens.Cached,
				ReasoningTokens: msg.Tokens.Thoughts,
			}
		}

		for idx, tc := range msg.ToolCalls {
			callID := tc.ID
			if callID == "" {
				callID = fmt.Sprintf("gemini_cli_call_%d", idx)
			}
			turn.ToolCalls = append(turn.ToolCalls, buildToolCall(callID, idx, tc.Name, string(tc.Args)))

			resTrimmed := bytes.TrimSpace(tc.Result)
			if len(resTrimmed) > 0 && string(resTrimmed) != "null" {
				outStr := extractGeminiCLIResult(resTrimmed)
				isErr := strings.EqualFold(tc.Status, "error")
				turn.ToolResults = append(turn.ToolResults, buildToolResult(callID, len(turn.ToolResults), outStr, isErr))
			}
		}

		c.Turns = append(c.Turns, turn)
	}

	if len(c.Turns) == 0 {
		return nil, errors.New("gemini cli: no gemini/model turns found")
	}
	finalizeCassette(c, id, "gemini", "gemini")
	return c, nil
}

func extractGeminiCLIResult(raw []byte) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var arr []struct {
		FunctionResponse *struct {
			Response json.RawMessage `json:"response"`
		} `json:"functionResponse"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
		var sb strings.Builder
		for _, item := range arr {
			if item.FunctionResponse != nil && len(item.FunctionResponse.Response) > 0 {
				var respMap map[string]any
				if json.Unmarshal(item.FunctionResponse.Response, &respMap) == nil {
					if out, ok := respMap["output"].(string); ok {
						sb.WriteString(out)
						continue
					}
					if errStr, ok := respMap["error"].(string); ok {
						sb.WriteString(errStr)
						continue
					}
				}
				sb.Write(item.FunctionResponse.Response)
			} else if item.Text != "" {
				sb.WriteString(item.Text)
			}
		}
		if sb.Len() > 0 {
			return sb.String()
		}
	}
	return string(raw)
}

// ImportAntigravity parses Antigravity transcript.jsonl logs.
func ImportAntigravity(r io.Reader, id string) (*types.Cassette, error) {
	lines, err := readLines(r)
	if err != nil {
		return nil, fmt.Errorf("antigravity: read lines: %w", err)
	}
	if len(lines) == 0 {
		return nil, errors.New("antigravity: empty transcript")
	}

	c := &types.Cassette{
		Version:  types.CassetteVersion,
		ID:       id,
		Harness:  "antigravity",
		Provider: "gemini",
	}

	callToTurn := make(map[string]int)

	for _, line := range lines {
		var rec struct {
			ID               string          `json:"id"`
			Type             string          `json:"type"`
			Role             string          `json:"role"`
			Model            string          `json:"model"`
			Provider         string          `json:"provider"`
			Timestamp        string          `json:"timestamp"`
			Text             string          `json:"text"`
			Content          json.RawMessage `json:"content"`
			Thinking         string          `json:"thinking"`
			Reasoning        string          `json:"reasoning"`
			ThoughtSignature string          `json:"thoughtSignature"`
			Parts            []struct {
				Text             string `json:"text"`
				Thought          bool   `json:"thought"`
				ThoughtSignature string `json:"thoughtSignature"`
				FunctionCall     *struct {
					ID   string          `json:"id"`
					Name string          `json:"name"`
					Args json.RawMessage `json:"args"`
				} `json:"functionCall"`
				FunctionResponse *struct {
					ID       string          `json:"id"`
					Name     string          `json:"name"`
					Response json.RawMessage `json:"response"`
				} `json:"functionResponse"`
			} `json:"parts"`
			ToolCalls []struct {
				ID        string          `json:"id"`
				CallID    string          `json:"callId"`
				Name      string          `json:"name"`
				Args      json.RawMessage `json:"args"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"toolCalls"`
			ToolCallsSnake []struct {
				ID        string          `json:"id"`
				Name      string          `json:"name"`
				Args      json.RawMessage `json:"args"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"tool_calls"`
			ToolResults []struct {
				CallID  string `json:"callId"`
				ID      string `json:"id"`
				Output  string `json:"output"`
				IsError bool   `json:"isError"`
			} `json:"toolResults"`
			ToolResultsSnake []struct {
				CallID  string `json:"call_id"`
				Output  string `json:"output"`
				IsError bool   `json:"is_error"`
			} `json:"tool_results"`
			Usage *struct {
				InputTokens     int `json:"inputTokens"`
				OutputTokens    int `json:"outputTokens"`
				CacheReadTokens int `json:"cacheReadTokens"`
				ReasoningTokens int `json:"reasoningTokens"`
				// snake_case aliases
				InputSnake  int `json:"input_tokens"`
				OutputSnake int `json:"output_tokens"`
			} `json:"usage"`
			UsageMetadata *struct {
				PromptTokenCount        int `json:"promptTokenCount"`
				CandidatesTokenCount    int `json:"candidatesTokenCount"`
				CachedContentTokenCount int `json:"cachedContentTokenCount"`
				ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
			} `json:"usageMetadata"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}

		ts := parseTimestamp(rec.Timestamp)
		if c.CreatedAt.IsZero() && !ts.IsZero() {
			c.CreatedAt = ts
		}

		role := strings.ToLower(rec.Role)
		typ := strings.ToLower(rec.Type)

		// Handle standalone tool_result records by attaching to previous turn.
		if typ == "tool_result" || role == "tool" {
			for _, tr := range rec.ToolResults {
				cid := tr.CallID
				if cid == "" {
					cid = tr.ID
				}
				attachToolResult(c.Turns, callToTurn, buildToolResult(cid, 0, tr.Output, tr.IsError))
			}
			for _, tr := range rec.ToolResultsSnake {
				attachToolResult(c.Turns, callToTurn, buildToolResult(tr.CallID, 0, tr.Output, tr.IsError))
			}
			for _, p := range rec.Parts {
				if p.FunctionResponse != nil {
					attachToolResult(c.Turns, callToTurn, buildToolResult(p.FunctionResponse.ID, 0, string(p.FunctionResponse.Response), false))
				}
			}
			continue
		}

		hasModelSignal := role == "model" || role == "assistant" || typ == "model" || typ == "assistant" ||
			len(rec.ToolCalls) > 0 || len(rec.ToolCallsSnake) > 0 || rec.Usage != nil || rec.UsageMetadata != nil

		if !hasModelSignal && len(rec.Parts) > 0 {
			for _, p := range rec.Parts {
				if p.FunctionCall != nil {
					hasModelSignal = true
					break
				}
			}
		}

		if !hasModelSignal {
			// User message that may carry functionResponse parts.
			for _, p := range rec.Parts {
				if p.FunctionResponse != nil {
					attachToolResult(c.Turns, callToTurn, buildToolResult(p.FunctionResponse.ID, 0, string(p.FunctionResponse.Response), false))
				}
			}
			continue
		}

		prov := rec.Provider
		if prov == "" {
			prov = c.Provider
		}
		turn := types.Turn{
			ID:               rec.ID,
			Timestamp:        ts,
			Provider:         prov,
			Model:            rec.Model,
			ThoughtSignature: rec.ThoughtSignature,
		}

		var textOut, reasonOut strings.Builder
		if rec.Text != "" {
			textOut.WriteString(rec.Text)
		} else if cStr := extractContentString(rec.Content); cStr != "" {
			textOut.WriteString(cStr)
		}
		if rec.Thinking != "" {
			reasonOut.WriteString(rec.Thinking)
		} else if rec.Reasoning != "" {
			reasonOut.WriteString(rec.Reasoning)
		}

		for _, p := range rec.Parts {
			if p.ThoughtSignature != "" {
				turn.ThoughtSignature = p.ThoughtSignature
			}
			if p.Text != "" {
				if p.Thought {
					if reasonOut.Len() > 0 {
						reasonOut.WriteByte('\n')
					}
					reasonOut.WriteString(p.Text)
				} else {
					if textOut.Len() > 0 {
						textOut.WriteByte('\n')
					}
					textOut.WriteString(p.Text)
				}
			}
			if p.FunctionCall != nil {
				cid := p.FunctionCall.ID
				if cid == "" {
					cid = fmt.Sprintf("ag_call_%d_%d", len(c.Turns), len(turn.ToolCalls))
				}
				tc := buildToolCall(cid, len(turn.ToolCalls), p.FunctionCall.Name, string(p.FunctionCall.Args))
				turn.ToolCalls = append(turn.ToolCalls, tc)
				callToTurn[cid] = len(c.Turns)
			}
			if p.FunctionResponse != nil {
				cid := p.FunctionResponse.ID
				turn.ToolResults = append(turn.ToolResults, buildToolResult(cid, len(turn.ToolResults), string(p.FunctionResponse.Response), false))
			}
		}

		for _, tc := range rec.ToolCalls {
			cid := tc.CallID
			if cid == "" {
				cid = tc.ID
			}
			if cid == "" {
				cid = fmt.Sprintf("ag_call_%d_%d", len(c.Turns), len(turn.ToolCalls))
			}
			rawArgs := string(bytes.TrimSpace(tc.Args))
			if rawArgs == "" {
				rawArgs = string(bytes.TrimSpace(tc.Arguments))
			}
			turn.ToolCalls = append(turn.ToolCalls, buildToolCall(cid, len(turn.ToolCalls), tc.Name, rawArgs))
			callToTurn[cid] = len(c.Turns)
		}
		for _, tc := range rec.ToolCallsSnake {
			cid := tc.ID
			if cid == "" {
				cid = fmt.Sprintf("ag_call_%d_%d", len(c.Turns), len(turn.ToolCalls))
			}
			rawArgs := string(bytes.TrimSpace(tc.Args))
			if rawArgs == "" {
				rawArgs = string(bytes.TrimSpace(tc.Arguments))
			}
			turn.ToolCalls = append(turn.ToolCalls, buildToolCall(cid, len(turn.ToolCalls), tc.Name, rawArgs))
			callToTurn[cid] = len(c.Turns)
		}

		for _, tr := range rec.ToolResults {
			cid := tr.CallID
			if cid == "" {
				cid = tr.ID
			}
			turn.ToolResults = append(turn.ToolResults, buildToolResult(cid, len(turn.ToolResults), tr.Output, tr.IsError))
		}
		for _, tr := range rec.ToolResultsSnake {
			turn.ToolResults = append(turn.ToolResults, buildToolResult(tr.CallID, len(turn.ToolResults), tr.Output, tr.IsError))
		}

		if rec.Usage != nil {
			inTok := rec.Usage.InputTokens
			if inTok == 0 {
				inTok = rec.Usage.InputSnake
			}
			outTok := rec.Usage.OutputTokens
			if outTok == 0 {
				outTok = rec.Usage.OutputSnake
			}
			turn.Usage = types.TokenUsage{
				InputTokens:     inTok,
				OutputTokens:    outTok,
				CacheReadTokens: rec.Usage.CacheReadTokens,
				ReasoningTokens: rec.Usage.ReasoningTokens,
			}
		} else if rec.UsageMetadata != nil {
			turn.Usage = types.TokenUsage{
				InputTokens:     rec.UsageMetadata.PromptTokenCount,
				OutputTokens:    rec.UsageMetadata.CandidatesTokenCount,
				CacheReadTokens: rec.UsageMetadata.CachedContentTokenCount,
				ReasoningTokens: rec.UsageMetadata.ThoughtsTokenCount,
			}
		}

		turn.TextPreview = textOut.String()
		turn.ReasoningPreview = reasonOut.String()
		if turn.Usage.InputTokens == 0 && turn.Usage.OutputTokens == 0 {
			outBytes := len(turn.TextPreview) + len(turn.ReasoningPreview)
			for _, tc := range turn.ToolCalls {
				outBytes += len(tc.Name) + tc.Bytes
			}
			inBytes := 0
			for _, tr := range turn.ToolResults {
				inBytes += tr.OutputBytes
			}
			if inBytes == 0 && len(c.Turns) > 0 {
				inBytes = 512 + len(c.Turns)*256
			}
			turn.Usage.InputTokens = max(1, inBytes/4)
			turn.Usage.OutputTokens = max(1, outBytes/4)
		}
		c.Turns = append(c.Turns, turn)
	}

	if len(c.Turns) == 0 {
		return nil, errors.New("antigravity: no model/assistant turns found")
	}
	finalizeCassette(c, id, "antigravity", "gemini")
	return c, nil
}

// importNativeVCR decodes native WireVCR JSON or JSONL cassette payloads.
func importNativeVCR(data []byte, id string) (*types.Cassette, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("vcr: empty input")
	}

	// Single JSON object cassette.
	var single types.Cassette
	if err := json.Unmarshal(trimmed, &single); err == nil && single.Version != "" && (len(single.Turns) > 0 || single.Harness != "") {
		finalizeCassette(&single, id, single.Harness, single.Provider)
		return &single, nil
	}

	// JSONL native .vcr format: optional header line followed by Turn lines.
	lines, err := readLines(bytes.NewReader(trimmed))
	if err != nil {
		return nil, err
	}
	var c types.Cassette
	var headerParsed bool
	for _, line := range lines {
		var probe struct {
			Version string `json:"version"`
			Type    string `json:"type"`
			Harness string `json:"harness"`
		}
		if json.Unmarshal(line, &probe) != nil {
			continue
		}
		if !headerParsed && (probe.Version != "" || probe.Type == "header" || probe.Type == "cassette") {
			if json.Unmarshal(line, &c) == nil {
				headerParsed = true
				continue
			}
		}
		var turn types.Turn
		if err := json.Unmarshal(line, &turn); err == nil && (turn.Provider != "" || len(turn.ToolCalls) > 0 || turn.TextPreview != "" || turn.Usage.InputTokens > 0 || turn.Usage.OutputTokens > 0) {
			c.Turns = append(c.Turns, turn)
		}
	}
	if len(c.Turns) == 0 && !headerParsed {
		return nil, errors.New("vcr: invalid native cassette")
	}
	finalizeCassette(&c, id, c.Harness, c.Provider)
	return &c, nil
}

// AutoDetectAndImport identifies native .vcr JSON/JSONL, Claude Code, Codex,
// OpenCode (JSON or SQLite .db), Gemini CLI, or Antigravity transcripts and
// returns a canonical types.Cassette with populated Summary.
func AutoDetectAndImport(data []byte, filenameHint string) (*types.Cassette, error) {
	if len(bytes.TrimSpace(data)) == 0 && !bytes.HasPrefix(data, []byte(sqliteHeaderPrefix)) {
		return nil, errors.New("importer: empty input")
	}

	id := deriveIDFromHint(filenameHint, "")
	hintLower := strings.ToLower(strings.ReplaceAll(filenameHint, "\\", "/"))

	// 1. SQLite binary OpenCode database.
	if bytes.HasPrefix(data, []byte(sqliteHeaderPrefix)) {
		return ImportOpenCode(data, id)
	}

	trimmed := bytes.TrimSpace(data)

	// 2. Single JSON object or JSON array.
	if trimmed[0] == '{' || trimmed[0] == '[' {
		// Check native .vcr JSON first.
		if trimmed[0] == '{' {
			var vcrProbe struct {
				Version string       `json:"version"`
				Harness string       `json:"harness"`
				Turns   []types.Turn `json:"turns"`
			}
			if json.Unmarshal(trimmed, &vcrProbe) == nil && vcrProbe.Version != "" && (len(vcrProbe.Turns) > 0 || vcrProbe.Harness != "") {
				return importNativeVCR(trimmed, id)
			}

			// Check Gemini CLI session-*.json vs OpenCode JSON (avoid claiming single-line JSONL records).
			var jsonProbe struct {
				SessionID   string            `json:"sessionId"`
				ProjectHash string            `json:"projectHash"`
				Directory   string            `json:"directory"`
				Messages    []json.RawMessage `json:"messages"`
				Role        string            `json:"role"`
				Type        string            `json:"type"`
				Calls       []json.RawMessage `json:"calls"`
				Step        *int              `json:"step"`
			}
			isJSONLHint := strings.HasSuffix(hintLower, ".jsonl") || strings.Contains(hintLower, "transcript")
			if !isJSONLHint && json.Unmarshal(trimmed, &jsonProbe) == nil && jsonProbe.Role == "" && jsonProbe.Type == "" && len(jsonProbe.Calls) == 0 && jsonProbe.Step == nil && (len(jsonProbe.Messages) > 0 || jsonProbe.SessionID != "" || jsonProbe.Directory != "" || jsonProbe.ProjectHash != "") {
				isGeminiCLI := jsonProbe.ProjectHash != "" || strings.Contains(hintLower, "chats/session-") || strings.Contains(hintLower, "gemini")
				if !isGeminiCLI && len(jsonProbe.Messages) > 0 {
					for _, m := range jsonProbe.Messages {
						if bytes.Contains(m, []byte(`"type":"gemini"`)) || bytes.Contains(m, []byte(`"type": "gemini"`)) || bytes.Contains(m, []byte(`"toolCalls"`)) {
							isGeminiCLI = true
							break
						}
					}
				}
				if isGeminiCLI {
					return ImportGeminiCLI(trimmed, id)
				}
				return ImportOpenCode(trimmed, id)
			}
		}
		if trimmed[0] == '[' {
			return ImportOpenCode(trimmed, id)
		}
	}

	// 3. JSONL formats: inspect first lines to classify cleanly.
	lines, err := readLines(bytes.NewReader(trimmed))
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, errors.New("importer: no lines found")
	}

	var scoreVCR, scoreCodex, scoreClaude, scoreAntigravity int
	limit := len(lines)
	if limit > 25 {
		limit = 25
	}
	for i := 0; i < limit; i++ {
		var m map[string]any
		if json.Unmarshal(lines[i], &m) != nil {
			continue
		}
		typ, _ := m["type"].(string)
		role, _ := m["role"].(string)

		if _, hasVer := m["version"]; hasVer {
			if _, hasHarness := m["harness"]; hasHarness {
				scoreVCR += 5
			}
		}
		if _, hasIdx := m["index"]; hasIdx {
			if _, hasProv := m["provider"]; hasProv {
				if _, hasUsage := m["usage"]; hasUsage {
					scoreVCR += 3
				}
			}
		}

		switch typ {
		case "session_meta", "response_item", "event_msg", "turn_context":
			scoreCodex += 4
		case "assistant", "user", "summary", "progress":
			if _, ok := m["message"]; ok {
				scoreClaude += 4
			} else if _, ok := m["parentUuid"]; ok {
				scoreClaude += 3
			} else if _, ok := m["sessionId"]; ok {
				scoreClaude += 2
			}
		}

		if role == "model" {
			scoreAntigravity += 4
		}
		if _, ok := m["parts"]; ok {
			scoreAntigravity += 3
		}
		if _, ok := m["thoughtSignature"]; ok {
			scoreAntigravity += 4
		}
		if _, ok := m["toolCalls"]; ok {
			scoreAntigravity += 3
		}
		if _, ok := m["usageMetadata"]; ok {
			scoreAntigravity += 3
		}
		if _, ok := m["truncated_fields"]; ok {
			scoreAntigravity += 4
		}
		if role == "assistant" && m["message"] == nil && (m["tool_calls"] != nil || m["content"] != nil || m["text"] != nil) {
			scoreAntigravity += 2
		}
	}

	// Filename hint tie-breakers.
	if strings.HasSuffix(hintLower, ".vcr") {
		scoreVCR += 3
	}
	if strings.Contains(hintLower, "rollout-") || strings.Contains(hintLower, ".codex") {
		scoreCodex += 3
	}
	if strings.Contains(hintLower, ".claude") {
		scoreClaude += 3
	}
	if strings.Contains(hintLower, "transcript.jsonl") || strings.Contains(hintLower, "antigravity") {
		scoreAntigravity += 3
	}

	type candidate struct {
		name  string
		score int
	}
	cands := []candidate{
		{"vcr", scoreVCR},
		{"codex", scoreCodex},
		{"claude", scoreClaude},
		{"antigravity", scoreAntigravity},
	}
	sort.SliceStable(cands, func(i, j int) bool {
		return cands[i].score > cands[j].score
	})

	for _, cand := range cands {
		if cand.score == 0 {
			continue
		}
		switch cand.name {
		case "vcr":
			if c, err := importNativeVCR(trimmed, id); err == nil {
				return c, nil
			}
		case "codex":
			if c, err := ImportCodex(bytes.NewReader(trimmed), id); err == nil {
				return c, nil
			}
		case "claude":
			if c, err := ImportClaudeCode(bytes.NewReader(trimmed), id); err == nil {
				return c, nil
			}
		case "antigravity":
			if c, err := ImportAntigravity(bytes.NewReader(trimmed), id); err == nil {
				return c, nil
			}
		}
	}

	// Last-chance sequential attempts for ambiguous JSONL.
	if c, err := importNativeVCR(trimmed, id); err == nil {
		return c, nil
	}
	if c, err := ImportClaudeCode(bytes.NewReader(trimmed), id); err == nil {
		return c, nil
	}
	if c, err := ImportCodex(bytes.NewReader(trimmed), id); err == nil {
		return c, nil
	}
	if c, err := ImportAntigravity(bytes.NewReader(trimmed), id); err == nil {
		return c, nil
	}

	return nil, fmt.Errorf("importer: unrecognized transcript format (hint=%q)", filenameHint)
}
