// Package importer provides WASM-safe wire-level SSE/JSON protocol decoders
// and offline transcript importers for AI coding agent harnesses.
package importer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

// sseEvent represents a single decoded Server-Sent Events frame.
type sseEvent struct {
	Event string
	Data  string
}

// parseSSEFrames decodes an SSE byte stream into frames, tolerating CRLF line
// endings and a trailing partial/EOF frame that lacks a terminating blank line.
func parseSSEFrames(body []byte) []sseEvent {
	normalized := strings.ReplaceAll(string(body), "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var events []sseEvent
	var curEvent string
	var dataLines []string

	flush := func() {
		if curEvent == "" && len(dataLines) == 0 {
			return
		}
		data := strings.Join(dataLines, "\n")
		if strings.TrimSpace(data) != "[DONE]" {
			events = append(events, sseEvent{
				Event: curEvent,
				Data:  data,
			})
		}
		curEvent = ""
		dataLines = nil
	}

	for _, line := range lines {
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			if strings.HasPrefix(val, " ") {
				val = val[1:]
			}
			dataLines = append(dataLines, val)
			continue
		}
	}
	// Flush partial/EOF frame without trailing blank line.
	flush()
	return events
}

// looksLikeJSON reports whether trimmed bytes begin with a JSON object or array.
func looksLikeJSON(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

// CanonicalizeArgs normalizes JSON argument strings into deterministic compact
// JSON with recursively sorted map keys. Invalid JSON returns trimmed input.
func CanonicalizeArgs(rawArgs string) string {
	trimmed := strings.TrimSpace(rawArgs)
	if trimmed == "" {
		return "{}"
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return trimmed
	}
	b, err := json.Marshal(val) // encoding/json sorts map[string]any keys deterministically
	if err != nil {
		return trimmed
	}
	return string(b)
}

// CanonicalArgsHash returns the SHA-256 hex digest of canonicalized arguments.
func CanonicalArgsHash(rawArgs string) string {
	canon := CanonicalizeArgs(rawArgs)
	sum := sha256.Sum256([]byte(canon))
	return hex.EncodeToString(sum[:])
}

// ContentSHA256 returns the SHA-256 hex digest of s.
func ContentSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ClassifyToolKind classifies a tool name into a canonical WireVCR kind and
// optional MCP server name.
func ClassifyToolKind(name string) (kind string, serverName string) {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)

	// MCP tool naming patterns: mcp__<server>__<tool> or mcp:<server>:<tool>
	if strings.HasPrefix(lower, "mcp__") {
		rest := trimmed[5:]
		if idx := strings.Index(rest, "__"); idx > 0 {
			return "mcp", rest[:idx]
		}
		return "mcp", rest
	}
	if strings.HasPrefix(lower, "mcp:") {
		rest := trimmed[4:]
		if idx := strings.Index(rest, ":"); idx > 0 {
			return "mcp", rest[:idx]
		}
		return "mcp", rest
	}
	if strings.HasPrefix(lower, "mcp_") && strings.Count(lower, "_") >= 2 {
		parts := strings.SplitN(trimmed, "_", 3)
		if len(parts) == 3 && parts[1] != "" {
			return "mcp", parts[1]
		}
	}

	switch lower {
	case "read", "read_file", "view_file", "view_file_outline", "view_code_item",
		"readfile", "cat", "head", "tail", "list_dir", "ls", "notebookread":
		return "fs_read", ""
	case "write", "write_file", "write_to_file", "edit", "edit_file", "multiedit",
		"replace", "replace_file_content", "multi_replace_file_content",
		"str_replace", "str_replace_editor", "apply_patch", "create_file",
		"delete_file", "patch", "notebookedit":
		return "fs_write", ""
	case "grep", "grep_search", "glob", "find", "find_by_name", "find_files",
		"ripgrep", "rg", "search_files", "list_files":
		return "fs_search", ""
	case "bash", "sh", "zsh", "run_command", "execute_command", "exec",
		"shell", "terminal", "command", "run_shell_command":
		return "shell", ""
	case "http", "fetch", "web_fetch", "webfetch", "read_url_content",
		"curl", "web_search", "websearch", "search_web":
		return "http", ""
	case "call_mcp_tool":
		return "mcp", ""
	}

	if strings.Contains(lower, "mcp") {
		return "mcp", ""
	}
	if strings.Contains(lower, "replace") || strings.Contains(lower, "write") || strings.Contains(lower, "edit") {
		return "fs_write", ""
	}
	if strings.Contains(lower, "read") || strings.Contains(lower, "view_file") {
		return "fs_read", ""
	}
	if strings.Contains(lower, "grep") || strings.Contains(lower, "glob") || strings.Contains(lower, "find") {
		return "fs_search", ""
	}
	if strings.Contains(lower, "bash") || strings.Contains(lower, "shell") || strings.Contains(lower, "run_command") {
		return "shell", ""
	}
	return "other", ""
}

// buildToolCall populates a canonical types.ToolCall from name, callID, seq, and raw JSON arguments.
func buildToolCall(callID string, seq int, name string, rawArgs string) types.ToolCall {
	if strings.TrimSpace(rawArgs) == "" {
		rawArgs = "{}"
	}
	kind, serverName := ClassifyToolKind(name)
	tc := types.ToolCall{
		CallID:            callID,
		Seq:               seq,
		Kind:              kind,
		Name:              name,
		ServerName:        serverName,
		RawArgs:           rawArgs,
		CanonicalArgsHash: CanonicalArgsHash(rawArgs),
		Bytes:             len(rawArgs),
	}

	var argMap map[string]any
	if err := json.Unmarshal([]byte(rawArgs), &argMap); err == nil && len(argMap) > 0 {
		keys := make([]string, 0, len(argMap))
		for k := range argMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		tc.ArgKeys = keys

		if tc.ServerName == "" {
			if sv, ok := stringArg(argMap, "server_name", "serverName", "server"); ok {
				tc.ServerName = sv
			}
		}
		if p, ok := stringArg(argMap, "file_path", "path", "filePath", "target_file", "targetPath", "TargetFile", "AbsolutePath", "DirectoryPath", "SearchPath"); ok {
			tc.TargetPath = p
		}
		if q, ok := stringArg(argMap, "pattern", "query", "Query", "glob", "Pattern", "search_query"); ok {
			tc.QueryPattern = q
		}
		if cmd, ok := stringArg(argMap, "command", "cmd", "CommandLine"); ok {
			tc.Command = cmd
		}
		if u, ok := stringArg(argMap, "url", "uri", "Url", "endpoint"); ok {
			if parsed, err := url.Parse(u); err == nil && parsed.Hostname() != "" {
				tc.DestHost = parsed.Hostname()
			}
		}
		if tc.DestHost == "" {
			if h, ok := stringArg(argMap, "host", "hostname"); ok {
				tc.DestHost = h
			}
		}
	}
	return tc
}

func buildToolResult(callID string, seq int, rawOutput string, isError bool) types.ToolResult {
	tok := 0
	if len(rawOutput) > 0 {
		tok = (len(rawOutput) + 3) / 4
		if tok == 0 {
			tok = 1
		}
	}
	return types.ToolResult{
		CallID:        callID,
		Seq:           seq,
		IsError:       isError,
		RawOutput:     rawOutput,
		OutputBytes:   len(rawOutput),
		OutputTokens:  tok,
		ContentSHA256: ContentSHA256(rawOutput),
	}
}

func stringArg(m map[string]any, keys ...string) (string, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s, true
			}
		}
	}
	return "", false
}

func approxTokens(s string) int {
	if len(s) == 0 {
		return 0
	}
	t := (len(s) + 3) / 4
	if t == 0 {
		return 1
	}
	return t
}

// ParseAnthropicSSE decodes an Anthropic /v1/messages SSE stream or non-SSE JSON response.
func ParseAnthropicSSE(body []byte, statusCode int, latencyMs int64, endpoint string) (*types.Turn, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("anthropic: empty response body")
	}

	turn := &types.Turn{
		Timestamp:  time.Now().UTC(),
		Provider:   "anthropic",
		Endpoint:   endpoint,
		StatusCode: statusCode,
		LatencyMs:  latencyMs,
	}

	if looksLikeJSON(trimmed) && !bytes.Contains(trimmed, []byte("\ndata:")) && !bytes.HasPrefix(trimmed, []byte("event:")) {
		return parseAnthropicJSON(trimmed, turn)
	}

	frames := parseSSEFrames(trimmed)
	if len(frames) == 0 {
		return nil, errors.New("anthropic: no SSE frames or JSON payload found")
	}
	turn.RawSSEFrames = len(frames)

	type blockAcc struct {
		typ       string
		id        string
		name      string
		initInput json.RawMessage
		jsonBuf   strings.Builder
		textBuf   strings.Builder
		thinkBuf  strings.Builder
		sigBuf    strings.Builder
	}

	blocks := make(map[int]*blockAcc)
	var blockOrder []int
	getBlock := func(idx int) *blockAcc {
		if b, ok := blocks[idx]; ok {
			return b
		}
		b := &blockAcc{}
		blocks[idx] = b
		blockOrder = append(blockOrder, idx)
		return b
	}

	var textOut strings.Builder
	var reasonOut strings.Builder
	var errMsg string

	for _, fr := range frames {
		if fr.Data == "" {
			continue
		}
		var ev struct {
			Type    string `json:"type"`
			Index   int    `json:"index"`
			Message *struct {
				ID    string `json:"id"`
				Model string `json:"model"`
				Usage *struct {
					InputTokens              int `json:"input_tokens"`
					OutputTokens             int `json:"output_tokens"`
					CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
					CacheReadInputTokens     int `json:"cache_read_input_tokens"`
				} `json:"usage"`
			} `json:"message"`
			ContentBlock *struct {
				Type     string          `json:"type"`
				ID       string          `json:"id"`
				Name     string          `json:"name"`
				Text     string          `json:"text"`
				Thinking string          `json:"thinking"`
				Input    json.RawMessage `json:"input"`
			} `json:"content_block"`
			Delta *struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				Thinking    string `json:"thinking"`
				PartialJSON string `json:"partial_json"`
				Signature   string `json:"signature"`
			} `json:"delta"`
			Usage *struct {
				InputTokens              int `json:"input_tokens"`
				OutputTokens             int `json:"output_tokens"`
				CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
				CacheReadInputTokens     int `json:"cache_read_input_tokens"`
			} `json:"usage"`
			Error *struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(fr.Data), &ev); err != nil {
			continue
		}

		switch ev.Type {
		case "message_start":
			if ev.Message != nil {
				if ev.Message.ID != "" {
					turn.ID = ev.Message.ID
				}
				if ev.Message.Model != "" {
					turn.Model = ev.Message.Model
				}
				if ev.Message.Usage != nil {
					turn.Usage.InputTokens = ev.Message.Usage.InputTokens
					turn.Usage.OutputTokens = ev.Message.Usage.OutputTokens
					turn.Usage.CacheCreationTokens = ev.Message.Usage.CacheCreationInputTokens
					turn.Usage.CacheReadTokens = ev.Message.Usage.CacheReadInputTokens
				}
			}
		case "content_block_start":
			if ev.ContentBlock != nil {
				b := getBlock(ev.Index)
				b.typ = ev.ContentBlock.Type
				b.id = ev.ContentBlock.ID
				b.name = ev.ContentBlock.Name
				b.initInput = ev.ContentBlock.Input
				if ev.ContentBlock.Text != "" {
					b.textBuf.WriteString(ev.ContentBlock.Text)
				}
				if ev.ContentBlock.Thinking != "" {
					b.thinkBuf.WriteString(ev.ContentBlock.Thinking)
				}
			}
		case "content_block_delta":
			if ev.Delta != nil {
				b := getBlock(ev.Index)
				switch ev.Delta.Type {
				case "text_delta":
					if b.typ == "" {
						b.typ = "text"
					}
					b.textBuf.WriteString(ev.Delta.Text)
				case "thinking_delta":
					if b.typ == "" {
						b.typ = "thinking"
					}
					b.thinkBuf.WriteString(ev.Delta.Thinking)
				case "signature_delta":
					b.sigBuf.WriteString(ev.Delta.Signature)
				case "input_json_delta":
					if b.typ == "" {
						b.typ = "tool_use"
					}
					b.jsonBuf.WriteString(ev.Delta.PartialJSON)
				}
			}
		case "message_delta":
			if ev.Usage != nil {
				if ev.Usage.InputTokens > 0 {
					turn.Usage.InputTokens = ev.Usage.InputTokens
				}
				if ev.Usage.OutputTokens > 0 {
					turn.Usage.OutputTokens = ev.Usage.OutputTokens
				}
				if ev.Usage.CacheCreationInputTokens > 0 {
					turn.Usage.CacheCreationTokens = ev.Usage.CacheCreationInputTokens
				}
				if ev.Usage.CacheReadInputTokens > 0 {
					turn.Usage.CacheReadTokens = ev.Usage.CacheReadInputTokens
				}
			}
		case "error":
			if ev.Error != nil {
				errMsg = ev.Error.Message
			}
		}
	}

	sort.Ints(blockOrder)
	seq := 0
	for _, idx := range blockOrder {
		b := blocks[idx]
		switch b.typ {
		case "text":
			textOut.WriteString(b.textBuf.String())
		case "thinking":
			reasonOut.WriteString(b.thinkBuf.String())
			if b.sigBuf.Len() > 0 {
				turn.ThoughtSignature = b.sigBuf.String()
			}
		case "tool_use":
			rawArgs := b.jsonBuf.String()
			if strings.TrimSpace(rawArgs) == "" && len(bytes.TrimSpace(b.initInput)) > 0 {
				rawArgs = string(bytes.TrimSpace(b.initInput))
			}
			callID := b.id
			if callID == "" {
				callID = fmt.Sprintf("anthropic_call_%d", seq)
			}
			turn.ToolCalls = append(turn.ToolCalls, buildToolCall(callID, seq, b.name, rawArgs))
			seq++
		}
	}

	turn.TextPreview = textOut.String()
	if turn.TextPreview == "" && errMsg != "" {
		turn.TextPreview = errMsg
	}
	turn.ReasoningPreview = reasonOut.String()
	return turn, nil
}

func parseAnthropicJSON(trimmed []byte, turn *types.Turn) (*types.Turn, error) {
	var resp struct {
		Type    string `json:"type"`
		ID      string `json:"id"`
		Model   string `json:"model"`
		Content []struct {
			Type      string          `json:"type"`
			ID        string          `json:"id"`
			Name      string          `json:"name"`
			Text      string          `json:"text"`
			Thinking  string          `json:"thinking"`
			Signature string          `json:"signature"`
			Input     json.RawMessage `json:"input"`
		} `json:"content"`
		Usage *struct {
			InputTokens              int `json:"input_tokens"`
			OutputTokens             int `json:"output_tokens"`
			CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
			CacheReadInputTokens     int `json:"cache_read_input_tokens"`
		} `json:"usage"`
		Error *struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		return nil, fmt.Errorf("anthropic: decode json: %w", err)
	}
	turn.ID = resp.ID
	turn.Model = resp.Model
	if resp.Usage != nil {
		turn.Usage = types.TokenUsage{
			InputTokens:         resp.Usage.InputTokens,
			OutputTokens:        resp.Usage.OutputTokens,
			CacheCreationTokens: resp.Usage.CacheCreationInputTokens,
			CacheReadTokens:     resp.Usage.CacheReadInputTokens,
		}
	}
	var textOut, reasonOut strings.Builder
	seq := 0
	for _, blk := range resp.Content {
		switch blk.Type {
		case "text":
			textOut.WriteString(blk.Text)
		case "thinking":
			reasonOut.WriteString(blk.Thinking)
			if blk.Signature != "" {
				turn.ThoughtSignature = blk.Signature
			}
		case "tool_use":
			callID := blk.ID
			if callID == "" {
				callID = fmt.Sprintf("anthropic_call_%d", seq)
			}
			turn.ToolCalls = append(turn.ToolCalls, buildToolCall(callID, seq, blk.Name, string(blk.Input)))
			seq++
		}
	}
	if resp.Error != nil && textOut.Len() == 0 {
		textOut.WriteString(resp.Error.Message)
	}
	turn.TextPreview = textOut.String()
	turn.ReasoningPreview = reasonOut.String()
	return turn, nil
}

// ParseOpenAIResponsesSSE decodes an OpenAI /v1/responses SSE stream or non-SSE JSON response.
func ParseOpenAIResponsesSSE(body []byte, statusCode int, latencyMs int64, endpoint string) (*types.Turn, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("openai responses: empty response body")
	}

	turn := &types.Turn{
		Timestamp:  time.Now().UTC(),
		Provider:   "openai",
		Endpoint:   endpoint,
		StatusCode: statusCode,
		LatencyMs:  latencyMs,
	}

	if looksLikeJSON(trimmed) && !bytes.Contains(trimmed, []byte("\ndata:")) && !bytes.HasPrefix(trimmed, []byte("event:")) {
		return parseOpenAIResponsesJSON(trimmed, turn)
	}

	frames := parseSSEFrames(trimmed)
	if len(frames) == 0 {
		return nil, errors.New("openai responses: no SSE frames or JSON payload found")
	}
	turn.RawSSEFrames = len(frames)

	type itemAcc struct {
		key     string
		typ     string
		callID  string
		name    string
		argBuf  strings.Builder
		textBuf strings.Builder
	}

	itemsByKey := make(map[string]*itemAcc)
	var itemOrder []string
	getItem := func(key string) *itemAcc {
		if it, ok := itemsByKey[key]; ok {
			return it
		}
		it := &itemAcc{key: key}
		itemsByKey[key] = it
		itemOrder = append(itemOrder, key)
		return it
	}

	var textOut strings.Builder
	var reasonOut strings.Builder

	type respItem struct {
		ID        string `json:"id"`
		Type      string `json:"type"`
		CallID    string `json:"call_id"`
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
		Input     string `json:"input"`
		Content   []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Summary []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"summary"`
	}

	type respObj struct {
		ID     string     `json:"id"`
		Model  string     `json:"model"`
		Output []respItem `json:"output"`
		Usage  *struct {
			InputTokens        int `json:"input_tokens"`
			OutputTokens       int `json:"output_tokens"`
			InputTokensDetails *struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			OutputTokensDetails *struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	}

	for _, fr := range frames {
		if fr.Data == "" {
			continue
		}
		var ev struct {
			Type        string    `json:"type"`
			OutputIndex *int      `json:"output_index"`
			ItemID      string    `json:"item_id"`
			CallID      string    `json:"call_id"`
			Delta       string    `json:"delta"`
			Text        string    `json:"text"`
			Arguments   string    `json:"arguments"`
			Response    *respObj  `json:"response"`
			Item        *respItem `json:"item"`
		}
		if err := json.Unmarshal([]byte(fr.Data), &ev); err != nil {
			continue
		}
		evType := ev.Type
		if evType == "" {
			evType = fr.Event
		}

		itemKey := ev.ItemID
		if itemKey == "" && ev.CallID != "" {
			for _, k := range itemOrder {
				if itemsByKey[k] != nil && itemsByKey[k].callID == ev.CallID {
					itemKey = k
					break
				}
			}
			if itemKey == "" {
				itemKey = ev.CallID
			}
		}
		if itemKey == "" && ev.OutputIndex != nil {
			itemKey = "idx_" + strconv.Itoa(*ev.OutputIndex)
		}

		switch evType {
		case "response.created", "response.in_progress":
			if ev.Response != nil {
				if ev.Response.ID != "" {
					turn.ID = ev.Response.ID
				}
				if ev.Response.Model != "" {
					turn.Model = ev.Response.Model
				}
			}
		case "response.output_item.added", "response.output_item.done":
			if ev.Item != nil {
				k := ev.Item.ID
				if k == "" && ev.Item.CallID != "" {
					k = ev.Item.CallID
				}
				if k == "" && ev.OutputIndex != nil {
					k = "idx_" + strconv.Itoa(*ev.OutputIndex)
				}
				if k == "" {
					k = fmt.Sprintf("item_%d", len(itemOrder))
				}
				it := getItem(k)
				if ev.Item.Type != "" {
					it.typ = ev.Item.Type
				}
				if ev.Item.CallID != "" {
					it.callID = ev.Item.CallID
				} else if it.callID == "" && ev.Item.ID != "" {
					it.callID = ev.Item.ID
				}
				if ev.Item.Name != "" {
					it.name = ev.Item.Name
				}
				if ev.Item.Arguments != "" && it.argBuf.Len() == 0 {
					it.argBuf.WriteString(ev.Item.Arguments)
				} else if ev.Item.Input != "" && it.argBuf.Len() == 0 {
					it.argBuf.WriteString(ev.Item.Input)
				}
				for _, s := range ev.Item.Summary {
					if s.Text != "" {
						reasonOut.WriteString(s.Text)
					}
				}
				if evType == "response.output_item.done" && ev.Item.Type == "message" && textOut.Len() == 0 {
					for _, c := range ev.Item.Content {
						if c.Text != "" {
							textOut.WriteString(c.Text)
						}
					}
				}
			}
		case "response.function_call_arguments.delta":
			if itemKey == "" {
				itemKey = "idx_0"
			}
			it := getItem(itemKey)
			if it.typ == "" {
				it.typ = "function_call"
			}
			it.argBuf.WriteString(ev.Delta)
		case "response.function_call_arguments.done":
			if itemKey == "" {
				itemKey = "idx_0"
			}
			it := getItem(itemKey)
			if it.typ == "" {
				it.typ = "function_call"
			}
			if ev.Arguments != "" && it.argBuf.Len() == 0 {
				it.argBuf.WriteString(ev.Arguments)
			}
		case "response.output_text.delta":
			textOut.WriteString(ev.Delta)
		case "response.output_text.done":
			if textOut.Len() == 0 && ev.Text != "" {
				textOut.WriteString(ev.Text)
			}
		case "response.reasoning_summary_text.delta", "response.reasoning.delta":
			reasonOut.WriteString(ev.Delta)
		case "response.completed", "response.incomplete", "response.failed":
			if ev.Response != nil {
				if ev.Response.ID != "" {
					turn.ID = ev.Response.ID
				}
				if ev.Response.Model != "" {
					turn.Model = ev.Response.Model
				}
				if ev.Response.Usage != nil {
					turn.Usage.InputTokens = ev.Response.Usage.InputTokens
					turn.Usage.OutputTokens = ev.Response.Usage.OutputTokens
					if ev.Response.Usage.InputTokensDetails != nil {
						turn.Usage.CacheReadTokens = ev.Response.Usage.InputTokensDetails.CachedTokens
					}
					if ev.Response.Usage.OutputTokensDetails != nil {
						turn.Usage.ReasoningTokens = ev.Response.Usage.OutputTokensDetails.ReasoningTokens
					}
				}
				// Only backfill output items if streaming deltas/added didn't already capture them.
				if len(itemOrder) == 0 && len(ev.Response.Output) > 0 {
					for idx, out := range ev.Response.Output {
						k := out.ID
						if k == "" {
							k = fmt.Sprintf("completed_%d", idx)
						}
						it := getItem(k)
						it.typ = out.Type
						it.callID = out.CallID
						if it.callID == "" {
							it.callID = out.ID
						}
						it.name = out.Name
						if out.Arguments != "" {
							it.argBuf.WriteString(out.Arguments)
						}
						if textOut.Len() == 0 && out.Type == "message" {
							for _, c := range out.Content {
								textOut.WriteString(c.Text)
							}
						}
						for _, s := range out.Summary {
							reasonOut.WriteString(s.Text)
						}
					}
				}
			}
		}
	}

	seq := 0
	for _, k := range itemOrder {
		it := itemsByKey[k]
		if it.typ == "function_call" || it.typ == "custom_tool_call" || it.name != "" {
			callID := it.callID
			if callID == "" {
				callID = fmt.Sprintf("openai_call_%d", seq)
			}
			turn.ToolCalls = append(turn.ToolCalls, buildToolCall(callID, seq, it.name, it.argBuf.String()))
			seq++
		}
	}

	turn.TextPreview = textOut.String()
	turn.ReasoningPreview = reasonOut.String()
	return turn, nil
}

func parseOpenAIResponsesJSON(trimmed []byte, turn *types.Turn) (*types.Turn, error) {
	var resp struct {
		ID     string `json:"id"`
		Model  string `json:"model"`
		Output []struct {
			ID        string `json:"id"`
			Type      string `json:"type"`
			CallID    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
			Content   []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			Summary []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"summary"`
		} `json:"output"`
		Usage *struct {
			InputTokens        int `json:"input_tokens"`
			OutputTokens       int `json:"output_tokens"`
			InputTokensDetails *struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			OutputTokensDetails *struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		return nil, fmt.Errorf("openai responses: decode json: %w", err)
	}
	turn.ID = resp.ID
	turn.Model = resp.Model
	if resp.Usage != nil {
		turn.Usage.InputTokens = resp.Usage.InputTokens
		turn.Usage.OutputTokens = resp.Usage.OutputTokens
		if resp.Usage.InputTokensDetails != nil {
			turn.Usage.CacheReadTokens = resp.Usage.InputTokensDetails.CachedTokens
		}
		if resp.Usage.OutputTokensDetails != nil {
			turn.Usage.ReasoningTokens = resp.Usage.OutputTokensDetails.ReasoningTokens
		}
	}
	var textOut, reasonOut strings.Builder
	seq := 0
	for _, out := range resp.Output {
		switch out.Type {
		case "message":
			for _, c := range out.Content {
				textOut.WriteString(c.Text)
			}
		case "reasoning":
			for _, s := range out.Summary {
				reasonOut.WriteString(s.Text)
			}
		case "function_call", "custom_tool_call":
			callID := out.CallID
			if callID == "" {
				callID = out.ID
			}
			if callID == "" {
				callID = fmt.Sprintf("openai_call_%d", seq)
			}
			turn.ToolCalls = append(turn.ToolCalls, buildToolCall(callID, seq, out.Name, out.Arguments))
			seq++
		}
	}
	turn.TextPreview = textOut.String()
	turn.ReasoningPreview = reasonOut.String()
	return turn, nil
}

// ParseOpenAIChatSSE decodes an OpenAI /v1/chat/completions SSE stream or JSON response.
func ParseOpenAIChatSSE(body []byte, statusCode int, latencyMs int64, endpoint string) (*types.Turn, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("openai chat: empty response body")
	}

	turn := &types.Turn{
		Timestamp:  time.Now().UTC(),
		Provider:   "openai",
		Endpoint:   endpoint,
		StatusCode: statusCode,
		LatencyMs:  latencyMs,
	}

	if looksLikeJSON(trimmed) && !bytes.Contains(trimmed, []byte("\ndata:")) && !bytes.HasPrefix(trimmed, []byte("event:")) {
		return parseOpenAIChatJSON(trimmed, turn)
	}

	frames := parseSSEFrames(trimmed)
	if len(frames) == 0 {
		return nil, errors.New("openai chat: no SSE frames or JSON payload found")
	}
	turn.RawSSEFrames = len(frames)

	type tcAcc struct {
		id     string
		name   string
		argBuf strings.Builder
	}
	toolCalls := make(map[int]*tcAcc)
	var tcOrder []int
	getTC := func(idx int) *tcAcc {
		if tc, ok := toolCalls[idx]; ok {
			return tc
		}
		tc := &tcAcc{}
		toolCalls[idx] = tc
		tcOrder = append(tcOrder, idx)
		return tc
	}

	var textOut, reasonOut strings.Builder

	for _, fr := range frames {
		if fr.Data == "" {
			continue
		}
		var chunk struct {
			ID      string `json:"id"`
			Model   string `json:"model"`
			Choices []struct {
				Index int `json:"index"`
				Delta struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					Reasoning        string `json:"reasoning"`
					ToolCalls        []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Type     string `json:"type"`
						Function *struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens        int `json:"prompt_tokens"`
				CompletionTokens    int `json:"completion_tokens"`
				PromptTokensDetails *struct {
					CachedTokens int `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
				CompletionTokensDetails *struct {
					ReasoningTokens int `json:"reasoning_tokens"`
				} `json:"completion_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(fr.Data), &chunk); err != nil {
			continue
		}
		if chunk.ID != "" && turn.ID == "" {
			turn.ID = chunk.ID
		}
		if chunk.Model != "" {
			turn.Model = chunk.Model
		}
		for _, ch := range chunk.Choices {
			if ch.Delta.Content != "" {
				textOut.WriteString(ch.Delta.Content)
			}
			if ch.Delta.ReasoningContent != "" {
				reasonOut.WriteString(ch.Delta.ReasoningContent)
			}
			if ch.Delta.Reasoning != "" {
				reasonOut.WriteString(ch.Delta.Reasoning)
			}
			for _, tc := range ch.Delta.ToolCalls {
				acc := getTC(tc.Index)
				if tc.ID != "" {
					acc.id = tc.ID
				}
				if tc.Function != nil {
					if tc.Function.Name != "" {
						acc.name = tc.Function.Name
					}
					if tc.Function.Arguments != "" {
						acc.argBuf.WriteString(tc.Function.Arguments)
					}
				}
			}
		}
		// Trailing chunk often has choices: [] with usage populated.
		if chunk.Usage != nil {
			turn.Usage.InputTokens = chunk.Usage.PromptTokens
			turn.Usage.OutputTokens = chunk.Usage.CompletionTokens
			if chunk.Usage.PromptTokensDetails != nil {
				turn.Usage.CacheReadTokens = chunk.Usage.PromptTokensDetails.CachedTokens
			}
			if chunk.Usage.CompletionTokensDetails != nil {
				turn.Usage.ReasoningTokens = chunk.Usage.CompletionTokensDetails.ReasoningTokens
			}
		}
	}

	sort.Ints(tcOrder)
	for seq, idx := range tcOrder {
		acc := toolCalls[idx]
		callID := acc.id
		if callID == "" {
			callID = fmt.Sprintf("chat_call_%d", seq)
		}
		turn.ToolCalls = append(turn.ToolCalls, buildToolCall(callID, seq, acc.name, acc.argBuf.String()))
	}

	turn.TextPreview = textOut.String()
	turn.ReasoningPreview = reasonOut.String()
	return turn, nil
}

func parseOpenAIChatJSON(trimmed []byte, turn *types.Turn) (*types.Turn, error) {
	var resp struct {
		ID      string `json:"id"`
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
				ToolCalls        []struct {
					ID       string `json:"id"`
					Type     string `json:"type"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens        int `json:"prompt_tokens"`
			CompletionTokens    int `json:"completion_tokens"`
			PromptTokensDetails *struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
			CompletionTokensDetails *struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"completion_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		return nil, fmt.Errorf("openai chat: decode json: %w", err)
	}
	turn.ID = resp.ID
	turn.Model = resp.Model
	if resp.Usage != nil {
		turn.Usage.InputTokens = resp.Usage.PromptTokens
		turn.Usage.OutputTokens = resp.Usage.CompletionTokens
		if resp.Usage.PromptTokensDetails != nil {
			turn.Usage.CacheReadTokens = resp.Usage.PromptTokensDetails.CachedTokens
		}
		if resp.Usage.CompletionTokensDetails != nil {
			turn.Usage.ReasoningTokens = resp.Usage.CompletionTokensDetails.ReasoningTokens
		}
	}
	if len(resp.Choices) > 0 {
		msg := resp.Choices[0].Message
		turn.TextPreview = msg.Content
		turn.ReasoningPreview = msg.ReasoningContent
		for seq, tc := range msg.ToolCalls {
			callID := tc.ID
			if callID == "" {
				callID = fmt.Sprintf("chat_call_%d", seq)
			}
			turn.ToolCalls = append(turn.ToolCalls, buildToolCall(callID, seq, tc.Function.Name, tc.Function.Arguments))
		}
	}
	return turn, nil
}

type geminiPayload struct {
	ResponseID   string `json:"responseId"`
	ModelVersion string `json:"modelVersion"`
	Candidates   []struct {
		Content *struct {
			Role  string `json:"role"`
			Parts []struct {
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
		} `json:"content"`
	} `json:"candidates"`
	UsageMetadata *struct {
		PromptTokenCount        int `json:"promptTokenCount"`
		CandidatesTokenCount    int `json:"candidatesTokenCount"`
		CachedContentTokenCount int `json:"cachedContentTokenCount"`
		ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
	} `json:"usageMetadata"`
}

// ParseGeminiStream decodes Gemini streamGenerateContent (?alt=sse or JSON array)
// and generateContent JSON object responses, preserving opaque thoughtSignature.
func ParseGeminiStream(body []byte, statusCode int, latencyMs int64, endpoint string) (*types.Turn, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("gemini: empty response body")
	}

	turn := &types.Turn{
		Timestamp:  time.Now().UTC(),
		Provider:   "gemini",
		Endpoint:   endpoint,
		StatusCode: statusCode,
		LatencyMs:  latencyMs,
	}

	var payloads []geminiPayload

	if looksLikeJSON(trimmed) && !bytes.Contains(trimmed, []byte("\ndata:")) && !bytes.HasPrefix(trimmed, []byte("event:")) {
		if trimmed[0] == '[' {
			if err := json.Unmarshal(trimmed, &payloads); err != nil {
				return nil, fmt.Errorf("gemini: decode json array: %w", err)
			}
		} else {
			var single geminiPayload
			if err := json.Unmarshal(trimmed, &single); err != nil {
				return nil, fmt.Errorf("gemini: decode json object: %w", err)
			}
			payloads = []geminiPayload{single}
		}
	} else {
		frames := parseSSEFrames(trimmed)
		if len(frames) == 0 {
			return nil, errors.New("gemini: no SSE frames or JSON payload found")
		}
		turn.RawSSEFrames = len(frames)
		for _, fr := range frames {
			if fr.Data == "" {
				continue
			}
			var p geminiPayload
			if err := json.Unmarshal([]byte(fr.Data), &p); err != nil {
				continue
			}
			payloads = append(payloads, p)
		}
		if len(payloads) == 0 {
			return nil, errors.New("gemini: no valid JSON payloads in SSE frames")
		}
	}

	var textOut, reasonOut strings.Builder
	callSeq := 0
	resSeq := 0

	for _, p := range payloads {
		if p.ResponseID != "" && turn.ID == "" {
			turn.ID = p.ResponseID
		}
		if p.ModelVersion != "" {
			turn.Model = p.ModelVersion
		}
		for _, cand := range p.Candidates {
			if cand.Content == nil {
				continue
			}
			for _, part := range cand.Content.Parts {
				if part.ThoughtSignature != "" {
					// Preserve opaque thoughtSignature verbatim.
					turn.ThoughtSignature = part.ThoughtSignature
				}
				if part.Text != "" {
					if part.Thought {
						reasonOut.WriteString(part.Text)
					} else {
						textOut.WriteString(part.Text)
					}
				}
				if part.FunctionCall != nil {
					callID := part.FunctionCall.ID
					if callID == "" {
						callID = fmt.Sprintf("gemini_call_%d", callSeq)
					}
					turn.ToolCalls = append(turn.ToolCalls, buildToolCall(callID, callSeq, part.FunctionCall.Name, string(part.FunctionCall.Args)))
					callSeq++
				}
				if part.FunctionResponse != nil {
					callID := part.FunctionResponse.ID
					if callID == "" {
						callID = fmt.Sprintf("gemini_call_%d", resSeq)
					}
					turn.ToolResults = append(turn.ToolResults, buildToolResult(callID, resSeq, string(part.FunctionResponse.Response), false))
					resSeq++
				}
			}
		}
		if p.UsageMetadata != nil {
			if p.UsageMetadata.PromptTokenCount > 0 {
				turn.Usage.InputTokens = p.UsageMetadata.PromptTokenCount
			}
			if p.UsageMetadata.CandidatesTokenCount > 0 {
				turn.Usage.OutputTokens = p.UsageMetadata.CandidatesTokenCount
			}
			if p.UsageMetadata.CachedContentTokenCount > 0 {
				turn.Usage.CacheReadTokens = p.UsageMetadata.CachedContentTokenCount
			}
			if p.UsageMetadata.ThoughtsTokenCount > 0 {
				turn.Usage.ReasoningTokens = p.UsageMetadata.ThoughtsTokenCount
			}
		}
	}

	turn.TextPreview = textOut.String()
	turn.ReasoningPreview = reasonOut.String()
	return turn, nil
}
