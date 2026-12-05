package importer

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

// ParseGeminiInteractions decodes Google AI Studio Interactions API JSON or SSE
// streams used by Gemini Computer Use (CUA) + Cua Driver MCP workflows.
func ParseGeminiInteractions(body []byte, statusCode int, latencyMs int64, endpoint string) (*types.Turn, error) {
	turn := &types.Turn{
		Timestamp:  time.Now().UTC(),
		Provider:   "gemini",
		Endpoint:   endpoint,
		LatencyMs:  latencyMs,
		StatusCode: statusCode,
	}

	var payload struct {
		ID         string `json:"id"`
		Model      string `json:"model"`
		OutputText string `json:"output_text"`
		Outputs    []struct {
			Type             string `json:"type"`
			Text             string `json:"text"`
			ThoughtSignature string `json:"thought_signature"`
			Name             string `json:"name"`
			CallID           string `json:"call_id"`
			ID               string `json:"id"`
			Arguments        any    `json:"arguments"`
		} `json:"outputs"`
		Steps []struct {
			Type      string `json:"type"`
			Name      string `json:"name"`
			ID        string `json:"id"`
			Arguments any    `json:"arguments"`
			Text      string `json:"text"`
		} `json:"steps"`
		Usage *struct {
			InputTokens     int `json:"input_tokens"`
			OutputTokens    int `json:"output_tokens"`
			TotalTokens     int `json:"total_tokens"`
			CachedTokens    int `json:"cached_tokens"`
			ThoughtTokens   int `json:"thought_tokens"`
		} `json:"usage"`
	}

	raw := body
	if !looksLikeJSON(body) {
		frames := parseSSEFrames(body)
		turn.RawSSEFrames = len(frames)
		for i := len(frames) - 1; i >= 0; i-- {
			if json.Unmarshal([]byte(frames[i].Data), &payload) == nil && (len(payload.Steps) > 0 || len(payload.Outputs) > 0 || payload.OutputText != "") {
				break
			}
		}
	} else {
		_ = json.Unmarshal(raw, &payload)
	}

	if payload.ID != "" {
		turn.ID = payload.ID
	}
	if payload.Model != "" {
		turn.Model = payload.Model
	}
	var textParts []string
	if payload.OutputText != "" {
		textParts = append(textParts, payload.OutputText)
	}

	seq := 0
	for _, s := range payload.Steps {
		if s.Type == "text" && s.Text != "" {
			textParts = append(textParts, s.Text)
		}
		if s.Type == "function_call" && s.Name != "" {
			argBytes, _ := json.Marshal(s.Arguments)
			tc := buildToolCall(s.ID, seq, s.Name, string(argBytes))
			if isCUATool(s.Name) {
				tc.Kind = "mcp"
				if tc.ServerName == "" {
					tc.ServerName = "cua-driver"
				}
			}
			turn.ToolCalls = append(turn.ToolCalls, tc)
			seq++
		}
	}
	for _, o := range payload.Outputs {
		if o.ThoughtSignature != "" {
			turn.ThoughtSignature = o.ThoughtSignature
		}
		if o.Text != "" {
			textParts = append(textParts, o.Text)
		}
		if o.Type == "function_call" && o.Name != "" {
			argBytes, _ := json.Marshal(o.Arguments)
			cid := o.CallID
			if cid == "" {
				cid = o.ID
			}
			tc := buildToolCall(cid, seq, o.Name, string(argBytes))
			if isCUATool(o.Name) {
				tc.Kind = "mcp"
				if tc.ServerName == "" {
					tc.ServerName = "cua-driver"
				}
			}
			turn.ToolCalls = append(turn.ToolCalls, tc)
			seq++
		}
	}

	turn.TextPreview = strings.Join(textParts, "\n")
	if payload.Usage != nil {
		turn.Usage.InputTokens = payload.Usage.InputTokens
		turn.Usage.OutputTokens = payload.Usage.OutputTokens
		turn.Usage.CacheReadTokens = payload.Usage.CachedTokens
		turn.Usage.ReasoningTokens = payload.Usage.ThoughtTokens
	}
	return turn, nil
}

func isCUATool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "list_apps", "list_windows", "get_window_state", "click", "type_text",
		"set_value", "press_key", "hotkey", "scroll", "invoke_menu",
		"verify_state", "run_steps", "run_script":
		return true
	default:
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "cua_")
	}
}
