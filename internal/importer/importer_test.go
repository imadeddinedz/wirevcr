package importer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSEDecodersAllProvidersAndThoughtSignature(t *testing.T) {
	anthropicSSE := strings.Join([]string{
		"event: message_start",
		`data: {"type":"message_start","message":{"id":"msg_1","model":"claude-sonnet-4-6","usage":{"input_tokens":400,"cache_creation_input_tokens":100,"cache_read_input_tokens":300}}}`,
		"",
		"event: content_block_start",
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_1","name":"Read"}}`,
		"",
		"event: content_block_delta",
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"path\":\"go.mod\"}"}}`,
		"",
		"event: message_delta",
		`data: {"type":"message_delta","usage":{"output_tokens":55}}`,
	}, "\n") // intentionally no trailing newline to test EOF frame resilience!

	turnA, err := ParseAnthropicSSE([]byte(anthropicSSE), 200, 310, "/v1/messages")
	if err != nil {
		t.Fatalf("ParseAnthropicSSE: %v", err)
	}
	if turnA.Model != "claude-sonnet-4-6" || turnA.Usage.CacheReadTokens != 300 || len(turnA.ToolCalls) != 1 || turnA.ToolCalls[0].TargetPath != "go.mod" {
		t.Fatalf("unexpected Anthropic turn: %+v", turnA)
	}

	openaiRespSSE := strings.Join([]string{
		`data: {"type":"response.output_item.added","item":{"type":"function_call","call_id":"fc_1","name":"Bash"}}`,
		`data: {"type":"response.function_call_arguments.delta","call_id":"fc_1","delta":"{\"command\":\"go test\"}"}`,
		`data: {"type":"response.completed","response":{"id":"resp_1","model":"gpt-5-codex","output":[],"usage":{"input_tokens":900,"output_tokens":75}}}`,
		`data: [DONE]`,
	}, "\n\n")
	turnO, err := ParseOpenAIResponsesSSE([]byte(openaiRespSSE), 200, 210, "/v1/responses")
	if err != nil {
		t.Fatalf("ParseOpenAIResponsesSSE: %v", err)
	}
	if turnO.Usage.InputTokens != 900 || len(turnO.ToolCalls) != 1 || turnO.ToolCalls[0].Command != "go test" {
		t.Fatalf("unexpected OpenAI Responses turn: %+v", turnO)
	}

	chatSSE := strings.Join([]string{
		`data: {"id":"ch_1","model":"gpt-4o","choices":[{"index":0,"delta":{"content":"hello "}}]}`,
		`data: {"id":"ch_1","model":"gpt-4o","choices":[],"usage":{"prompt_tokens":120,"completion_tokens":20}}`,
		`data: [DONE]`,
	}, "\n\n")
	turnC, err := ParseOpenAIChatSSE([]byte(chatSSE), 200, 90, "/v1/chat/completions")
	if err != nil || turnC.Usage.InputTokens != 120 {
		t.Fatalf("ParseOpenAIChatSSE: err=%v turn=%+v", err, turnC)
	}

	geminiJSON := `{"modelVersion":"gemini-3-pro","candidates":[{"content":{"parts":[{"functionCall":{"name":"get_window_state","args":{"pid":12}},"thoughtSignature":"SIG_OPAQUE_XYZ"}]}}],"usageMetadata":{"promptTokenCount":500,"candidatesTokenCount":40,"cachedContentTokenCount":250}}`
	turnG, err := ParseGeminiStream([]byte(geminiJSON), 200, 140, "/v1beta/models/gemini:streamGenerateContent")
	if err != nil || turnG.ThoughtSignature != "SIG_OPAQUE_XYZ" || len(turnG.ToolCalls) != 1 {
		t.Fatalf("ParseGeminiStream: err=%v turn=%+v", err, turnG)
	}

	cuaJSON := `{"id":"int_1","model":"gemini-4-argon","steps":[{"type":"function_call","id":"c1","name":"get_window_state","arguments":{"window_id":99}}],"usage":{"input_tokens":220,"output_tokens":33}}`
	turnCUA, err := ParseGeminiInteractions([]byte(cuaJSON), 200, 80, "/v1beta/interactions")
	if err != nil || len(turnCUA.ToolCalls) != 1 || turnCUA.ToolCalls[0].ServerName != "cua-driver" {
		t.Fatalf("ParseGeminiInteractions: err=%v turn=%+v", err, turnCUA)
	}
}

func TestAutoDetectAndDiscoveryAllFiveHarnesses(t *testing.T) {
	claudeJSONL := `{"type":"assistant","timestamp":"2026-12-05T01:00:00Z","message":{"id":"m1","model":"claude-sonnet-4-6","usage":{"input_tokens":300,"output_tokens":50},"content":[{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"main.go"}}]}}` + "\n" +
		`{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","content":"package main"}]}}`
	cClaude, err := AutoDetectAndImport([]byte(claudeJSONL), "session.jsonl")
	if err != nil || cClaude.Harness != "claude" || len(cClaude.Turns) != 1 || len(cClaude.Turns[0].ToolCalls) != 1 {
		t.Fatalf("Claude AutoDetect failed: err=%v cass=%+v", err, cClaude)
	}

	codexJSONL := `{"type":"session_meta","payload":{"id":"cdx-1","cwd":"/repo"}}` + "\n" +
		`{"type":"response_item","payload":{"type":"function_call","call_id":"fc1","name":"shell","arguments":"{\"command\":\"ls\"}"}}` + "\n" +
		`{"type":"response_item","payload":{"type":"function_call_output","call_id":"fc1","output":"go.mod"}}`
	cCodex, err := AutoDetectAndImport([]byte(codexJSONL), "codex-rollout.jsonl")
	if err != nil || cCodex.Harness != "codex" || len(cCodex.Turns) == 0 {
		t.Fatalf("Codex AutoDetect failed: err=%v cass=%+v", err, cCodex)
	}

	geminiCLI := `{"sessionId":"gem-1","projectHash":"abc","messages":[{"type":"gemini","model":"gemini-2.5-pro","tokens":{"input":150,"output":30},"toolCalls":[{"id":"g1","name":"read_file","args":{"path":"app.ts"},"result":"ok"}]}]}`
	cGem, err := AutoDetectAndImport([]byte(geminiCLI), "chats/session-1.json")
	if err != nil || cGem.Harness != "gemini" || len(cGem.Turns) != 1 {
		t.Fatalf("Gemini CLI AutoDetect failed: err=%v cass=%+v", err, cGem)
	}

	agJSONL := `{"step":0,"role":"model","calls":[{"id":"a1","name":"run_command","args":{"CommandLine":"go test ./..."}}],"results":[{"callId":"a1","output":"ok"}]}`
	cAG, err := AutoDetectAndImport([]byte(agJSONL), ".system_generated/logs/transcript.jsonl")
	if err != nil || len(cAG.Turns) == 0 {
		t.Fatalf("Antigravity AutoDetect failed: err=%v cass=%+v", err, cAG)
	}

	// Test fake home directory session discovery cleanly
	home := t.TempDir()
	claudeDir := filepath.Join(home, ".claude", "projects", "demo")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "s1.jsonl"), []byte(claudeJSONL), 0o644); err != nil {
		t.Fatal(err)
	}
	found := discoverSessionsInHome(home)
	if len(found) != 1 || found[0].Harness != "claude" {
		t.Fatalf("expected 1 discovered claude session, got %+v", found)
	}
}
