// Package cassette implements the canonical WireVCR .vcr JSONL/JSON codec,
// deterministic JSON AST canonicalization, summary finalization, and
// secret-scrubbed cassette exporting.
package cassette

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

type jsonlEnvelope struct {
	Kind string `json:"kind"`
}

type jsonlHeader struct {
	Kind      string                `json:"kind"`
	Version   string                `json:"version"`
	ID        string                `json:"id"`
	CreatedAt time.Time             `json:"createdAt"`
	Harness   string                `json:"harness"`
	Model     string                `json:"model,omitempty"`
	Provider  string                `json:"provider,omitempty"`
	Workspace string                `json:"workspace,omitempty"`
	GitCommit string                `json:"gitCommit,omitempty"`
	Label     string                `json:"label,omitempty"`
	Tags      map[string]string     `json:"tags,omitempty"`
	Sanitized bool                  `json:"sanitized,omitempty"`
	Summary   types.CassetteSummary `json:"summary"`
	Header    *types.Cassette       `json:"header,omitempty"`
}

type jsonlTurn struct {
	Kind string      `json:"kind"`
	Turn *types.Turn `json:"turn,omitempty"`
}

type jsonlMCP struct {
	Kind  string          `json:"kind"`
	MCP   *types.MCPEvent `json:"mcp,omitempty"`
	Event *types.MCPEvent `json:"event,omitempty"`
}

type jsonlBlob struct {
	Kind    string `json:"kind"`
	SHA256  string `json:"sha256"`
	Content string `json:"content"`
	Data    string `json:"data,omitempty"`
}

type jsonlVFS struct {
	Kind  string           `json:"kind"`
	Entry *types.FileEntry `json:"entry,omitempty"`
}

// ParseJSONL reads a WireVCR cassette from a JSONL envelope stream or a single JSON document.
func ParseJSONL(r io.Reader) (*types.Cassette, error) {
	if r == nil {
		return nil, errors.New("cassette: nil reader")
	}

	br := bufio.NewReaderSize(r, 64*1024)
	var firstLine string
	for {
		line, err := readLine(br)
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("cassette: read stream: %w", err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			firstLine = trimmed
			if err == io.EOF {
				return parseFirstOrSingle(firstLine, nil)
			}
			break
		}
		if err == io.EOF {
			return nil, errors.New("cassette: empty input")
		}
	}

	var env jsonlEnvelope
	if json.Unmarshal([]byte(firstLine), &env) != nil || env.Kind == "" {
		// Fall back to reading the remainder as a single JSON Cassette document.
		rest, err := io.ReadAll(br)
		if err != nil {
			return nil, fmt.Errorf("cassette: read json document: %w", err)
		}
		full := firstLine + "\n" + string(rest)
		return parseSingleJSON([]byte(full))
	}

	c := &types.Cassette{
		Version: types.CassetteVersion,
	}
	if err := applyJSONLLine(c, []byte(firstLine)); err != nil {
		return nil, err
	}

	for {
		line, err := readLine(br)
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("cassette: read line: %w", err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			if lineErr := applyJSONLLine(c, []byte(trimmed)); lineErr != nil {
				return nil, lineErr
			}
		}
		if err == io.EOF {
			break
		}
	}

	return c, nil
}

func parseFirstOrSingle(firstLine string, _ []byte) (*types.Cassette, error) {
	var env jsonlEnvelope
	if json.Unmarshal([]byte(firstLine), &env) == nil && env.Kind != "" {
		c := &types.Cassette{Version: types.CassetteVersion}
		if err := applyJSONLLine(c, []byte(firstLine)); err != nil {
			return nil, err
		}
		return c, nil
	}
	return parseSingleJSON([]byte(firstLine))
}

func parseSingleJSON(data []byte) (*types.Cassette, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("cassette: empty input")
	}
	var c types.Cassette
	if err := json.Unmarshal(trimmed, &c); err != nil {
		return nil, fmt.Errorf("cassette: decode json: %w", err)
	}
	if c.Version == "" && c.ID == "" && c.Harness == "" && len(c.Turns) == 0 && len(c.MCPEvents) == 0 && len(c.VFSSnapshot) == 0 {
		return nil, errors.New("cassette: unrecognized json document")
	}
	if c.Version == "" {
		c.Version = types.CassetteVersion
	}
	return &c, nil
}

func readLine(br *bufio.Reader) (string, error) {
	var buf strings.Builder
	for {
		chunk, isPrefix, err := br.ReadLine()
		if len(chunk) > 0 {
			buf.Write(chunk)
		}
		if !isPrefix {
			return buf.String(), err
		}
		if err != nil {
			return buf.String(), err
		}
	}
}

func applyJSONLLine(c *types.Cassette, raw []byte) error {
	var env jsonlEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("cassette: invalid jsonl line: %w", err)
	}

	switch env.Kind {
	case "header":
		var hdr jsonlHeader
		if err := json.Unmarshal(raw, &hdr); err != nil {
			return fmt.Errorf("cassette: decode header: %w", err)
		}
		if hdr.Header != nil {
			*c = *hdr.Header
		} else {
			if hdr.Version != "" {
				c.Version = hdr.Version
			}
			c.ID = hdr.ID
			c.CreatedAt = hdr.CreatedAt
			c.Harness = hdr.Harness
			c.Model = hdr.Model
			c.Provider = hdr.Provider
			c.Workspace = hdr.Workspace
			c.GitCommit = hdr.GitCommit
			c.Label = hdr.Label
			c.Tags = hdr.Tags
			c.Sanitized = hdr.Sanitized
			c.Summary = hdr.Summary
		}
		if c.Version == "" {
			c.Version = types.CassetteVersion
		}
	case "turn":
		var tl jsonlTurn
		if err := json.Unmarshal(raw, &tl); err != nil {
			return fmt.Errorf("cassette: decode turn: %w", err)
		}
		if tl.Turn != nil {
			c.Turns = append(c.Turns, *tl.Turn)
		} else {
			var t types.Turn
			if err := json.Unmarshal(raw, &t); err != nil {
				return fmt.Errorf("cassette: decode flat turn: %w", err)
			}
			c.Turns = append(c.Turns, t)
		}
	case "mcp":
		var ml jsonlMCP
		if err := json.Unmarshal(raw, &ml); err != nil {
			return fmt.Errorf("cassette: decode mcp event: %w", err)
		}
		switch {
		case ml.MCP != nil:
			c.MCPEvents = append(c.MCPEvents, *ml.MCP)
		case ml.Event != nil:
			c.MCPEvents = append(c.MCPEvents, *ml.Event)
		default:
			var ev types.MCPEvent
			if err := json.Unmarshal(raw, &ev); err != nil {
				return fmt.Errorf("cassette: decode flat mcp event: %w", err)
			}
			c.MCPEvents = append(c.MCPEvents, ev)
		}
	case "blob":
		var bl jsonlBlob
		if err := json.Unmarshal(raw, &bl); err != nil {
			return fmt.Errorf("cassette: decode blob: %w", err)
		}
		if c.VFSBlobs == nil {
			c.VFSBlobs = make(map[string]string)
		}
		content := bl.Content
		if content == "" && bl.Data != "" {
			content = bl.Data
		}
		if bl.SHA256 != "" {
			c.VFSBlobs[bl.SHA256] = content
		}
	case "vfs", "vfs_snapshot":
		var vl jsonlVFS
		if err := json.Unmarshal(raw, &vl); err != nil {
			return fmt.Errorf("cassette: decode vfs entry: %w", err)
		}
		if vl.Entry != nil {
			c.VFSSnapshot = append(c.VFSSnapshot, *vl.Entry)
		} else {
			var fe types.FileEntry
			if err := json.Unmarshal(raw, &fe); err != nil {
				return fmt.Errorf("cassette: decode flat vfs entry: %w", err)
			}
			c.VFSSnapshot = append(c.VFSSnapshot, fe)
		}
	default:
		return fmt.Errorf("cassette: unknown jsonl kind %q", env.Kind)
	}
	return nil
}

// WriteJSONL writes a Cassette as deterministic JSONL envelope lines.
func WriteJSONL(w io.Writer, c *types.Cassette) error {
	if w == nil {
		return errors.New("cassette: nil writer")
	}
	if c == nil {
		return errors.New("cassette: nil cassette")
	}

	version := c.Version
	if version == "" {
		version = types.CassetteVersion
	}

	hdr := jsonlHeader{
		Kind:      "header",
		Version:   version,
		ID:        c.ID,
		CreatedAt: c.CreatedAt,
		Harness:   c.Harness,
		Model:     c.Model,
		Provider:  c.Provider,
		Workspace: c.Workspace,
		GitCommit: c.GitCommit,
		Label:     c.Label,
		Tags:      c.Tags,
		Sanitized: c.Sanitized,
		Summary:   c.Summary,
	}
	if err := writeJSONLLine(w, hdr); err != nil {
		return err
	}

	for i := range c.Turns {
		t := c.Turns[i]
		if err := writeJSONLLine(w, jsonlTurn{Kind: "turn", Turn: &t}); err != nil {
			return err
		}
	}

	for i := range c.MCPEvents {
		ev := c.MCPEvents[i]
		if err := writeJSONLLine(w, jsonlMCP{Kind: "mcp", MCP: &ev}); err != nil {
			return err
		}
	}

	if len(c.VFSBlobs) > 0 {
		keys := make([]string, 0, len(c.VFSBlobs))
		for k := range c.VFSBlobs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := writeJSONLLine(w, jsonlBlob{
				Kind:    "blob",
				SHA256:  k,
				Content: c.VFSBlobs[k],
			}); err != nil {
				return err
			}
		}
	}

	for i := range c.VFSSnapshot {
		entry := c.VFSSnapshot[i]
		if err := writeJSONLLine(w, jsonlVFS{Kind: "vfs", Entry: &entry}); err != nil {
			return err
		}
	}

	return nil
}

func writeJSONLLine(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("cassette: encode jsonl line: %w", err)
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// UnmarshalCassette parses either a single JSON Cassette document or a JSONL stream transparently.
func UnmarshalCassette(data []byte) (*types.Cassette, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("cassette: empty input")
	}
	return ParseJSONL(bytes.NewReader(trimmed))
}

// MarshalCassette serializes a Cassette to deterministic JSONL bytes.
func MarshalCassette(c *types.Cassette) ([]byte, error) {
	var buf bytes.Buffer
	if err := WriteJSONL(&buf, c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalizeJSON recursively sorts JSON object keys deterministically and computes SHA-256.
// Non-JSON raw strings fall back cleanly to hashing the raw string verbatim.
func CanonicalizeJSON(raw string) (canonical string, sha256Hex string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw, sumSHA256(raw)
	}

	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return raw, sumSHA256(raw)
	}
	// Ensure there are no trailing tokens after the JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return raw, sumSHA256(raw)
	}

	var buf strings.Builder
	writeCanonicalValue(&buf, val)
	canonical = buf.String()
	return canonical, sumSHA256(canonical)
}

func writeCanonicalValue(buf *strings.Builder, val any) {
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
		buf.WriteString(normalizeJSONNumber(v.String()))
	case string:
		writeJSONString(buf, v)
	case []any:
		buf.WriteByte('[')
		for i, elem := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalValue(buf, elem)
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
			writeJSONString(buf, k)
			buf.WriteByte(':')
			writeCanonicalValue(buf, v[k])
		}
		buf.WriteByte('}')
	default:
		b, _ := json.Marshal(v)
		buf.Write(b)
	}
}

func writeJSONString(buf *strings.Builder, s string) {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	// json.Encoder.Encode appends a trailing '\n'
	out := strings.TrimSuffix(tmp.String(), "\n")
	buf.WriteString(out)
}

func normalizeJSONNumber(raw string) string {
	if !strings.ContainsAny(raw, ".eE") {
		return raw
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return raw
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

func sumSHA256(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// FinalizeSummary recomputes aggregate summary metrics on c from its turns and MCP events.
func FinalizeSummary(c *types.Cassette) {
	if c == nil {
		return
	}
	var s types.CassetteSummary
	s.TurnCount = len(c.Turns)
	s.MCPEventCount = len(c.MCPEvents)

	for i := range c.Turns {
		t := &c.Turns[i]
		s.ToolCallCount += len(t.ToolCalls)
		s.InputTokens += t.Usage.InputTokens
		s.OutputTokens += t.Usage.OutputTokens
		s.CacheCreationTokens += t.Usage.CacheCreationTokens
		s.CacheReadTokens += t.Usage.CacheReadTokens
		s.ReasoningTokens += t.Usage.ReasoningTokens
		s.EstimatedCostUSD += t.Usage.EstimatedCostUSD
		s.TotalLatencyMs += t.LatencyMs

		if t.CacheStatus == "bust" || t.CacheBustReason != "" {
			s.CacheBustCount++
		}
		if t.StatusCode >= 400 {
			s.ErrorCount++
		}
		for j := range t.ToolResults {
			tr := &t.ToolResults[j]
			if tr.IsError || tr.ExitCode != 0 {
				s.ErrorCount++
			}
		}
	}

	c.Summary = s
}
