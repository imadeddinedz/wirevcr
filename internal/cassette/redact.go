package cassette

import (
	"regexp"
	"sort"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

type secretRule struct {
	re          *regexp.Regexp
	replacement string
}

var builtinSecretRules = []secretRule{
	{
		re:          regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		replacement: `[REDACTED:PRIVATE_KEY]`,
	},
	{
		re:          regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{16,}`),
		replacement: `[REDACTED:ANTHROPIC_KEY]`,
	},
	{
		re:          regexp.MustCompile(`sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`),
		replacement: `[REDACTED:OPENAI_KEY]`,
	},
	{
		re:          regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),
		replacement: `[REDACTED:GOOGLE_API_KEY]`,
	},
	{
		re:          regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`),
		replacement: `[REDACTED:GITHUB_TOKEN]`,
	},
	{
		re:          regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`),
		replacement: `[REDACTED:AWS_KEY]`,
	},
	{
		re:          regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`),
		replacement: `[REDACTED:SLACK_TOKEN]`,
	},
	{
		re:          regexp.MustCompile(`(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}`),
		replacement: `[REDACTED:STRIPE_KEY]`,
	},
	{
		re:          regexp.MustCompile(`npm_[A-Za-z0-9]{20,}`),
		replacement: `[REDACTED:NPM_TOKEN]`,
	},
	{
		re:          regexp.MustCompile(`pypi-[A-Za-z0-9_-]{20,}`),
		replacement: `[REDACTED:PYPI_TOKEN]`,
	},
	{
		re:          regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
		replacement: `[REDACTED:JWT]`,
	},
	{
		re:          regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)`),
		replacement: `${1}[REDACTED:PASSWORD]${3}`,
	},
	{
		re:          regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?(?:Bearer|Basic|Token)\s+)([^\s"',;\}\]]+)`),
		replacement: `${1}[REDACTED:AUTH_HEADER]`,
	},
	{
		re:          regexp.MustCompile(`(?i)(bearer\s+)([A-Za-z0-9._~+/-]{16,}=*)`),
		replacement: `${1}[REDACTED:BEARER_TOKEN]`,
	},
	{
		re:          regexp.MustCompile(`(?i)((?:x-api-key|api[-_]?key|access[-_]?token|refresh[-_]?token|client[-_]?secret|secret[-_]?key|aws[-_]?secret[-_]?access[-_]?key|private[-_]?key|password|passwd|auth[-_]?token)["']?\s*[:=]\s*["']?)([^\s"',;\}\]]{8,})`),
		replacement: `${1}[REDACTED:CREDENTIAL]`,
	},
}

// ExportSanitized deep-clones c and deterministically scrubs credentials, tokens,
// private keys, and extraSecrets across turns, tool calls/results, MCP payloads,
// tags, and VFS blobs, marking Sanitized = true.
func ExportSanitized(c *types.Cassette, extraSecrets []string) *types.Cassette {
	if c == nil {
		return nil
	}

	secrets := normalizeSecrets(extraSecrets)
	scrub := func(s string) string {
		return scrubString(s, secrets)
	}

	out := cloneCassette(c)
	out.Sanitized = true
	out.Workspace = scrub(out.Workspace)
	out.Label = scrub(out.Label)

	for k, v := range out.Tags {
		out.Tags[k] = scrub(v)
	}

	for i := range out.Turns {
		t := &out.Turns[i]
		t.Endpoint = scrub(t.Endpoint)
		t.TextPreview = scrub(t.TextPreview)
		t.ReasoningPreview = scrub(t.ReasoningPreview)

		for j := range t.ToolCalls {
			tc := &t.ToolCalls[j]
			origArgs := tc.RawArgs
			tc.RawArgs = scrub(tc.RawArgs)
			tc.Command = scrub(tc.Command)
			tc.TargetPath = scrub(tc.TargetPath)
			tc.QueryPattern = scrub(tc.QueryPattern)
			if tc.RawArgs != origArgs {
				tc.Bytes = len(tc.RawArgs)
				_, tc.CanonicalArgsHash = CanonicalizeJSON(tc.RawArgs)
			}
		}

		for j := range t.ToolResults {
			tr := &t.ToolResults[j]
			origOut := tr.RawOutput
			tr.RawOutput = scrub(tr.RawOutput)
			if tr.RawOutput != origOut {
				tr.OutputBytes = len(tr.RawOutput)
				tr.ContentSHA256 = sumSHA256(tr.RawOutput)
			}
		}
	}

	for i := range out.MCPEvents {
		ev := &out.MCPEvents[i]
		origPayload := ev.Payload
		ev.Payload = scrub(ev.Payload)
		if ev.Payload != origPayload {
			ev.PayloadBytes = len(ev.Payload)
		}
	}

	if len(out.VFSBlobs) > 0 {
		keys := make([]string, 0, len(out.VFSBlobs))
		for k := range out.VFSBlobs {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		rekeyed := make(map[string]string, len(out.VFSBlobs))
		shaRemap := make(map[string]string)
		for _, oldSHA := range keys {
			orig := out.VFSBlobs[oldSHA]
			cleaned := scrub(orig)
			if cleaned != orig {
				newSHA := sumSHA256(cleaned)
				rekeyed[newSHA] = cleaned
				shaRemap[oldSHA] = newSHA
			} else {
				rekeyed[oldSHA] = orig
			}
		}
		out.VFSBlobs = rekeyed

		for i := range out.VFSSnapshot {
			fe := &out.VFSSnapshot[i]
			if newSHA, ok := shaRemap[fe.SHA256]; ok {
				fe.SHA256 = newSHA
				fe.Size = int64(len(out.VFSBlobs[newSHA]))
			}
		}
	}

	return out
}

func normalizeSecrets(extra []string) []string {
	if len(extra) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(extra))
	out := make([]string, 0, len(extra))
	for _, s := range extra {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func scrubString(s string, extraSecrets []string) string {
	if s == "" {
		return s
	}
	for _, sec := range extraSecrets {
		if strings.Contains(s, sec) {
			s = strings.ReplaceAll(s, sec, "[REDACTED:SECRET]")
		}
	}
	for _, rule := range builtinSecretRules {
		s = rule.re.ReplaceAllString(s, rule.replacement)
	}
	return s
}

func cloneCassette(c *types.Cassette) *types.Cassette {
	cp := *c

	if c.Tags != nil {
		cp.Tags = make(map[string]string, len(c.Tags))
		for k, v := range c.Tags {
			cp.Tags[k] = v
		}
	}

	if c.Turns != nil {
		cp.Turns = make([]types.Turn, len(c.Turns))
		for i := range c.Turns {
			t := c.Turns[i]
			if t.SecurityFlags != nil {
				t.SecurityFlags = append([]string(nil), t.SecurityFlags...)
			}
			if t.ToolCalls != nil {
				t.ToolCalls = make([]types.ToolCall, len(t.ToolCalls))
				for j := range c.Turns[i].ToolCalls {
					tc := c.Turns[i].ToolCalls[j]
					if tc.ArgKeys != nil {
						tc.ArgKeys = append([]string(nil), tc.ArgKeys...)
					}
					t.ToolCalls[j] = tc
				}
			}
			if t.ToolResults != nil {
				t.ToolResults = make([]types.ToolResult, len(t.ToolResults))
				copy(t.ToolResults, c.Turns[i].ToolResults)
			}
			cp.Turns[i] = t
		}
	}

	if c.MCPEvents != nil {
		cp.MCPEvents = make([]types.MCPEvent, len(c.MCPEvents))
		for i := range c.MCPEvents {
			ev := c.MCPEvents[i]
			if ev.SecurityFlags != nil {
				ev.SecurityFlags = append([]string(nil), ev.SecurityFlags...)
			}
			cp.MCPEvents[i] = ev
		}
	}

	if c.VFSBlobs != nil {
		cp.VFSBlobs = make(map[string]string, len(c.VFSBlobs))
		for k, v := range c.VFSBlobs {
			cp.VFSBlobs[k] = v
		}
	}

	if c.VFSSnapshot != nil {
		cp.VFSSnapshot = make([]types.FileEntry, len(c.VFSSnapshot))
		copy(cp.VFSSnapshot, c.VFSSnapshot)
	}

	return &cp
}
