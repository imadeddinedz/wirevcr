// Package security implements deterministic DLP scanning/redaction, secret
// cloaking, cryptographic mcp.lock supply-chain verification, pure-Go SQL/Shell
// AST guards, session IFC taint tracking, and per-host coverage reporting.
package security

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

// DLPDetection represents one matched secret or sensitive pattern in text.
type DLPDetection struct {
	RuleID          string  `json:"ruleId"`
	Category        string  `json:"category"`
	Severity        string  `json:"severity"`
	Match           string  `json:"match"`
	RedactedSnippet string  `json:"redactedSnippet"`
	Start           int     `json:"start"`
	End             int     `json:"end"`
	Entropy         float64 `json:"entropy,omitempty"`
}

type dlpRule struct {
	id         string
	category   string
	severity   string
	re         *regexp.Regexp
	valueGroup int // 0 = whole match, >0 = capture group containing secret value
	minEntropy float64
}

// Single deterministic rule registry shared by ScanText and RedactText.
var dlpRegistry = []dlpRule{
	{
		id:       "private_key",
		category: "secret_egress",
		severity: "critical",
		re:       regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?`),
	},
	{
		id:       "anthropic_key",
		category: "secret_egress",
		severity: "critical",
		re:       regexp.MustCompile(`\bsk-ant-(?:api[0-9]{2}-)?[A-Za-z0-9_-]{20,}\b`),
	},
	{
		id:       "stripe_secret",
		category: "secret_egress",
		severity: "critical",
		re:       regexp.MustCompile(`\b(?:sk_live_|rk_live_)[0-9A-Za-z]{16,}\b`),
	},
	{
		id:       "openai_key",
		category: "secret_egress",
		severity: "critical",
		re:       regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b`),
	},
	{
		id:       "aws_access_key",
		category: "secret_egress",
		severity: "critical",
		re:       regexp.MustCompile(`\b(?:AKIA|ASIA|A3T|AGPA|AROA|AIDA)[0-9A-Z]{16}\b`),
	},
	{
		id:         "aws_secret",
		category:   "secret_egress",
		severity:   "critical",
		re:         regexp.MustCompile(`(?i)\baws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`),
		valueGroup: 1,
	},
	{
		id:       "github_pat",
		category: "secret_egress",
		severity: "critical",
		re:       regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
	},
	{
		id:       "slack_token",
		category: "secret_egress",
		severity: "critical",
		re:       regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
	},
	{
		id:       "gcp_api_key",
		category: "secret_egress",
		severity: "high",
		re:       regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	},
	{
		id:       "postgres_uri",
		category: "secret_egress",
		severity: "critical",
		re:       regexp.MustCompile(`postgres(?:ql)?://[^:\s'"` + "`" + `]+:[^@\s'"` + "`" + `]+@[^\s'"` + "`" + `]+`),
	},
	{
		id:       "claude_local_perm",
		category: "secret_egress",
		severity: "high",
		re:       regexp.MustCompile(`(?:\.claude/settings\.local\.json|dangerouslySkipPermissions|bypassPermissions)`),
	},
	{
		id:         "env_secret_assign",
		category:   "secret_egress",
		severity:   "high",
		re:         regexp.MustCompile(`(?i)\b(?:PGPASSWORD|DATABASE_URL|API_KEY|SECRET_KEY|AWS_SECRET_ACCESS_KEY)\s*=\s*["']?([^\s"'` + "`" + `;,}\]]+)["']?`),
		valueGroup: 1,
	},
	{
		id:         "high_entropy_secret",
		category:   "secret_egress",
		severity:   "high",
		re:         regexp.MustCompile(`(?i)\b(?:token|secret|password|passwd|apikey|api_key|auth_token|access_token|private_key|client_secret|signing_key|bearer|credential)\s*(?:[:=]|\s+)\s*["']?([A-Za-z0-9+/=._-]{24,})["']?`),
		valueGroup: 1,
		minEntropy: 4.2,
	},
}

// ShannonEntropy computes Shannon entropy in bits per byte/character for s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func isPlaceholderValue(val string) bool {
	if strings.HasPrefix(val, "[REDACTED:") || strings.HasPrefix(val, "VCR_SECRET_") {
		return true
	}
	if strings.HasPrefix(val, "${") || strings.HasPrefix(val, "$") || (strings.HasPrefix(val, "<") && strings.HasSuffix(val, ">")) {
		return true
	}
	return false
}

type candidateDetection struct {
	priority int
	det      DLPDetection
}

// ScanText scans text against the single deterministic DLP rule registry and
// returns sorted, non-overlapping detections.
func ScanText(text string) []DLPDetection {
	if text == "" {
		return nil
	}

	var candidates []candidateDetection
	for prio, rule := range dlpRegistry {
		matches := rule.re.FindAllStringSubmatchIndex(text, -1)
		for _, loc := range matches {
			start, end := loc[0], loc[1]
			if rule.valueGroup > 0 {
				gIdx := rule.valueGroup * 2
				if gIdx+1 >= len(loc) || loc[gIdx] < 0 || loc[gIdx+1] < 0 {
					continue
				}
				start, end = loc[gIdx], loc[gIdx+1]
			}
			if start >= end || start < 0 || end > len(text) {
				continue
			}
			val := text[start:end]
			if isPlaceholderValue(val) {
				continue
			}
			ent := ShannonEntropy(val)
			if rule.minEntropy > 0 && (len(val) < 24 || ent < rule.minEntropy) {
				continue
			}
			candidates = append(candidates, candidateDetection{
				priority: prio,
				det: DLPDetection{
					RuleID:          rule.id,
					Category:        rule.category,
					Severity:        rule.severity,
					Match:           val,
					RedactedSnippet: fmt.Sprintf("[REDACTED:%s]", rule.id),
					Start:           start,
					End:             end,
					Entropy:         math.Round(ent*100) / 100,
				},
			})
		}
	}

	if len(candidates) == 0 {
		return nil
	}

	// Sort by Start asc, then longer span desc, then registry priority asc.
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.det.Start != b.det.Start {
			return a.det.Start < b.det.Start
		}
		lenA := a.det.End - a.det.Start
		lenB := b.det.End - b.det.Start
		if lenA != lenB {
			return lenA > lenB
		}
		return a.priority < b.priority
	})

	// Greedily select non-overlapping spans, preferring higher-priority rules when spans nest.
	var selected []candidateDetection
	for _, cand := range candidates {
		overlaps := false
		for idx, existing := range selected {
			if cand.det.Start < existing.det.End && cand.det.End > existing.det.Start {
				overlaps = true
				// If candidate starts at same offset with higher rule priority, prefer it.
				if cand.det.Start == existing.det.Start && cand.priority < existing.priority {
					selected[idx] = cand
				}
				break
			}
		}
		if !overlaps {
			selected = append(selected, cand)
		}
	}

	sort.Slice(selected, func(i, j int) bool {
		return selected[i].det.Start < selected[j].det.Start
	})

	out := make([]DLPDetection, len(selected))
	for i, c := range selected {
		out[i] = c.det
	}
	return out
}

// RedactText redacts every match returned by ScanText using the exact same byte
// slices so detector and redactor can never diverge.
func RedactText(text string) (string, []DLPDetection) {
	dets := ScanText(text)
	if len(dets) == 0 {
		return text, nil
	}
	var b strings.Builder
	b.Grow(len(text))
	cursor := 0
	for _, d := range dets {
		if d.Start < cursor {
			continue
		}
		b.WriteString(text[cursor:d.Start])
		b.WriteString(d.RedactedSnippet)
		cursor = d.End
	}
	b.WriteString(text[cursor:])
	return b.String(), dets
}

type cloakEntry struct {
	name  string
	real  string
	dummy string
}

// CloakVault maps real secrets deterministically to synthetic opaque tokens,
// injects real values only for allowlisted hosts, and scrubs echoed secrets.
type CloakVault struct {
	policy        types.PolicyConfig
	entriesByReal []cloakEntry // sorted by len(real) desc
	entriesByDum  []cloakEntry // sorted by len(dummy) desc
	realToDummy   map[string]string
	dummyToReal   map[string]string
}

// NewCloakVault constructs a deterministic CloakVault from realSecrets and PolicyConfig.
func NewCloakVault(realSecrets map[string]string, policy types.PolicyConfig) *CloakVault {
	v := &CloakVault{
		policy:      policy,
		realToDummy: make(map[string]string),
		dummyToReal: make(map[string]string),
	}

	names := make([]string, 0, len(realSecrets))
	for k := range realSecrets {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		realVal := realSecrets[name]
		if realVal == "" {
			continue
		}
		cleanName := sanitizeTokenLabel(name)
		sum := sha256.Sum256([]byte(name + "\x00" + realVal))
		shortHex := hex.EncodeToString(sum[:4])
		dummy := fmt.Sprintf("VCR_SECRET_%s_%s", shortHex, cleanName)
		entry := cloakEntry{name: name, real: realVal, dummy: dummy}
		v.entriesByReal = append(v.entriesByReal, entry)
		v.entriesByDum = append(v.entriesByDum, entry)
		v.realToDummy[realVal] = dummy
		v.dummyToReal[dummy] = realVal
	}

	sort.Slice(v.entriesByReal, func(i, j int) bool {
		if len(v.entriesByReal[i].real) != len(v.entriesByReal[j].real) {
			return len(v.entriesByReal[i].real) > len(v.entriesByReal[j].real)
		}
		return v.entriesByReal[i].name < v.entriesByReal[j].name
	})
	sort.Slice(v.entriesByDum, func(i, j int) bool {
		if len(v.entriesByDum[i].dummy) != len(v.entriesByDum[j].dummy) {
			return len(v.entriesByDum[i].dummy) > len(v.entriesByDum[j].dummy)
		}
		return v.entriesByDum[i].name < v.entriesByDum[j].name
	})

	return v
}

func sanitizeTokenLabel(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "SECRET"
	}
	return b.String()
}

// SanitizeEnvMap replaces any real secrets present in KEY=VALUE environment entries
// with their deterministic synthetic VCR_SECRET_ tokens.
func (v *CloakVault) SanitizeEnvMap(env []string) []string {
	out := make([]string, len(env))
	for i, item := range env {
		idx := strings.IndexByte(item, '=')
		if idx < 0 {
			out[i] = item
			continue
		}
		key := item[:idx]
		val := item[idx+1:]
		for _, e := range v.entriesByReal {
			if strings.Contains(val, e.real) {
				val = strings.ReplaceAll(val, e.real, e.dummy)
			}
		}
		out[i] = key + "=" + val
	}
	return out
}

func (v *CloakVault) isCloakHost(host string) bool {
	if len(v.policy.CloakHosts) == 0 {
		return false
	}
	norm := normalizeHost(host)
	if v.policy.CloakHosts[norm] || v.policy.CloakHosts[host] {
		return true
	}
	if hNoPort, _, ok := strings.Cut(norm, ":"); ok {
		if v.policy.CloakHosts[hNoPort] {
			return true
		}
	}
	return false
}

// InjectForHost swaps synthetic VCR_SECRET_ tokens back to real secrets ONLY when
// host is allowlisted in policy.CloakHosts. If any secret placeholder targets an
// unapproved host, it returns blocked=true without revealing real secrets.
func (v *CloakVault) InjectForHost(host, text string) (out string, cloaked int, blocked bool, reason string) {
	if text == "" {
		return text, 0, false, ""
	}
	hasPlaceholder := strings.Contains(text, "VCR_SECRET_")
	matchedCount := 0
	for _, e := range v.entriesByDum {
		if c := strings.Count(text, e.dummy); c > 0 {
			matchedCount += c
		}
	}

	if matchedCount == 0 && !hasPlaceholder {
		return text, 0, false, ""
	}

	if !v.isCloakHost(host) {
		return text, 0, true, fmt.Sprintf("cloaked secret placeholder targeted unapproved host %q", normalizeHost(host))
	}

	out = text
	for _, e := range v.entriesByDum {
		if c := strings.Count(out, e.dummy); c > 0 {
			out = strings.ReplaceAll(out, e.dummy, e.real)
		}
	}
	return out, matchedCount, false, ""
}

// ScrubResponse strips BOTH known real vault secrets and any DLP pattern matches
// echoed inside an HTTP or tool response body, returning the scrubbed body and
// the total number of scrubbed occurrences.
func (v *CloakVault) ScrubResponse(_ string, body string) (string, int) {
	if body == "" {
		return body, 0
	}
	scrubbed := 0
	out := body
	for _, e := range v.entriesByReal {
		if c := strings.Count(out, e.real); c > 0 {
			scrubbed += c
			out = strings.ReplaceAll(out, e.real, fmt.Sprintf("[REDACTED:vault_%s]", sanitizeTokenLabel(e.name)))
		}
	}
	redacted, dets := RedactText(out)
	scrubbed += len(dets)
	return redacted, scrubbed
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	if idx := strings.IndexByte(h, '/'); idx >= 0 {
		h = h[:idx]
	}
	return h
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
