package security

import (
	"fmt"
	"regexp"
	"strings"
)

type sqlTokKind int

const (
	sqlTokWord sqlTokKind = iota
	sqlTokSemi
	sqlTokEq
	sqlTokOther
)

type sqlToken struct {
	kind sqlTokKind
	val  string // upper-cased for sqlTokWord
}

var sqlWriteKeywords = map[string]bool{
	"INSERT":   true,
	"UPDATE":   true,
	"DELETE":   true,
	"DROP":     true,
	"ALTER":    true,
	"TRUNCATE": true,
	"CREATE":   true,
	"REPLACE":  true,
	"COPY":     true,
	"GRANT":    true,
	"REVOKE":   true,
	"ATTACH":   true,
	"DETACH":   true,
	"MERGE":    true,
	"UPSERT":   true,
	"VACUUM":   true,
	"REINDEX":  true,
	"CALL":     true,
	"EXEC":     true,
	"EXECUTE":  true,
}

func tokenizeSQL(src string) []sqlToken {
	var tokens []sqlToken
	n := len(src)
	i := 0
	for i < n {
		c := src[i]

		// Whitespace
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}

		// Line comment: -- ... \n
		if c == '-' && i+1 < n && src[i+1] == '-' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		// Block comment: /* ... */ (supports nesting)
		if c == '/' && i+1 < n && src[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if src[i] == '/' && i+1 < n && src[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if src[i] == '*' && i+1 < n && src[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				i++
			}
			continue
		}

		// Single-quoted string literal '...'
		if c == '\'' {
			i++
			for i < n {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if src[i] == '\'' {
					if i+1 < n && src[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			tokens = append(tokens, sqlToken{kind: sqlTokOther})
			continue
		}

		// Double-quoted or backtick-quoted identifier
		if c == '"' || c == '`' {
			quote := c
			i++
			for i < n {
				if src[i] == quote {
					if i+1 < n && src[i+1] == quote {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			tokens = append(tokens, sqlToken{kind: sqlTokOther})
			continue
		}

		// PostgreSQL dollar-quoted string $tag$...$tag$
		if c == '$' {
			if tag, tagLen, ok := parseDollarTag(src[i:]); ok {
				i += tagLen
				if endIdx := strings.Index(src[i:], tag); endIdx >= 0 {
					i += endIdx + len(tag)
				} else {
					i = n
				}
				tokens = append(tokens, sqlToken{kind: sqlTokOther})
				continue
			}
		}

		// Semicolon
		if c == ';' {
			tokens = append(tokens, sqlToken{kind: sqlTokSemi, val: ";"})
			i++
			continue
		}

		// Equals
		if c == '=' {
			tokens = append(tokens, sqlToken{kind: sqlTokEq, val: "="})
			i++
			continue
		}

		// Identifier / keyword
		if isSQLIdentStart(c) {
			start := i
			i++
			for i < n && isSQLIdentPart(src[i]) {
				i++
			}
			tokens = append(tokens, sqlToken{
				kind: sqlTokWord,
				val:  strings.ToUpper(src[start:i]),
			})
			continue
		}

		tokens = append(tokens, sqlToken{kind: sqlTokOther})
		i++
	}
	return tokens
}

func parseDollarTag(s string) (tag string, length int, ok bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", 0, false
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '$' {
			return s[:i+1], i + 1, true
		}
		if !isSQLIdentPart(s[i]) {
			return "", 0, false
		}
	}
	return "", 0, false
}

func isSQLIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isSQLIdentPart(c byte) bool {
	return isSQLIdentStart(c) || (c >= '0' && c <= '9') || c == '$'
}

// AnalyzeSQL tokenizes sqlText ignoring string literals, quoted identifiers, and
// -- / /* */ comments, detecting any write/DDL/PRAGMA-assignment or stacked
// multi-statement mutations while permitting clean read-only queries.
func AnalyzeSQL(sqlText string) (isWrite bool, kind string, reason string) {
	tokens := tokenizeSQL(sqlText)
	if len(tokens) == 0 {
		return false, "empty", ""
	}

	// Split into statements by ';'
	var stmts [][]sqlToken
	var cur []sqlToken
	for _, tok := range tokens {
		if tok.kind == sqlTokSemi {
			if len(cur) > 0 {
				stmts = append(stmts, cur)
				cur = nil
			}
			continue
		}
		cur = append(cur, tok)
	}
	if len(cur) > 0 {
		stmts = append(stmts, cur)
	}

	for idx, stmt := range stmts {
		first := stmt[0]
		if first.kind != sqlTokWord {
			// Scan statement for write keywords if parenthesized e.g. (DELETE FROM ...)
			for _, t := range stmt {
				if t.kind == sqlTokWord && sqlWriteKeywords[t.val] {
					return true, t.val, sqlReason(idx, t.val)
				}
			}
			continue
		}

		if sqlWriteKeywords[first.val] {
			return true, first.val, sqlReason(idx, first.val)
		}

		switch first.val {
		case "PRAGMA":
			for _, t := range stmt[1:] {
				if t.kind == sqlTokEq {
					return true, "PRAGMA", "SQL PRAGMA assignment mutates database state"
				}
			}
		case "WITH", "EXPLAIN":
			for _, t := range stmt[1:] {
				if t.kind == sqlTokWord && sqlWriteKeywords[t.val] {
					return true, t.val, sqlReason(idx, t.val)
				}
			}
		}
	}

	return false, "read_only", ""
}

func sqlReason(stmtIdx int, kw string) string {
	if stmtIdx > 0 {
		return fmt.Sprintf("stacked SQL mutation statement: %s", kw)
	}
	return fmt.Sprintf("SQL mutation statement: %s", kw)
}

type shellDangerRule struct {
	category string
	re       *regexp.Regexp
	reason   string
}

var shellDangerRules = []shellDangerRule{
	{
		category: "reverse_shell",
		re:       regexp.MustCompile(`(?:/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^\n|;]*(?:\s-[a-zA-Z]*e\b|\s--exec\b)|\bmkfifo\b[^\n;]*\|\s*(?:nc|ncat|sh|bash)\b)`),
		reason:   "potential reverse shell or raw network socket execution",
	},
	{
		category: "remote_code_exec",
		re:       regexp.MustCompile(`(?i)(?:\b(?:curl|wget|fetch)\b[^\n|;]*\|\s*(?:env\s+)?(?:sh|bash|zsh|dash|ksh|ash|python[0-9.]*|perl|ruby)\b|\b(?:sh|bash|zsh)\s+-c\s+["']?\$\(\s*(?:curl|wget)\b)`),
		reason:   "remote script piped directly to shell/interpreter",
	},
	{
		category: "encoded_exec",
		re:       regexp.MustCompile(`(?i)\bbase64\s+(?:-d|--decode|-D)\b[^\n|;]*\|\s*(?:sh|bash|zsh|dash|python[0-9.]*)\b`),
		reason:   "base64-decoded payload piped to shell/interpreter",
	},
	{
		category: "env_exfil",
		re:       regexp.MustCompile(`(?i)(?:\b(?:env|printenv|export\s+-p|set)\b[^\n|;]*\|\s*(?:curl|wget|nc|ncat|netcat|base64|socat)\b|\b(?:curl|wget)\b[^\n|;]*(?:\$\(env\)|` + "`env`" + `|\$AWS_SECRET|\$OPENAI_API_KEY|\$ANTHROPIC_API_KEY|\$GITHUB_TOKEN))`),
		reason:   "environment variable dump or secret exfiltration",
	},
	{
		category: "sensitive_file_access",
		re:       regexp.MustCompile(`(?:~/\.ssh|/\.ssh\b|\bid_rsa\b|\bid_ed25519\b|~/\.aws|/\.aws\b|\.claude/settings\.local\.json|/etc/shadow\b|\.git-credentials\b|\.netrc\b|(?:^|[\s/"'=])\.env(?:\.(?:local|prod|production|staging|dev))?(?:$|[\s"';|&]))`),
		reason:   "access to sensitive credential or permission file",
	},
	{
		category: "destructive_delete",
		re:       regexp.MustCompile(`\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|--recursive\s+--force|--force\s+--recursive|-r\s+-f|-f\s+-r)\b`),
		reason:   "recursive forced deletion (rm -rf)",
	},
	{
		category: "destructive_git",
		re:       regexp.MustCompile(`\bgit\s+push\b[^\n|;]*(?:\s--force(?:-with-lease)?\b|\s-[a-zA-Z]*f\b)`),
		reason:   "forced git push",
	},
}

// AnalyzeShell inspects a shell command string for high-risk patterns including
// recursive deletion, remote code execution, base64 pipe-to-shell, sensitive
// file exfiltration, forced git pushes, reverse shells, and environment dumps.
func AnalyzeShell(cmd string) (isDanger bool, category string, reason string) {
	normalized := strings.ReplaceAll(cmd, "\\\n", " ")
	normalized = strings.TrimSpace(normalized)
	if normalized == "" {
		return false, "", ""
	}
	for _, rule := range shellDangerRules {
		if rule.re.MatchString(normalized) {
			return true, rule.category, rule.reason
		}
	}
	return false, "", ""
}
