package types

// BundleEngine defines the WASM-safe offline analysis contract shared by native CLI and js/wasm.
type BundleEngine interface {
	Inspect(c *Cassette, policy PolicyConfig, lock *MCPLockFile) (*AuditBundle, error)
	Diff(a, b *Cassette, opts DiffOptions) (*TrajectoryDiff, error)
}

// DefaultPolicy returns the recommended production-safe WireVCR policy configuration.
func DefaultPolicy() PolicyConfig {
	return PolicyConfig{
		DefaultHostMode:   "redact",
		BlockOnTaintExfil: true,
		AllowSQLMutations: false,
		AllowShellDanger:  false,
		MaxResponseBytes:  16 * 1024,
		SlowDripLimitB:    4096,
		CloakHosts: map[string]bool{
			"api.anthropic.com":          true,
			"api.openai.com":             true,
			"generativelanguage.googleapis.com": true,
			"api.github.com":             true,
			"bridge.claudeusercontent.com": true,
		},
	}
}
