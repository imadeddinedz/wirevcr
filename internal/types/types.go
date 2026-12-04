// Package types defines the canonical domain structs, cassette format,
// virtual filesystem entries, trajectory diff models, tokenflation metrics,
// security policy findings, and shared package contracts for WireVCR.
package types

import "time"

// CassetteVersion identifies the wirevcr cassette envelope format.
const CassetteVersion = "1.0"

// Exit codes used consistently by the CLI and CI action gates.
const (
	ExitOK              = 0
	ExitError           = 1
	ExitGateFailed      = 2
	ExitSecurityBlocked = 3
)

// ReplayRung records how a replayed tool call was resolved.
type ReplayRung int

const (
	RungLive           ReplayRung = 0
	RungExactAST       ReplayRung = 1
	RungCoWVFS         ReplayRung = 2
	RungFuzzySchema    ReplayRung = 3
	RungSandboxBlocked ReplayRung = 4
)

func (r ReplayRung) String() string {
	switch r {
	case RungLive:
		return "live"
	case RungExactAST:
		return "exact_ast"
	case RungCoWVFS:
		return "cow_vfs"
	case RungFuzzySchema:
		return "fuzzy_schema"
	case RungSandboxBlocked:
		return "sandbox_blocked"
	default:
		return "unknown"
	}
}

// Cassette is the portable, deterministic artifact produced by record, wrap, or import.
type Cassette struct {
	Version     string            `json:"version"`
	ID          string            `json:"id"`
	CreatedAt   time.Time         `json:"createdAt"`
	Harness     string            `json:"harness"` // claude|codex|gemini|opencode|antigravity|mcp|proxy|custom
	Model       string            `json:"model,omitempty"`
	Provider    string            `json:"provider,omitempty"`
	Workspace   string            `json:"workspace,omitempty"`
	GitCommit   string            `json:"gitCommit,omitempty"`
	Label       string            `json:"label,omitempty"`
	Tags        map[string]string `json:"tags,omitempty"`
	Turns       []Turn            `json:"turns"`
	MCPEvents   []MCPEvent        `json:"mcpEvents,omitempty"`
	VFSBlobs    map[string]string `json:"vfsBlobs,omitempty"`    // sha256 -> utf8 text (or base64 when binary)
	VFSSnapshot []FileEntry       `json:"vfsSnapshot,omitempty"` // initial workspace snapshot
	Sanitized   bool              `json:"sanitized,omitempty"`
	Summary     CassetteSummary   `json:"summary"`
}

// CassetteSummary captures aggregate totals for quick comparisons and UI lists.
type CassetteSummary struct {
	TurnCount           int     `json:"turnCount"`
	ToolCallCount       int     `json:"toolCallCount"`
	MCPEventCount       int     `json:"mcpEventCount"`
	InputTokens         int     `json:"inputTokens"`
	OutputTokens        int     `json:"outputTokens"`
	CacheCreationTokens int     `json:"cacheCreationTokens"`
	CacheReadTokens     int     `json:"cacheReadTokens"`
	ReasoningTokens     int     `json:"reasoningTokens"`
	EstimatedCostUSD    float64 `json:"estimatedCostUsd"`
	TotalLatencyMs      int64   `json:"totalLatencyMs"`
	ErrorCount          int     `json:"errorCount"`
	CacheBustCount      int     `json:"cacheBustCount"`
}

// Turn represents one model request/response round-trip or logical agent turn.
type Turn struct {
	Index            int          `json:"index"`
	ID               string       `json:"id,omitempty"`
	Timestamp        time.Time    `json:"timestamp"`
	Provider         string       `json:"provider"`
	Endpoint         string       `json:"endpoint,omitempty"`
	Model            string       `json:"model,omitempty"`
	RequestHash      string       `json:"requestHash,omitempty"`
	SystemHash       string       `json:"systemHash,omitempty"`
	SchemaHash       string       `json:"schemaHash,omitempty"`
	PrefixHash       string       `json:"prefixHash,omitempty"`
	CacheStatus      string       `json:"cacheStatus,omitempty"` // hit|miss|partial|bust|unknown
	CacheBustReason  string       `json:"cacheBustReason,omitempty"`
	LatencyMs        int64        `json:"latencyMs"`
	TTFBMs           int64        `json:"ttfbMs,omitempty"`
	StatusCode       int          `json:"statusCode,omitempty"`
	SchemaTokens     int          `json:"schemaTokens,omitempty"`
	Usage            TokenUsage   `json:"usage"`
	ToolCalls        []ToolCall   `json:"toolCalls,omitempty"`
	ToolResults      []ToolResult `json:"toolResults,omitempty"`
	TextPreview      string       `json:"textPreview,omitempty"`
	ReasoningPreview string       `json:"reasoningPreview,omitempty"`
	RawSSEFrames     int          `json:"rawSseFrames,omitempty"`
	ThoughtSignature string       `json:"thoughtSignature,omitempty"`
	SecurityFlags    []string     `json:"securityFlags,omitempty"`
}

// TokenUsage stores provider-normalized token counts and USD estimate.
type TokenUsage struct {
	InputTokens         int     `json:"inputTokens"`
	OutputTokens        int     `json:"outputTokens"`
	CacheCreationTokens int     `json:"cacheCreationTokens,omitempty"`
	CacheReadTokens     int     `json:"cacheReadTokens,omitempty"`
	ReasoningTokens     int     `json:"reasoningTokens,omitempty"`
	EstimatedCostUSD    float64 `json:"estimatedCostUsd,omitempty"`
}

// ToolCall represents a single model or client tool invocation.
type ToolCall struct {
	CallID            string   `json:"callId"`
	Seq               int      `json:"seq"`
	Kind              string   `json:"kind"` // fs_read|fs_write|fs_search|shell|mcp|http|other
	Name              string   `json:"name"`
	ServerName        string   `json:"serverName,omitempty"`
	RawArgs           string   `json:"rawArgs"`
	CanonicalArgsHash string   `json:"canonicalArgsHash"`
	ArgKeys           []string `json:"argKeys,omitempty"`
	TargetPath        string   `json:"targetPath,omitempty"`
	QueryPattern      string   `json:"queryPattern,omitempty"`
	DestHost          string   `json:"destHost,omitempty"`
	Command           string   `json:"command,omitempty"`
	SchemaTokens      int      `json:"schemaTokens,omitempty"`
	Bytes             int      `json:"bytes"`
}

// ToolResult stores the response payload observed (or replayed) for a ToolCall.
type ToolResult struct {
	CallID        string     `json:"callId"`
	Seq           int        `json:"seq"`
	IsError       bool       `json:"isError,omitempty"`
	ExitCode      int        `json:"exitCode,omitempty"`
	DurationMs    int64      `json:"durationMs,omitempty"`
	RawOutput     string     `json:"rawOutput"`
	OutputBytes   int        `json:"outputBytes"`
	OutputTokens  int        `json:"outputTokens"`
	ContentSHA256 string     `json:"contentSha256"`
	Truncated     bool       `json:"truncated,omitempty"`
	SpilledTo     string     `json:"spilledTo,omitempty"`
	WasReplayed   bool       `json:"wasReplayed,omitempty"`
	ReplayRung    ReplayRung `json:"replayRung,omitempty"`
}

// MCPEvent captures raw wire JSON-RPC 2.0 traffic across stdio or Streamable HTTP.
type MCPEvent struct {
	Seq           int      `json:"seq"`
	Direction     string   `json:"direction"` // client->server|server->client
	Transport     string   `json:"transport"` // stdio|streamable_http|sse
	ProtocolVer   string   `json:"protocolVer,omitempty"`
	Method        string   `json:"method"`
	JSONRPCID     string   `json:"jsonrpcId,omitempty"`
	SessionID     string   `json:"sessionId,omitempty"`
	ServerName    string   `json:"serverName,omitempty"`
	TimestampMs   int64    `json:"timestampMs"`
	Payload       string   `json:"payload"`
	PayloadBytes  int      `json:"payloadBytes"`
	SecurityFlags []string `json:"securityFlags,omitempty"`
}

// FileEntry captures metadata + content reference for the CoW virtual filesystem.
type FileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode,omitempty"`
	Binary bool   `json:"binary,omitempty"`
}

// VFSDiffEntry records one mutation produced inside Plane-B CoW VFS replay.
type VFSDiffEntry struct {
	Op       string `json:"op"` // create|modify|delete|blocked
	Path     string `json:"path"`
	OldBytes int    `json:"oldBytes,omitempty"`
	NewBytes int    `json:"newBytes,omitempty"`
	Patch    string `json:"patch,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// ReplayStepOutcome records how one tool call resolved during Plane-B replay.
type ReplayStepOutcome struct {
	TurnIndex   int        `json:"turnIndex"`
	CallID      string     `json:"callId"`
	ToolName    string     `json:"toolName"`
	Target      string     `json:"target,omitempty"`
	Rung        ReplayRung `json:"rung"`
	Similarity  float64    `json:"similarity,omitempty"`
	Blocked     bool       `json:"blocked,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	OutputBytes int        `json:"outputBytes"`
}

// ReplayReport summarizes an entire offline or Plane-A sandbox replay run.
type ReplayReport struct {
	CassetteID    string              `json:"cassetteId"`
	Plane         string              `json:"plane"` // A_cli_sandbox | B_vfs_cow
	Steps         []ReplayStepOutcome `json:"steps"`
	ExactHits     int                 `json:"exactHits"`
	VFSHits       int                 `json:"vfsHits"`
	FuzzyHits     int                 `json:"fuzzyHits"`
	BlockedCount  int                 `json:"blockedCount"`
	Mutations     []VFSDiffEntry      `json:"mutations,omitempty"`
	UnifiedPatch  string              `json:"unifiedPatch,omitempty"`
	Deterministic bool                `json:"deterministic"`
}

// ArgDelta records one differing argument field between two aligned tool calls.
type ArgDelta struct {
	Key   string `json:"key"`
	ValA  string `json:"valA,omitempty"`
	ValB  string `json:"valB,omitempty"`
}

// AlignedStep is one row produced by Needleman-Wunsch global alignment.
type AlignedStep struct {
	AlignIndex int        `json:"alignIndex"`
	Kind       string     `json:"kind"` // match|drift|substitute|insert_a|insert_b
	IndexA     int        `json:"indexA"`
	IndexB     int        `json:"indexB"`
	TurnA      int        `json:"turnA"`
	TurnB      int        `json:"turnB"`
	ToolA      string     `json:"toolA,omitempty"`
	ToolB      string     `json:"toolB,omitempty"`
	TargetA    string     `json:"targetA,omitempty"`
	TargetB    string     `json:"targetB,omitempty"`
	Similarity float64    `json:"similarity"`
	Severity   string     `json:"severity"` // info|warn|critical
	Reason     string     `json:"reason,omitempty"`
	ArgDeltas  []ArgDelta `json:"argDeltas,omitempty"`
}

// CacheBustEvent identifies where prompt caching broke between turns or runs.
type CacheBustEvent struct {
	Run            string `json:"run"` // A|B
	TurnIndex      int    `json:"turnIndex"`
	Component      string `json:"component"` // system_prompt|tool_schemas|prefix
	PrevHash       string `json:"prevHash"`
	NewHash        string `json:"newHash"`
	LostReadTokens int    `json:"lostReadTokens"`
	Detail         string `json:"detail"`
}

// FrictionFinding isolates one deterministic source of wasted tokens or retries.
type FrictionFinding struct {
	Kind          string  `json:"kind"`     // schema_tax|duplicate_read|grep_thrash|oversized_bloat|failed_loop|cache_bust
	Severity      string  `json:"severity"` // critical|high|medium|low
	TurnIndices   []int   `json:"turnIndices"`
	ToolName      string  `json:"toolName,omitempty"`
	Target        string  `json:"target,omitempty"`
	RepeatedCount int     `json:"repeatedCount"`
	WastedTokens  int     `json:"wastedTokens"`
	WastedUSD     float64 `json:"wastedUsd"`
	Suggestion    string  `json:"suggestion"`
}

// FrictionReport quantifies Tokenflation & efficiency across a session.
type FrictionReport struct {
	CassetteID             string            `json:"cassetteId"`
	TotalTokens            int               `json:"totalTokens"`
	TotalCostUSD           float64           `json:"totalCostUsd"`
	SchemaTaxTokens        int               `json:"schemaTaxTokens"`
	DuplicateReadTokens    int               `json:"duplicateReadTokens"`
	GrepThrashTokens       int               `json:"grepThrashTokens"`
	OversizedBloatTokens   int               `json:"oversizedBloatTokens"`
	FailedLoopTokens       int               `json:"failedLoopTokens"`
	CacheBustPenaltyTokens int               `json:"cacheBustPenaltyTokens"`
	WastedTokensTotal      int               `json:"wastedTokensTotal"`
	WastedPct              float64           `json:"wastedPct"`
	EstimatedWasteUSD      float64           `json:"estimatedWasteUsd"`
	Score                  int               `json:"score"` // 0..100 efficiency score
	Findings               []FrictionFinding `json:"findings"`
}

// FrictionDelta compares FrictionReport A vs B.
type FrictionDelta struct {
	WastedTokensDelta int     `json:"wastedTokensDelta"`
	WastedPctDelta    float64 `json:"wastedPctDelta"`
	ScoreDelta        int     `json:"scoreDelta"`
}

// DiffOptions configures CI thresholds for trajectory comparison.
type DiffOptions struct {
	MaxTokenDeltaPct  float64 `json:"maxTokenDeltaPct,omitempty"`
	MaxWasteDeltaPct  float64 `json:"maxWasteDeltaPct,omitempty"`
	FailOnDivergence  bool    `json:"failOnDivergence,omitempty"`
	FailOnCacheBust   bool    `json:"failOnCacheBust,omitempty"`
	StrictOrder       bool    `json:"strictOrder,omitempty"`
}

// TrajectoryDiff is the complete structural comparison between Baseline and PR/Edited runs.
type TrajectoryDiff struct {
	CassetteA          string           `json:"cassetteA"`
	CassetteB          string           `json:"cassetteB"`
	StepsA             int              `json:"stepsA"`
	StepsB             int              `json:"stepsB"`
	MatchCount         int              `json:"matchCount"`
	DriftCount         int              `json:"driftCount"`
	InsertedLoopCount  int              `json:"insertedLoopCount"`
	FirstDivergenceIdx int              `json:"firstDivergenceIdx"` // -1 if identical
	SimilarityScore    float64          `json:"similarityScore"`    // 0.0..1.0
	TokensA            int              `json:"tokensA"`
	TokensB            int              `json:"tokensB"`
	TokenDelta         int              `json:"tokenDelta"`
	TokenDeltaPct      float64          `json:"tokenDeltaPct"`
	CostAUSD           float64          `json:"costAUsd"`
	CostBUSD           float64          `json:"costBUsd"`
	CostDeltaUSD       float64          `json:"costDeltaUsd"`
	LatencyDeltaMs     int64            `json:"latencyDeltaMs"`
	CacheBusts         []CacheBustEvent `json:"cacheBusts,omitempty"`
	AlignedSteps       []AlignedStep    `json:"alignedSteps"`
	FrictionA          *FrictionReport  `json:"frictionA,omitempty"`
	FrictionB          *FrictionReport  `json:"frictionB,omitempty"`
	FrictionDelta      FrictionDelta    `json:"frictionDelta"`
	GatePassed         bool             `json:"gatePassed"`
	GateViolations     []string         `json:"gateViolations,omitempty"`
}

// PinnedTool stores cryptographic SHA-256 identity of one MCP tool or resource UI.
type PinnedTool struct {
	Name            string `json:"name"`
	DescriptionHash string `json:"descriptionSha256"`
	InputSchemaHash string `json:"inputSchemaSha256"`
	UIResourceHash  string `json:"uiResourceSha256,omitempty"`
	CombinedSHA256  string `json:"combinedSha256"`
}

// PinnedServer holds all pinned tools for a named MCP server in mcp.lock.
type PinnedServer struct {
	ServerName string                `json:"serverName"`
	Command    string                `json:"command,omitempty"`
	URL        string                `json:"url,omitempty"`
	UpdatedAt  time.Time             `json:"updatedAt"`
	Tools      map[string]PinnedTool `json:"tools"`
}

// MCPLockFile represents cryptographic supply-chain pins for MCP servers.
type MCPLockFile struct {
	Version string                  `json:"version"`
	Servers map[string]PinnedServer `json:"servers"`
}

// SecurityFinding records one deterministic firewall, DLP, rug-pull, or taint violation.
type SecurityFinding struct {
	RuleID         string `json:"ruleId"`
	Category       string `json:"category"` // tool_poisoning|rug_pull|unicode_smuggling|slow_drip_exfil|secret_egress|response_leak|sql_mutation|shell_danger|taint_exfil|ssrf
	Severity       string `json:"severity"` // critical|high|medium|low
	Action         string `json:"action"`   // block|redact|cloak|allow|hitl_prompt
	Direction      string `json:"direction,omitempty"`
	TurnIndex      int    `json:"turnIndex"`
	Host           string `json:"host,omitempty"`
	ToolName       string `json:"toolName,omitempty"`
	Snippet        string `json:"snippet"`
	EvidenceSHA256 string `json:"evidenceSha256"`
	Blocked        bool   `json:"blocked"`
}

// DLPCoverageRow provides unified visibility into per-host enforcement (fixing pipelock#1308 gaps).
type DLPCoverageRow struct {
	Host             string   `json:"host"`
	Mode             string   `json:"mode"` // blocked|redacted|cloaked|forwarded_raw
	MatchedRuleCount int      `json:"matchedRuleCount"`
	RuleIDs          []string `json:"ruleIds"`
	CloakCount       int      `json:"cloakCount,omitempty"`
	Note             string   `json:"note,omitempty"`
}

// PolicyConfig declares deterministic capability rules, host policies, and limits.
type PolicyConfig struct {
	DefaultHostMode   string            `json:"defaultHostMode"` // redact|block|allow
	HostModes         map[string]string `json:"hostModes,omitempty"`
	CloakHosts        map[string]bool   `json:"cloakHosts,omitempty"`
	AllowSQLMutations bool              `json:"allowSqlMutations,omitempty"`
	AllowShellDanger  bool              `json:"allowShellDanger,omitempty"`
	BlockOnTaintExfil bool              `json:"blockOnTaintExfil"`
	MaxResponseBytes  int               `json:"maxResponseBytes,omitempty"`
	SlowDripLimitB    int               `json:"slowDripLimitBytes,omitempty"`
	IgnoreHosts       []string          `json:"ignoreHosts,omitempty"`
}

// SecurityReport summarizes all security, DLP, taint, and mcp.lock checks on a cassette.
type SecurityReport struct {
	CassetteID    string            `json:"cassetteId"`
	RiskScore     int               `json:"riskScore"` // 0..100
	Passed        bool              `json:"passed"`
	TaintElevated bool              `json:"taintElevated"`
	Findings      []SecurityFinding `json:"findings"`
	CoverageMap   []DLPCoverageRow  `json:"coverageMap"`
	LockDrift     []string          `json:"lockDrift,omitempty"`
	SlowDripBytes int               `json:"slowDripBytes"`
}

// AssertConfig controls deterministic CI assertions (`wirevcr assert`).
type AssertConfig struct {
	MaxDuplicateReads int     `json:"maxDuplicateReads"` // -1 disables
	MaxGrepThrash     int     `json:"maxGrepThrash"`     // -1 disables
	MaxSchemaRatio    float64 `json:"maxSchemaRatio"`    // 0 disables
	MaxWastedPct      float64 `json:"maxWastedPct"`      // 0 disables
	ForbidExfil       bool    `json:"forbidExfil"`
	ForbidSecurity    bool    `json:"forbidSecurity"`
	MCPLockPath       string  `json:"mcpLockPath,omitempty"`
}

// AssertResult returns pass/fail and explicit violations for CI exits.
type AssertResult struct {
	Passed     bool     `json:"passed"`
	ExitCode   int      `json:"exitCode"`
	Violations []string `json:"violations,omitempty"`
}

// GainEntry tracks per-run audited & reclaimed waste for `wirevcr gain`.
type GainEntry struct {
	Timestamp         time.Time `json:"timestamp"`
	CassetteID        string    `json:"cassetteId"`
	Harness           string    `json:"harness"`
	TotalTokens       int       `json:"totalTokens"`
	WastedTokens      int       `json:"wastedTokens"`
	EstimatedWasteUSD float64   `json:"estimatedWasteUsd"`
	BlockedFindings   int       `json:"blockedFindings"`
}

// GlobalStatsLedger aggregates lifetime ROI savings across runs.
type GlobalStatsLedger struct {
	SessionsAudited   int         `json:"sessionsAudited"`
	TotalTokens       int         `json:"totalTokens"`
	WastedTokens      int         `json:"wastedTokens"`
	AvgWastedPct      float64     `json:"avgWastedPct"`
	EstimatedWasteUSD float64     `json:"estimatedWasteUsd"`
	BlockedFindings   int         `json:"blockedFindings"`
	RecentEntries     []GainEntry `json:"recentEntries,omitempty"`
}

// AuditBundle binds a Cassette with its complete deterministic analyses for UI/WASM/JSON/HTML output.
type AuditBundle struct {
	Cassette *Cassette       `json:"cassette"`
	Friction *FrictionReport `json:"friction"`
	Security *SecurityReport `json:"security"`
	Replay   *ReplayReport   `json:"replay,omitempty"`
	Assert   *AssertResult   `json:"assert,omitempty"`
}
