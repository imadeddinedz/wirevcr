package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

const sarifSchemaURL = "https://raw.githubusercontent.com/oasis-tcs/sarif-schema/main/schemata/sarif-schema-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name,omitempty"`
	ShortDescription     sarifMessage      `json:"shortDescription"`
	FullDescription      *sarifMessage     `json:"fullDescription,omitempty"`
	DefaultConfiguration *sarifRuleConfig  `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any    `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogicalLocation struct {
	Name string `json:"name"`
	Kind string `json:"kind,omitempty"`
}

// RenderSARIF emits a SARIF v2.1.0 JSON report covering security findings,
// mcp.lock drift, critical/high token-friction findings, and trajectory gate/divergence violations.
func RenderSARIF(b *types.AuditBundle, d *types.TrajectoryDiff) (string, error) {
	artifactURI := "session.vcr"
	if b != nil && b.Cassette != nil && strings.TrimSpace(b.Cassette.ID) != "" {
		artifactURI = b.Cassette.ID + ".vcr"
	} else if d != nil && strings.TrimSpace(d.CassetteB) != "" {
		artifactURI = d.CassetteB + ".vcr"
	}

	rulesMap := make(map[string]sarifRule)
	var ruleOrder []string
	addRule := func(r sarifRule) {
		if _, exists := rulesMap[r.ID]; exists {
			return
		}
		rulesMap[r.ID] = r
		ruleOrder = append(ruleOrder, r.ID)
	}

	results := make([]sarifResult, 0)

	if b != nil && b.Security != nil {
		for _, sf := range b.Security.Findings {
			ruleID := strings.TrimSpace(sf.RuleID)
			if ruleID == "" {
				ruleID = "WVCR-SEC-" + strings.ToUpper(fallbackStr(sf.Category, "POLICY"))
			}
			level := sarifLevel(sf.Severity)
			addRule(sarifRule{
				ID:   ruleID,
				Name: ruleID,
				ShortDescription: sarifMessage{
					Text: fmt.Sprintf("WireVCR security rule %s (%s)", ruleID, fallbackStr(sf.Category, "security")),
				},
				DefaultConfiguration: &sarifRuleConfig{Level: level},
				Properties: map[string]any{
					"category": sf.Category,
					"tags":     []string{"security", "wirevcr", sf.Category},
				},
			})

			msg := fmt.Sprintf("[%s] %s at turn %d", strings.ToUpper(fallbackStr(sf.Action, "detect")), fallbackStr(sf.Category, "security"), sf.TurnIndex)
			if sf.Host != "" {
				msg += " (host: " + sf.Host + ")"
			}
			if sf.ToolName != "" {
				msg += " (tool: " + sf.ToolName + ")"
			}
			if sf.Snippet != "" {
				msg += ": " + truncateText(singleLine(sf.Snippet), 140)
			}

			fp := map[string]string{}
			if sf.EvidenceSHA256 != "" {
				fp["evidenceSha256"] = sf.EvidenceSHA256
			}
			results = append(results, sarifResult{
				RuleID:  ruleID,
				Level:   level,
				Message: sarifMessage{Text: msg},
				Locations: []sarifLocation{{
					PhysicalLocation: &sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: artifactURI},
						Region:           &sarifRegion{StartLine: maxInt(1, sf.TurnIndex+1)},
					},
					LogicalLocations: []sarifLogicalLocation{{
						Name: fmt.Sprintf("turn-%d/%s", sf.TurnIndex, fallbackStr(sf.ToolName, "wire")),
						Kind: "turn",
					}},
				}},
				PartialFingerprints: fp,
				Properties: map[string]any{
					"turnIndex": sf.TurnIndex,
					"action":    sf.Action,
					"blocked":   sf.Blocked,
					"host":      sf.Host,
					"toolName":  sf.ToolName,
				},
			})
		}

		for i, drift := range b.Security.LockDrift {
			const ruleID = "WVCR-MCPLOCK-DRIFT"
			addRule(sarifRule{
				ID:   ruleID,
				Name: "MCPLockDrift",
				ShortDescription: sarifMessage{
					Text: "MCP server tool schema or description drifted from mcp.lock",
				},
				DefaultConfiguration: &sarifRuleConfig{Level: "error"},
				Properties: map[string]any{
					"tags": []string{"security", "supply-chain", "mcp.lock"},
				},
			})
			results = append(results, sarifResult{
				RuleID:  ruleID,
				Level:   "error",
				Message: sarifMessage{Text: "mcp.lock drift detected: " + drift},
				Locations: []sarifLocation{{
					PhysicalLocation: &sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: "mcp.lock"},
						Region:           &sarifRegion{StartLine: i + 1},
					},
				}},
			})
		}
	}

	var frictionSources []*types.FrictionReport
	if b != nil && b.Friction != nil {
		frictionSources = append(frictionSources, b.Friction)
	} else if d != nil && d.FrictionB != nil {
		frictionSources = append(frictionSources, d.FrictionB)
	}

	for _, fr := range frictionSources {
		for _, ff := range fr.Findings {
			sev := strings.ToLower(strings.TrimSpace(ff.Severity))
			if sev != "critical" && sev != "high" {
				continue
			}
			ruleID := "WVCR-FRICTION-" + strings.ToUpper(strings.ReplaceAll(fallbackStr(ff.Kind, "WASTE"), "_", "-"))
			level := sarifLevel(ff.Severity)
			addRule(sarifRule{
				ID:   ruleID,
				Name: ruleID,
				ShortDescription: sarifMessage{
					Text: fmt.Sprintf("Tokenflation friction finding (%s)", ff.Kind),
				},
				DefaultConfiguration: &sarifRuleConfig{Level: level},
				Properties: map[string]any{
					"tags": []string{"tokenflation", "efficiency", ff.Kind},
				},
			})
			turn := 0
			if len(ff.TurnIndices) > 0 {
				turn = ff.TurnIndices[0]
			}
			results = append(results, sarifResult{
				RuleID: ruleID,
				Level:  level,
				Message: sarifMessage{
					Text: fmt.Sprintf("%s wasted %s tokens (%s) on %s. %s",
						ff.Kind, formatInt(ff.WastedTokens), formatUSD(ff.WastedUSD),
						fallbackStr(ff.Target, fallbackStr(ff.ToolName, "session")), ff.Suggestion),
				},
				Locations: []sarifLocation{{
					PhysicalLocation: &sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: artifactURI},
						Region:           &sarifRegion{StartLine: maxInt(1, turn+1)},
					},
				}},
				Properties: map[string]any{
					"kind":          ff.Kind,
					"wastedTokens":  ff.WastedTokens,
					"wastedUsd":     ff.WastedUSD,
					"repeatedCount": ff.RepeatedCount,
					"turnIndices":   ff.TurnIndices,
				},
			})
		}
	}

	if d != nil {
		for i, v := range d.GateViolations {
			const ruleID = "WVCR-DIFF-GATE"
			addRule(sarifRule{
				ID:   ruleID,
				Name: "TrajectoryDiffGate",
				ShortDescription: sarifMessage{
					Text: "Trajectory diff CI gate violation",
				},
				DefaultConfiguration: &sarifRuleConfig{Level: "error"},
				Properties: map[string]any{
					"tags": []string{"trajectory-diff", "ci-gate"},
				},
			})
			results = append(results, sarifResult{
				RuleID:  ruleID,
				Level:   "error",
				Message: sarifMessage{Text: v},
				Locations: []sarifLocation{{
					PhysicalLocation: &sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: artifactURI},
						Region:           &sarifRegion{StartLine: i + 1},
					},
				}},
			})
		}

		for _, cb := range d.CacheBusts {
			const ruleID = "WVCR-DIFF-CACHEBUST"
			addRule(sarifRule{
				ID:   ruleID,
				Name: "PromptCacheBust",
				ShortDescription: sarifMessage{
					Text: "Prompt cache invalidated mid-trajectory",
				},
				DefaultConfiguration: &sarifRuleConfig{Level: "warning"},
				Properties: map[string]any{
					"tags": []string{"tokenflation", "prompt-cache"},
				},
			})
			results = append(results, sarifResult{
				RuleID: ruleID,
				Level:  "warning",
				Message: sarifMessage{
					Text: fmt.Sprintf("Run %s turn %d broke prompt cache (%s, lost %s read tokens): %s",
						fallbackStr(cb.Run, "B"), cb.TurnIndex, cb.Component, formatInt(cb.LostReadTokens), cb.Detail),
				},
				Locations: []sarifLocation{{
					PhysicalLocation: &sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: artifactURI},
						Region:           &sarifRegion{StartLine: maxInt(1, cb.TurnIndex+1)},
					},
				}},
			})
		}
	}

	rules := make([]sarifRule, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		rules = append(rules, rulesMap[id])
	}

	log := sarifLog{
		Schema:  sarifSchemaURL,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "wirevcr",
					InformationURI: "https://github.com/imadeddinedz/wirevcr",
					Version:        "0.1.0",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}

	raw, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal sarif: %w", err)
	}
	return string(raw) + "\n", nil
}

func sarifLevel(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}
