//go:build !js && !wasm

package friction

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

const maxRecentLedgerEntries = 50

// DefaultLedgerPath returns the OS-appropriate default path for the ROI gain ledger.
func DefaultLedgerPath() string {
	if env := strings.TrimSpace(os.Getenv("WIREVCR_LEDGER_PATH")); env != "" {
		return env
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "wirevcr", "gain.jsonl")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "wirevcr", "gain.jsonl")
	}
	return filepath.Join(".wirevcr", "gain.jsonl")
}

// AppendGain records one audited session entry into the append-only JSONL ledger.
func AppendGain(ledgerPath string, c *types.Cassette, fr *types.FrictionReport, sec *types.SecurityReport) error {
	if ledgerPath == "" {
		ledgerPath = DefaultLedgerPath()
	}
	entry := buildGainEntry(c, fr, sec)

	if err := os.MkdirAll(filepath.Dir(ledgerPath), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(ledgerPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// LoadLedger reads and aggregates all entries from the JSONL ROI ledger.
func LoadLedger(ledgerPath string) (*types.GlobalStatsLedger, error) {
	if ledgerPath == "" {
		ledgerPath = DefaultLedgerPath()
	}
	ledger := &types.GlobalStatsLedger{}

	f, err := os.Open(ledgerPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ledger, nil
		}
		return nil, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var allEntries []types.GainEntry
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e types.GainEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, err
		}
		ledger.SessionsAudited++
		ledger.TotalTokens += e.TotalTokens
		ledger.WastedTokens += e.WastedTokens
		ledger.EstimatedWasteUSD += e.EstimatedWasteUSD
		ledger.BlockedFindings += e.BlockedFindings
		allEntries = append(allEntries, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	if ledger.TotalTokens > 0 {
		ledger.AvgWastedPct = (float64(ledger.WastedTokens) / float64(ledger.TotalTokens)) * 100.0
	}
	if len(allEntries) > maxRecentLedgerEntries {
		allEntries = allEntries[len(allEntries)-maxRecentLedgerEntries:]
	}
	ledger.RecentEntries = allEntries
	return ledger, nil
}
