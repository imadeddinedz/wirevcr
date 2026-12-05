//go:build js && wasm

package friction

import (
	"sync"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

const maxRecentLedgerEntries = 50

var (
	wasmLedgerMu      sync.Mutex
	wasmLedgerEntries = make(map[string][]types.GainEntry)
)

// DefaultLedgerPath returns an in-memory ledger identifier under js/wasm builds.
func DefaultLedgerPath() string {
	return "memory://wirevcr/gain.jsonl"
}

// AppendGain records an audited session entry in the in-memory WASM ledger.
func AppendGain(ledgerPath string, c *types.Cassette, fr *types.FrictionReport, sec *types.SecurityReport) error {
	if ledgerPath == "" {
		ledgerPath = DefaultLedgerPath()
	}
	entry := buildGainEntry(c, fr, sec)

	wasmLedgerMu.Lock()
	defer wasmLedgerMu.Unlock()
	wasmLedgerEntries[ledgerPath] = append(wasmLedgerEntries[ledgerPath], entry)
	return nil
}

// LoadLedger aggregates entries from the in-memory WASM ledger.
func LoadLedger(ledgerPath string) (*types.GlobalStatsLedger, error) {
	if ledgerPath == "" {
		ledgerPath = DefaultLedgerPath()
	}

	wasmLedgerMu.Lock()
	entries := append([]types.GainEntry(nil), wasmLedgerEntries[ledgerPath]...)
	wasmLedgerMu.Unlock()

	ledger := &types.GlobalStatsLedger{}
	for _, e := range entries {
		ledger.SessionsAudited++
		ledger.TotalTokens += e.TotalTokens
		ledger.WastedTokens += e.WastedTokens
		ledger.EstimatedWasteUSD += e.EstimatedWasteUSD
		ledger.BlockedFindings += e.BlockedFindings
	}
	if ledger.TotalTokens > 0 {
		ledger.AvgWastedPct = (float64(ledger.WastedTokens) / float64(ledger.TotalTokens)) * 100.0
	}
	if len(entries) > maxRecentLedgerEntries {
		entries = entries[len(entries)-maxRecentLedgerEntries:]
	}
	ledger.RecentEntries = entries
	return ledger, nil
}
