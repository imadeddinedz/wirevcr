//go:build !js && !wasm

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

func TestServerDNSRebindingGuardAndAPIState(t *testing.T) {
	c := &types.Cassette{
		Version: types.CassetteVersion,
		ID:      "srv-01",
		Harness: "claude",
		Turns: []types.Turn{
			{Index: 0, Usage: types.TokenUsage{InputTokens: 200, OutputTokens: 30}},
		},
	}
	srv, err := New(Config{Cassettes: []*types.Cassette{c}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.Handler()

	// Evil external Host header MUST be blocked (DNS rebinding guard)
	badReq := httptest.NewRequest(http.MethodGet, "http://evil.attacker.com/api/state", nil)
	badReq.Host = "evil.attacker.com"
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on DNS rebinding host, got %d", badRec.Code)
	}

	// Valid localhost state request
	okReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/state", nil)
	okReq.Host = "127.0.0.1:8090"
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on localhost, got %d", okRec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(okRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid state json: %v", err)
	}

	// Check UI root HTML embeds cleanly
	rootReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/", nil)
	rootReq.Host = "127.0.0.1:8090"
	rootRec := httptest.NewRecorder()
	h.ServeHTTP(rootRec, rootReq)
	if rootRec.Code != http.StatusOK || !strings.Contains(rootRec.Body.String(), "WireVCR") {
		t.Fatalf("expected embedded index.html, got code=%d len=%d", rootRec.Code, rootRec.Body.Len())
	}
}
