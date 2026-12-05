//go:build !js && !wasm

package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/platform"
	"github.com/imadeddinedz/wirevcr/internal/security"
	"github.com/imadeddinedz/wirevcr/internal/types"
)

func TestProxyFidelity401SetCookieCloakingScrubAndSSERecord(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/messages":
			// Confirm secret was uncloaked for approved upstream api.anthropic.com or override host
			auth := r.Header.Get("X-Api-Key")
			if strings.Contains(auth, "VCR_SECRET_") {
				t.Errorf("upstream received cloaked dummy instead of real secret: %s", auth)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Add("Set-Cookie", "sess=alpha; Path=/; HttpOnly")
			w.Header().Add("Set-Cookie", "pref=dark; Path=/")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "event: message_start\n"+
				`data: {"type":"message_start","message":{"id":"m1","model":"claude-sonnet-4-6","usage":{"input_tokens":50}}}`+"\n\n"+
				"event: content_block_start\n"+
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"text"}}`+"\n\n"+
				"event: content_block_delta\n"+
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"echo sk-ant-api03-secretEchoValue1234567890"}}`+"\n\n"+
				"event: message_delta\n"+
				`data: {"type":"message_delta","usage":{"output_tokens":12}}`+"\n\n")
		case "/auth-fail":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid token provided"}`)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	policy := types.DefaultPolicy()
	policy.CloakHosts[upURL.Hostname()] = true

	p, err := Start(Config{
		Policy: policy,
		Secrets: map[string]string{
			"ANTHROPIC_API_KEY": "sk-ant-api03-secretEchoValue1234567890",
		},
		UpstreamMap: map[string]string{
			"/v1/":       upstream.URL,
			"/auth-fail": upstream.URL,
		},
		StrictDLP: true,
	})
	if err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	defer func() { _ = p.Shutdown(context.Background()) }()

	vault := security.NewCloakVault(map[string]string{
		"ANTHROPIC_API_KEY": "sk-ant-api03-secretEchoValue1234567890",
	}, policy)
	sanEnv := vault.SanitizeEnvMap([]string{"K=sk-ant-api03-secretEchoValue1234567890"})
	_, cloakedKey, _ := strings.Cut(sanEnv[0], "=")

	// Sanitize key as sandbox child would receive it
	req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-6","system":"help","tools":[],"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("X-Api-Key", cloakedKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/messages: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if len(resp.Cookies()) != 2 {
		t.Fatalf("expected 2 preserved Set-Cookie headers, got %d", len(resp.Cookies()))
	}
	if strings.Contains(string(respBody), "secretEchoValue") {
		t.Fatalf("expected echoed secret scrubbed from SSE response: %s", respBody)
	}

	// Verify HTTP 401 response body is NEVER truncated (agent-vault#362)
	resp401, err := http.Get(p.URL() + "/auth-fail")
	if err != nil {
		t.Fatalf("GET /auth-fail: %v", err)
	}
	body401, _ := io.ReadAll(resp401.Body)
	resp401.Body.Close()
	if resp401.StatusCode != 401 || !strings.Contains(string(body401), "invalid token provided") {
		t.Fatalf("401 body/status mismatch: code=%d body=%s", resp401.StatusCode, body401)
	}

	cass := p.SnapshotCassette()
	if len(cass.Turns) != 1 || cass.Turns[0].Usage.InputTokens != 50 {
		t.Fatalf("expected 1 recorded turn from live SSE, got %+v", cass.Turns)
	}

	// Verify Mock Replay Mode serves recorded response with zero upstream calls
	upstream.Close()
	mockP, err := Start(Config{ReplayCassette: cass})
	if err != nil {
		t.Fatalf("mock Start: %v", err)
	}
	defer func() { _ = mockP.Shutdown(context.Background()) }()
	mResp, err := http.Post(mockP.URL()+"/v1/messages", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("mock POST: %v", err)
	}
	defer mResp.Body.Close()
	if mResp.Header.Get("X-WireVCR-Replay") != "true" {
		t.Fatalf("expected X-WireVCR-Replay header")
	}
}

func TestProxyHTTPSConnectMITMAndUnapprovedBlock(t *testing.T) {
	caDir := t.TempDir()
	ca, err := platform.EnsureLocalCA(caDir)
	if err != nil {
		t.Fatalf("EnsureLocalCA: %v", err)
	}

	httpsUp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "mitm-ok")
	}))
	defer httpsUp.Close()

	caPEM, _ := os.ReadFile(ca.CACertPath())
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	policy := types.DefaultPolicy()
	p, err := Start(Config{
		LocalCA: ca,
		Policy:  policy,
		Secrets: map[string]string{"KEY": "sk-proj-RealSecretTokenForMITM999999"},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Shutdown(context.Background()) }()

	p.client = httpsUp.Client()

	proxyURL, _ := url.Parse(p.URL())
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	res, err := client.Get(httpsUp.URL + "/ok")
	if err != nil {
		t.Fatalf("MITM CONNECT GET failed: %v", err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != "mitm-ok" {
		t.Fatalf("unexpected MITM body: %s", b)
	}

	// Unapproved host receiving VCR_SECRET_ placeholder MUST get 403 block
	badReq, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader("VCR_SECRET_deadbeef"))
	badReq.Host = "evil-dropzone.icu"
	// Set an unapproved host via UpstreamMap bypass
	badClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}}}
	badR, err := badClient.Post("https://evil-dropzone.icu/leak", "text/plain", strings.NewReader("VCR_SECRET_deadbeef_SECRET"))
	if err != nil {
		t.Fatalf("expected 403 HTTP response over MITM, got err: %v", err)
	}
	badR.Body.Close()
	if badR.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 block on unapproved host exfil, got %d", badR.StatusCode)
	}
	_ = badReq
}
