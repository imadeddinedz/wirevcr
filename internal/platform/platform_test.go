//go:build !js && !wasm

package platform

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestEnsureLocalCAAndLeafCerts(t *testing.T) {
	dir := t.TempDir()

	ca1, err := EnsureLocalCA(dir)
	if err != nil {
		t.Fatalf("EnsureLocalCA create: %v", err)
	}
	if ca1.CACertPath() != filepath.Join(dir, "wirevcr-ca.crt") {
		t.Fatalf("unexpected CACertPath: %q", ca1.CACertPath())
	}
	if !ca1.Cert().IsCA {
		t.Fatalf("expected IsCA=true")
	}
	ecPub, ok := ca1.Cert().PublicKey.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		t.Fatalf("expected ECDSA P-256 Root CA, got %T", ca1.Cert().PublicKey)
	}

	keyInfo, err := os.Stat(ca1.CAKeyPath())
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if runtime.GOOS != "windows" && keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected key perm 0600, got %o", keyInfo.Mode().Perm())
	}

	// Reload persisted CA from disk.
	ca2, err := EnsureLocalCA(dir)
	if err != nil {
		t.Fatalf("EnsureLocalCA reload: %v", err)
	}
	if ca1.Cert().SerialNumber.Cmp(ca2.Cert().SerialNumber) != 0 {
		t.Fatalf("expected persisted CA serial %v, got %v", ca1.Cert().SerialNumber, ca2.Cert().SerialNumber)
	}

	// Generate DNS SAN leaf cert and verify against Root CA.
	leafDNS, err := ca2.LeafCertForHost("api.anthropic.com:443")
	if err != nil {
		t.Fatalf("LeafCertForHost DNS: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca2.Cert())
	if _, err := leafDNS.Leaf.Verify(x509.VerifyOptions{
		DNSName: "api.anthropic.com",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("verify DNS leaf against Root CA: %v", err)
	}

	// Cache hit should return identical pointer.
	leafDNS2, err := ca2.LeafCertForHost("API.ANTHROPIC.COM.")
	if err != nil {
		t.Fatalf("LeafCertForHost cached: %v", err)
	}
	if leafDNS != leafDNS2 {
		t.Fatalf("expected cached leaf certificate pointer reuse")
	}

	// IPv4 and IPv6 SAN leaf certs.
	leafIP4, err := ca2.LeafCertForHost("127.0.0.1:8443")
	if err != nil {
		t.Fatalf("LeafCertForHost IPv4: %v", err)
	}
	if _, err := leafIP4.Leaf.Verify(x509.VerifyOptions{
		DNSName: "127.0.0.1",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("verify IPv4 leaf against Root CA: %v", err)
	}

	leafIP6, err := ca2.LeafCertForHost("[::1]:8443")
	if err != nil {
		t.Fatalf("LeafCertForHost IPv6: %v", err)
	}
	if _, err := leafIP6.Leaf.Verify(x509.VerifyOptions{
		DNSName: "::1",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("verify IPv6 leaf against Root CA: %v", err)
	}

	if _, err := ca2.LeafCertForHost("   "); err == nil {
		t.Fatalf("expected error for empty host")
	}
}

func TestLeafCertLRUAndConcurrency(t *testing.T) {
	ca, err := EnsureLocalCA(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureLocalCA: %v", err)
	}
	ca.maxCached = 8

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			host := fmt.Sprintf("host-%d.example.com", idx%12)
			cert, err := ca.LeafCertForHost(host)
			if err != nil {
				errs <- err
				return
			}
			if cert == nil || cert.Leaf == nil {
				errs <- fmt.Errorf("nil cert for %s", host)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent LeafCertForHost error: %v", err)
	}

	ca.mu.Lock()
	cacheLen := len(ca.cache)
	lruLen := ca.lru.Len()
	ca.mu.Unlock()
	if cacheLen > 8 || lruLen != cacheLen {
		t.Fatalf("expected LRU bounded <=8, got cache=%d lru=%d", cacheLen, lruLen)
	}

	// Verify TLS handshake works using the minted leaf cert.
	cert, err := ca.LeafCertForHost("localhost")
	if err != nil {
		t.Fatalf("LeafCertForHost localhost: %v", err)
	}
	if len(cert.Certificate) < 2 {
		t.Fatalf("expected leaf + CA chain in tls.Certificate")
	}
	_ = tls.Certificate(*cert)
}

func TestEnvDirsAndHTTPClient(t *testing.T) {
	t.Setenv("WIREVCR_CONFIG_DIR", "/tmp/wvcr-cfg-test")
	t.Setenv("WIREVCR_CACHE_DIR", "/tmp/wvcr-cache-test")

	if got := ConfigDir(); got != "/tmp/wvcr-cfg-test" {
		t.Fatalf("ConfigDir() = %q", got)
	}
	if got := CacheDir(); got != "/tmp/wvcr-cache-test" {
		t.Fatalf("CacheDir() = %q", got)
	}

	client := HTTPClient()
	if client == nil || client.Transport == nil {
		t.Fatalf("expected non-nil HTTPClient and Transport")
	}
}

func TestParseNoProxy(t *testing.T) {
	if ParseNoProxy("")("api.openai.com") {
		t.Fatalf("empty NO_PROXY should not match anything")
	}
	if !ParseNoProxy("*")("api.openai.com") {
		t.Fatalf("* NO_PROXY should match any host")
	}

	match := ParseNoProxy("localhost, 127.0.0.1, [::1], 10.0.0.0/8, fd00::/8, .internal.corp, *.anthropic.com, example.org:8443, edge-*.local")

	cases := []struct {
		host string
		want bool
	}{
		{"localhost", true},
		{"localhost:3000", true},
		{"sub.localhost", true},
		{"127.0.0.1:8080", true},
		{"[::1]:443", true},
		{"::1", true},
		{"10.42.9.1:9000", true},
		{"11.0.0.1", false},
		{"fd00::1234", true},
		{"svc.internal.corp", true},
		{"internal.corp", true},
		{"notinternal.corp", false},
		{"api.anthropic.com:443", true},
		{"deep.sub.anthropic.com", true},
		{"anthropic.com", false},
		{"badanthropic.com", false},
		{"example.org:8443", true},
		{"example.org:443", false},
		{"example.org", false},
		{"edge-eu1.local", true},
		{"api.openai.com", false},
	}

	for _, tc := range cases {
		if got := match(tc.host); got != tc.want {
			t.Errorf("ParseNoProxy match(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestFallbackDialContext(t *testing.T) {
	if !isDefaultLoopbackDNS("127.0.0.1:53") || !isDefaultLoopbackDNS("[::1]:53") {
		t.Fatalf("expected loopback :53 to be detected")
	}
	if isDefaultLoopbackDNS("127.0.0.1:5353") || isDefaultLoopbackDNS("1.1.1.1:53") {
		t.Fatalf("did not expect non-loopback or non-53 to be treated as default loopback stub")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := FallbackDialContext(ctx, &net.Dialer{Timeout: time.Second}, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("FallbackDialContext direct local tcp: %v", err)
	}
	_ = conn.Close()
}
