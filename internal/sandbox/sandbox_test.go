//go:build !js && !wasm

package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureSnapshotRedactsEnvAndRunWrappedIsolatesSandbox(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("STRIPE_KEY=sk_live_verySecret1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, blobs, err := CaptureWorkspaceSnapshot(dir, 0, 0)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %+v", entries)
	}
	for _, b := range blobs {
		if strings.Contains(b, "sk_live_") {
			t.Fatalf("host .env secret leaked into snapshot blob: %s", b)
		}
	}

	// Execute a mutating command inside SandboxCopy=true and assert original file stays untouched!
	var stdout, stderr bytes.Buffer
	res, err := RunWrapped(context.Background(), WrapConfig{
		Command:     "sh",
		Args:        []string{"-c", "echo 'hacked' > main.go && echo $OPENAI_API_KEY && echo $ANTHROPIC_BASE_URL"},
		Workspace:   dir,
		SandboxCopy: true,
		Secrets:     map[string]string{"OPENAI_API_KEY": "sk-proj-RealHostSecret999999999999"},
		Stdout:      &stdout,
		Stderr:      &stderr,
	})
	if err != nil {
		t.Fatalf("RunWrapped failed: %v stderr=%s", err, stderr.String())
	}
	if res.ExitCode != 0 {
		t.Fatalf("unexpected exit code %d: stderr=%s", res.ExitCode, stderr.String())
	}
	if strings.Contains(stdout.String(), "RealHostSecret") {
		t.Fatalf("real secret exposed inside wrapped child env: %s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "VCR_SECRET_") || !strings.Contains(stdout.String(), "http://127.0.0.1:") {
		t.Fatalf("expected cloaked token & local proxy URL in child env, got: %s", stdout.String())
	}
	// Host main.go MUST be untouched!
	orig, _ := os.ReadFile(filepath.Join(dir, "main.go"))
	if strings.Contains(string(orig), "hacked") {
		t.Fatalf("host workspace was mutated despite SandboxCopy=true")
	}
	// Sandbox CoW diff MUST report the mutation!
	if len(res.VFSDiffs) == 0 || !strings.Contains(res.UnifiedDiff, "+hacked") {
		t.Fatalf("expected sandbox diff showing +hacked, got diffs=%+v patch=\n%s", res.VFSDiffs, res.UnifiedDiff)
	}
}
