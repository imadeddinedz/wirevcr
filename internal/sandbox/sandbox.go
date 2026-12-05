//go:build !js && !wasm

// Package sandbox implements Plane-A workspace snapshot capture, disposable CoW
// clone materialization, out-of-band secret cloaked process launching, proxy env
// wiring, and post-run filesystem diff extraction for `wirevcr record` & `wrap`.
package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/cassette"
	"github.com/imadeddinedz/wirevcr/internal/platform"
	"github.com/imadeddinedz/wirevcr/internal/proxy"
	"github.com/imadeddinedz/wirevcr/internal/security"
	"github.com/imadeddinedz/wirevcr/internal/types"
	"github.com/imadeddinedz/wirevcr/internal/vfs"
)

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"target":       true,
	".next":        true,
	"dist":         true,
	"build":        true,
	"__pycache__":  true,
	".venv":        true,
	".wirevcr":     true,
}

// WrapConfig configures an isolated CLI run recorded or replayed by WireVCR.
type WrapConfig struct {
	Command        string
	Args           []string
	Workspace      string
	Harness        string
	SandboxCopy    bool // if true, clones Workspace into a disposable temp dir before executing
	Policy         types.PolicyConfig
	Secrets        map[string]string
	ReplayCassette *types.Cassette
	Stdout         io.Writer
	Stderr         io.Writer
}

// WrapResult captures the finalized Cassette, CoW changes, and child exit code.
type WrapResult struct {
	Cassette    *types.Cassette
	ExitCode    int
	SandboxDir  string
	VFSDiffs    []types.VFSDiffEntry
	UnifiedDiff string
}

// CaptureWorkspaceSnapshot snapshots UTF-8 source files into content-addressed VFS blobs
// while redacting .env / credential files so host secrets never leak into cassettes.
func CaptureWorkspaceSnapshot(root string, maxFileBytes, maxTotalBytes int64) ([]types.FileEntry, map[string]string, error) {
	if root == "" {
		return nil, nil, nil
	}
	if maxFileBytes <= 0 {
		maxFileBytes = 256 * 1024
	}
	if maxTotalBytes <= 0 {
		maxTotalBytes = 8 * 1024 * 1024
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, err
	}

	var entries []types.FileEntry
	blobs := make(map[string]string)
	var totalBytes int64

	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil || d == nil {
			return nil
		}
		base := d.Name()
		if d.IsDir() {
			if skipDirs[base] && path != absRoot {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileBytes {
			return nil
		}
		if totalBytes+info.Size() > maxTotalBytes {
			return nil
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)

		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		// Never snapshot raw binary blobs or raw secret files into VFS blobs.
		if isLikelyBinary(raw) {
			sum := sha256HexBytes(raw)
			entries = append(entries, types.FileEntry{Path: rel, SHA256: sum, Size: int64(len(raw)), Binary: true})
			return nil
		}
		if isSecretFilename(rel) {
			redacted := "[REDACTED SECRET FILE IN SNAPSHOT: " + rel + "]\n"
			raw = []byte(redacted)
		} else {
			scrubbed, _ := security.RedactText(string(raw))
			raw = []byte(scrubbed)
		}

		sum := sha256HexBytes(raw)
		blobs[sum] = string(raw)
		entries = append(entries, types.FileEntry{
			Path:   rel,
			SHA256: sum,
			Size:   int64(len(raw)),
			Mode:   uint32(info.Mode().Perm()),
		})
		totalBytes += int64(len(raw))
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, blobs, nil
}

// RunWrapped executes cfg.Command under the WireVCR wire proxy, optional Plane-A
// CoW workspace clone, cloaked environment variables, and CA trust env vars.
func RunWrapped(ctx context.Context, cfg WrapConfig) (*WrapResult, error) {
	if cfg.Command == "" {
		return nil, errors.New("sandbox: command is required")
	}
	if cfg.Policy.DefaultHostMode == "" {
		cfg.Policy = types.DefaultPolicy()
	}

	workDir := cfg.Workspace
	if workDir == "" {
		wd, _ := os.Getwd()
		workDir = wd
	}

	gitCommit := readGitHEAD(workDir)
	snapEntries, snapBlobs, _ := CaptureWorkspaceSnapshot(workDir, 0, 0)

	execDir := workDir
	sandboxDir := ""
	if cfg.SandboxCopy && workDir != "" {
		tmp, err := os.MkdirTemp("", "wirevcr-sandbox-*")
		if err != nil {
			return nil, fmt.Errorf("create sandbox dir: %w", err)
		}
		defer os.RemoveAll(tmp)
		if err := copyWorkspaceTree(workDir, tmp); err != nil {
			return nil, fmt.Errorf("populate sandbox dir: %w", err)
		}
		execDir = tmp
		sandboxDir = tmp
	}

	caDir := filepath.Join(platform.CacheDir(), "ca")
	localCA, err := platform.EnsureLocalCA(caDir)
	if err != nil {
		return nil, fmt.Errorf("ensure CA: %w", err)
	}

	secrets := collectVaultSecrets(cfg.Secrets)
	prx, err := proxy.Start(proxy.Config{
		LocalCA:        localCA,
		Policy:         cfg.Policy,
		Secrets:        secrets,
		ReplayCassette: cfg.ReplayCassette,
		Harness:        cfg.Harness,
		Workspace:      workDir,
		GitCommit:      gitCommit,
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = prx.Shutdown(shutCtx)
	}()

	vault := security.NewCloakVault(secrets, cfg.Policy)
	childEnv := buildChildEnv(os.Environ(), secrets, vault, prx.URL(), localCA.CACertPath())

	cmd := exec.CommandContext(ctx, cfg.Command, cfg.Args...)
	cmd.Dir = execDir
	cmd.Env = childEnv
	cmd.Stdout = cfg.Stdout
	cmd.Stderr = cfg.Stderr

	exitCode := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return nil, err
		}
	}

	cass := prx.SnapshotCassette()
	cass.Workspace = workDir
	cass.GitCommit = gitCommit
	cass.VFSSnapshot = snapEntries
	cass.VFSBlobs = snapBlobs
	cassette.FinalizeSummary(cass)

	var vfsDiffs []types.VFSDiffEntry
	var unified string
	if cfg.SandboxCopy && execDir != "" {
		afterEntries, afterBlobs, _ := CaptureWorkspaceSnapshot(execDir, 0, 0)
		cow := vfs.NewFromCassette(cass)
		afterSet := make(map[string]bool, len(afterEntries))
		for _, ae := range afterEntries {
			afterSet[ae.Path] = true
			if text, ok := afterBlobs[ae.SHA256]; ok {
				_ = cow.WriteFile(ae.Path, []byte(text))
			}
		}
		for _, be := range snapEntries {
			if !afterSet[be.Path] {
				_ = cow.Delete(be.Path)
			}
		}
		vfsDiffs, unified = cow.Changes()
	}

	return &WrapResult{
		Cassette:    cass,
		ExitCode:    exitCode,
		SandboxDir:  sandboxDir,
		VFSDiffs:    vfsDiffs,
		UnifiedDiff: unified,
	}, nil
}

func buildChildEnv(baseEnv []string, secrets map[string]string, vault *security.CloakVault, proxyURL, caPath string) []string {
	merged := make([]string, 0, len(baseEnv)+len(secrets))
	present := make(map[string]bool, len(baseEnv))
	for _, entry := range baseEnv {
		if k, _, ok := strings.Cut(entry, "="); ok {
			present[k] = true
		}
		merged = append(merged, entry)
	}
	sKeys := make([]string, 0, len(secrets))
	for k := range secrets {
		if !present[k] {
			sKeys = append(sKeys, k)
		}
	}
	sort.Strings(sKeys)
	for _, k := range sKeys {
		merged = append(merged, k+"="+secrets[k])
	}
	sanitized := vault.SanitizeEnvMap(merged)
	overrides := map[string]string{
		"ANTHROPIC_BASE_URL":    proxyURL,
		"OPENAI_BASE_URL":       proxyURL + "/v1",
		"GEMINI_API_BASE_URL":   proxyURL,
		"HTTPS_PROXY":           proxyURL,
		"HTTP_PROXY":            proxyURL,
		"NODE_EXTRA_CA_CERTS":   caPath,
		"SSL_CERT_FILE":         caPath,
		"REQUESTS_CA_BUNDLE":    caPath,
		"WIREVCR_CA_CERT":       caPath,
		"WIREVCR_PROXY_URL":     proxyURL,
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(sanitized)+len(overrides))
	for _, entry := range sanitized {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if v, ov := overrides[k]; ov {
				out = append(out, k+"="+v)
				seen[k] = true
				continue
			}
		}
		out = append(out, entry)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

func collectVaultSecrets(explicit map[string]string) map[string]string {
	out := make(map[string]string)
	for k, v := range explicit {
		if v != "" {
			out[k] = v
		}
	}
	for _, envKey := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GITHUB_TOKEN", "GH_TOKEN"} {
		if v := os.Getenv(envKey); v != "" {
			if _, exists := out[envKey]; !exists {
				out[envKey] = v
			}
		}
	}
	return out
}

func copyWorkspaceTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil || d == nil {
			return nil
		}
		rel, err := filepath.Rel(src, path)
		if err != nil || rel == "." {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 2*1024*1024 {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dst, rel)), 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), data, info.Mode().Perm())
	})
}

func readGitHEAD(dir string) string {
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--short", "HEAD")
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func isLikelyBinary(b []byte) bool {
	limit := len(b)
	if limit > 1024 {
		limit = 1024
	}
	return bytes.IndexByte(b[:limit], 0) >= 0
}

func isSecretFilename(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	lower := strings.ToLower(rel)
	return base == ".env" || strings.HasPrefix(base, ".env.") ||
		strings.Contains(lower, "settings.local.json") ||
		strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key")
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
