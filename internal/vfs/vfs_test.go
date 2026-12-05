package vfs

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

func TestCoWFSReadWriteGlobGrepPatch(t *testing.T) {
	cow := NewFromFiles(map[string][]byte{
		"src/main.go": []byte("package main\nfunc main() {\n\tprintln(\"v1\")\n}\n"),
		"README.md":   []byte("# WireVCR\nSafe CoW replay.\n"),
	})

	if _, err := fs.Stat(cow, "src/main.go"); err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	matches, err := cow.Glob("src/*.go")
	if err != nil || len(matches) != 1 || matches[0] != "src/main.go" {
		t.Fatalf("unexpected Glob: %v %v", matches, err)
	}
	hits, err := cow.Grep("Safe CoW", "")
	if err != nil || len(hits) != 1 || hits[0].File != "README.md" {
		t.Fatalf("unexpected Grep: %v %v", hits, err)
	}

	if err := cow.WriteFile("src/main.go", []byte("package main\nfunc main() {\n\tprintln(\"v2\")\n}\n")); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if err := cow.Delete("README.md"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	changes, patch := cow.Changes()
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes, got %d: %+v", len(changes), changes)
	}
	if !strings.Contains(patch, "-	println(\"v1\")") && !strings.Contains(patch, "-\\tprintln") && !strings.Contains(patch, "println(\"v2\")") {
		t.Fatalf("expected unified patch diff, got:\n%s", patch)
	}
}

func TestReplayEngineFourRungsAndSafety(t *testing.T) {
	c := &types.Cassette{
		Version: types.CassetteVersion,
		ID:      "vfs-replay-test",
		VFSSnapshot: []types.FileEntry{
			{Path: "app/auth.go", SHA256: "b1", Size: 20},
			{Path: "app/config.json", SHA256: "b2", Size: 21},
		},
		VFSBlobs: map[string]string{
			"b1": "package app\n// Auth\n",
			"b2": "{\"env\":\"sandbox\"}\n",
		},
		Turns: []types.Turn{
			{
				Index: 0,
				ToolCalls: []types.ToolCall{
					{
						CallID:  "orig-1",
						Kind:    "fs_read",
						Name:    "Read",
						RawArgs: `{"path":"app/auth.go"}`,
					},
					{
						CallID:   "orig-grep",
						Kind:     "fs_search",
						Name:     "Grep",
						RawArgs:  `{"pattern":"Auth","path":"app/auth.go"}`,
					},
				},
				ToolResults: []types.ToolResult{
					{CallID: "orig-1", RawOutput: "package app\n// Auth\n", OutputBytes: 20},
					{CallID: "orig-grep", RawOutput: "app/auth.go:2:// Auth", OutputBytes: 21},
				},
			},
		},
	}

	eng := NewReplayEngine(c, 0.5)

	rep := eng.ReplayTrajectory([]types.ToolCall{
		// Rung 1: Exact AST match
		{CallID: "r1", Kind: "fs_read", Name: "Read", RawArgs: `{"path":"app/auth.go"}`},
		// Rung 2: Divergent file read resolved safely from CoW snapshot
		{CallID: "r2", Kind: "fs_read", Name: "Read", RawArgs: `{"path":"app/config.json"}`},
		// Rung 2: Divergent in-memory CoW write
		{CallID: "r3", Kind: "fs_write", Name: "Write", RawArgs: `{"path":"app/new.txt","content":"hello cow\n"}`},
		// Rung 4: Destructive shell mutation trapped!
		{CallID: "r4", Kind: "shell", Name: "Bash", Command: "rm -rf /tmp/prod", RawArgs: `{"command":"rm -rf /tmp/prod"}`},
	})

	if rep.ExactHits != 1 {
		t.Fatalf("expected 1 exact hit, got %d (%+v)", rep.ExactHits, rep.Steps)
	}
	if rep.VFSHits < 2 {
		t.Fatalf("expected >=2 CoW VFS hits (read + write), got %d", rep.VFSHits)
	}
	if rep.BlockedCount != 1 {
		t.Fatalf("expected 1 sandbox block, got %d", rep.BlockedCount)
	}
	if !strings.Contains(rep.UnifiedPatch, "app/new.txt") {
		t.Fatalf("expected created file in patch, got:\n%s", rep.UnifiedPatch)
	}
}
