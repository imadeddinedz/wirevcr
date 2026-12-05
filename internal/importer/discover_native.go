//go:build !js && !wasm

package importer

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DiscoverLocalSessions scans local home directories for Claude Code, Codex,
// Gemini CLI, OpenCode, and Antigravity transcripts, sorted newest-first.
func DiscoverLocalSessions() ([]DiscoveredSession, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("HOME")
	}
	if home == "" {
		return nil, err
	}
	return discoverSessionsInHome(home), nil
}

func discoverSessionsInHome(home string) []DiscoveredSession {
	var sessions []DiscoveredSession
	seenPaths := make(map[string]bool)

	addSession := func(harness, id, p, project string, info fs.FileInfo) {
		if info == nil || info.IsDir() || info.Size() == 0 {
			return
		}
		clean := filepath.Clean(p)
		if seenPaths[clean] {
			return
		}
		seenPaths[clean] = true
		sessions = append(sessions, DiscoveredSession{
			Harness:      harness,
			ID:           id,
			Path:         clean,
			Project:      project,
			SizeBytes:    info.Size(),
			ModifiedUnix: info.ModTime().Unix(),
		})
	}

	// 1. Claude Code: ~/.claude/projects/<project>/<session>.jsonl
	claudeRoot := filepath.Join(home, ".claude", "projects")
	if entries, err := os.ReadDir(claudeRoot); err == nil {
		for _, proj := range entries {
			if !proj.IsDir() {
				continue
			}
			projDir := filepath.Join(claudeRoot, proj.Name())
			files, err := os.ReadDir(projDir)
			if err != nil {
				continue
			}
			for _, f := range files {
				if f.IsDir() || !strings.HasSuffix(f.Name(), ".jsonl") {
					continue
				}
				info, err := f.Info()
				if err != nil {
					continue
				}
				id := strings.TrimSuffix(f.Name(), ".jsonl")
				addSession("claude", id, filepath.Join(projDir, f.Name()), proj.Name(), info)
			}
		}
	}

	// 2. Codex CLI: ~/.codex/sessions/**/*.jsonl
	codexRoot := filepath.Join(home, ".codex", "sessions")
	_ = filepath.WalkDir(codexRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".jsonl") {
			if info, err := d.Info(); err == nil {
				id := strings.TrimSuffix(d.Name(), ".jsonl")
				addSession("codex", id, p, "codex", info)
			}
		}
		return nil
	})

	// 3. Gemini CLI: ~/.gemini/tmp/<projectHash>/chats/session-*.json
	geminiRoot := filepath.Join(home, ".gemini", "tmp")
	if entries, err := os.ReadDir(geminiRoot); err == nil {
		for _, proj := range entries {
			if !proj.IsDir() {
				continue
			}
			chatsDir := filepath.Join(geminiRoot, proj.Name(), "chats")
			files, err := os.ReadDir(chatsDir)
			if err != nil {
				continue
			}
			for _, f := range files {
				if f.IsDir() || !strings.HasPrefix(f.Name(), "session-") || !strings.HasSuffix(f.Name(), ".json") {
					continue
				}
				if info, err := f.Info(); err == nil {
					id := strings.TrimSuffix(f.Name(), ".json")
					addSession("gemini", id, filepath.Join(chatsDir, f.Name()), proj.Name(), info)
				}
			}
		}
	}

	// 4. OpenCode: ~/.local/share/opencode/opencode.db and storage/session/*/*.json
	openCodeRoot := filepath.Join(home, ".local", "share", "opencode")
	if info, err := os.Stat(filepath.Join(openCodeRoot, "opencode.db")); err == nil {
		addSession("opencode", "opencode-db", filepath.Join(openCodeRoot, "opencode.db"), "opencode", info)
	}
	openCodeSessions := filepath.Join(openCodeRoot, "storage", "session")
	_ = filepath.WalkDir(openCodeSessions, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".json") {
			if info, err := d.Info(); err == nil {
				id := strings.TrimSuffix(d.Name(), ".json")
				proj := filepath.Base(filepath.Dir(p))
				addSession("opencode", id, p, proj, info)
			}
		}
		return nil
	})

	// 5. Antigravity: ~/.gemini/antigravity*/brain/<id>/.system_generated/logs/transcript.jsonl
	for _, agDir := range []string{"antigravity", "antigravity-app"} {
		brainRoot := filepath.Join(home, ".gemini", agDir, "brain")
		entries, err := os.ReadDir(brainRoot)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			tp := filepath.Join(brainRoot, e.Name(), ".system_generated", "logs", "transcript.jsonl")
			if info, err := os.Stat(tp); err == nil {
				addSession("antigravity", e.Name(), tp, "antigravity", info)
			}
		}
	}

	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].ModifiedUnix != sessions[j].ModifiedUnix {
			return sessions[i].ModifiedUnix > sessions[j].ModifiedUnix
		}
		return sessions[i].Path < sessions[j].Path
	})

	return sessions
}
