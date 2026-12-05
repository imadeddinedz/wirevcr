// Package vfs implements the WASM-clean in-memory Copy-on-Write virtual
// filesystem (CoWFS) and the 4-rung offline replay engine for WireVCR.
package vfs

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/imadeddinedz/wirevcr/internal/types"
)

// GrepHit represents one line-level match returned by CoWFS.Grep.
type GrepHit struct {
	File string
	Line int
	Text string
}

type vfsFile struct {
	data   []byte
	mode   fs.FileMode
	binary bool
}

// CoWFS is an in-memory Copy-on-Write filesystem layered over an immutable
// base snapshot with upperdir writes, whiteouts for deletions, and a ledger
// for blocked out-of-sandbox mutations.
type CoWFS struct {
	mu        sync.RWMutex
	base      map[string]vfsFile
	upper     map[string]vfsFile
	whiteouts map[string]bool
	blocked   []types.VFSDiffEntry
}

var (
	_ fs.FS         = (*CoWFS)(nil)
	_ fs.ReadDirFS  = (*CoWFS)(nil)
	_ fs.StatFS     = (*CoWFS)(nil)
	_ fs.ReadFileFS = (*CoWFS)(nil)
)

// NewFromCassette initializes a CoWFS from a Cassette's VFSSnapshot and VFSBlobs.
func NewFromCassette(c *types.Cassette) *CoWFS {
	fsys := &CoWFS{
		base:      make(map[string]vfsFile),
		upper:     make(map[string]vfsFile),
		whiteouts: make(map[string]bool),
	}
	if c == nil {
		return fsys
	}
	for _, entry := range c.VFSSnapshot {
		clean, err := normalizeRelPath(entry.Path)
		if err != nil || clean == "" || clean == "." {
			continue
		}
		rawStr := c.VFSBlobs[entry.SHA256]
		var data []byte
		if entry.Binary && rawStr != "" {
			if decoded, decErr := base64.StdEncoding.DecodeString(rawStr); decErr == nil {
				data = decoded
			} else {
				data = []byte(rawStr)
			}
		} else {
			data = []byte(rawStr)
		}
		mode := fs.FileMode(entry.Mode)
		if mode == 0 {
			mode = 0o644
		}
		fsys.base[clean] = vfsFile{
			data:   data,
			mode:   mode & fs.ModePerm,
			binary: entry.Binary || bytes.IndexByte(data, 0) >= 0,
		}
	}
	return fsys
}

// NewFromFiles initializes a CoWFS from an in-memory map of relative paths to file bytes.
func NewFromFiles(files map[string][]byte) *CoWFS {
	fsys := &CoWFS{
		base:      make(map[string]vfsFile, len(files)),
		upper:     make(map[string]vfsFile),
		whiteouts: make(map[string]bool),
	}
	for p, data := range files {
		clean, err := normalizeRelPath(p)
		if err != nil || clean == "" || clean == "." {
			continue
		}
		cp := append([]byte(nil), data...)
		fsys.base[clean] = vfsFile{
			data:   cp,
			mode:   0o644,
			binary: bytes.IndexByte(cp, 0) >= 0,
		}
	}
	return fsys
}

// Open implements fs.FS.
func (c *CoWFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	if name == "." {
		entries := c.readDirLocked(".")
		return &cowDir{name: ".", entries: entries}, nil
	}

	if f, ok := c.lookupLocked(name); ok {
		return &cowFile{
			name:   path.Base(name),
			data:   append([]byte(nil), f.data...),
			mode:   f.mode,
			reader: bytes.NewReader(f.data),
		}, nil
	}

	if c.isDirLocked(name) {
		entries := c.readDirLocked(name)
		return &cowDir{name: path.Base(name), entries: entries}, nil
	}

	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

// Stat implements fs.StatFS.
func (c *CoWFS) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	if name == "." {
		return cowFileInfo{name: ".", isDir: true, mode: fs.ModeDir | 0o755}, nil
	}
	if f, ok := c.lookupLocked(name); ok {
		return cowFileInfo{
			name: path.Base(name),
			size: int64(len(f.data)),
			mode: f.mode,
		}, nil
	}
	if c.isDirLocked(name) {
		return cowFileInfo{
			name:  path.Base(name),
			isDir: true,
			mode:  fs.ModeDir | 0o755,
		}, nil
	}
	return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
}

// ReadDir implements fs.ReadDirFS.
func (c *CoWFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	if name != "." && !c.isDirLocked(name) {
		if _, ok := c.lookupLocked(name); ok {
			return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
		}
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	return c.readDirLocked(name), nil
}

// ReadFile reads the named file from the CoW view.
func (c *CoWFS) ReadFile(name string) ([]byte, error) {
	clean, err := normalizeRelPath(name)
	if err != nil || clean == "" || clean == "." {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrInvalid}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	f, ok := c.lookupLocked(clean)
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
	}
	return append([]byte(nil), f.data...), nil
}

// WriteFile writes data into the CoW upperdir without mutating the base snapshot or real disk.
func (c *CoWFS) WriteFile(name string, data []byte) error {
	clean, err := normalizeRelPath(name)
	if err != nil || clean == "" || clean == "." {
		return &fs.PathError{Op: "write", Path: name, Err: fs.ErrInvalid}
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	cp := append([]byte(nil), data...)
	delete(c.whiteouts, clean)
	c.upper[clean] = vfsFile{
		data:   cp,
		mode:   0o644,
		binary: bytes.IndexByte(cp, 0) >= 0,
	}
	return nil
}

// Delete removes a file from the CoW view using whiteouts for base snapshot entries.
func (c *CoWFS) Delete(name string) error {
	clean, err := normalizeRelPath(name)
	if err != nil || clean == "" || clean == "." {
		return &fs.PathError{Op: "remove", Path: name, Err: fs.ErrInvalid}
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.lookupLocked(clean); !ok {
		return &fs.PathError{Op: "remove", Path: name, Err: fs.ErrNotExist}
	}
	delete(c.upper, clean)
	if _, inBase := c.base[clean]; inBase {
		c.whiteouts[clean] = true
	}
	return nil
}

// Glob returns sorted file paths matching pattern (supports standard path.Match and ** globs).
func (c *CoWFS) Glob(pattern string) ([]string, error) {
	cleanPat := strings.ReplaceAll(strings.TrimSpace(pattern), "\\", "/")
	cleanPat = strings.TrimPrefix(cleanPat, "./")
	cleanPat = strings.TrimPrefix(cleanPat, "/")
	if cleanPat == "" {
		return nil, path.ErrBadPattern
	}

	c.mu.RLock()
	files := c.sortedLivePathsLocked()
	c.mu.RUnlock()

	var matches []string
	for _, p := range files {
		ok, err := matchGlob(cleanPat, p)
		if err != nil {
			return nil, err
		}
		if ok {
			matches = append(matches, p)
		}
	}
	return matches, nil
}

// Grep searches text files under pathPrefix matching the regular expression pattern.
func (c *CoWFS) Grep(pattern string, pathPrefix string) ([]GrepHit, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("vfs: invalid grep pattern: %w", err)
	}

	prefix := strings.ReplaceAll(strings.TrimSpace(pathPrefix), "\\", "/")
	prefix = strings.TrimPrefix(prefix, "./")
	prefix = strings.TrimPrefix(prefix, "/")
	if prefix == "." {
		prefix = ""
	}
	if strings.HasPrefix(prefix, "..") {
		return nil, &fs.PathError{Op: "grep", Path: pathPrefix, Err: fs.ErrInvalid}
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	files := c.sortedLivePathsLocked()
	var hits []GrepHit
	for _, p := range files {
		if prefix != "" {
			cleanPrefix := strings.TrimSuffix(prefix, "/")
			if p != cleanPrefix && !strings.HasPrefix(p, cleanPrefix+"/") {
				continue
			}
		}
		f, ok := c.lookupLocked(p)
		if !ok || f.binary || bytes.IndexByte(f.data, 0) >= 0 {
			continue
		}
		lines := strings.Split(string(f.data), "\n")
		for idx, line := range lines {
			// Avoid trailing empty element after final newline.
			if idx == len(lines)-1 && line == "" {
				continue
			}
			cleanLine := strings.TrimSuffix(line, "\r")
			if re.MatchString(cleanLine) {
				hits = append(hits, GrepHit{
					File: p,
					Line: idx + 1,
					Text: cleanLine,
				})
			}
		}
	}
	return hits, nil
}

// RecordBlocked appends a blocked mutation attempt to the CoW blocked ledger.
func (c *CoWFS) RecordBlocked(filePath, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	display := strings.TrimSpace(filePath)
	if clean, err := normalizeRelPath(filePath); err == nil && clean != "" && clean != "." {
		display = clean
	}
	c.blocked = append(c.blocked, types.VFSDiffEntry{
		Op:     "blocked",
		Path:   display,
		Reason: reason,
	})
}

// Changes computes all CoW mutations (create, modify, delete, blocked) and a unified git-style patch.
func (c *CoWFS) Changes() ([]types.VFSDiffEntry, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	pathSet := make(map[string]struct{})
	for p := range c.upper {
		pathSet[p] = struct{}{}
	}
	for p := range c.whiteouts {
		pathSet[p] = struct{}{}
	}

	paths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var entries []types.VFSDiffEntry
	var patchBuf strings.Builder

	for _, p := range paths {
		if c.whiteouts[p] {
			if baseFile, ok := c.base[p]; ok {
				patch := buildUnifiedPatch(p, string(baseFile.data), "", "delete")
				entries = append(entries, types.VFSDiffEntry{
					Op:       "delete",
					Path:     p,
					OldBytes: len(baseFile.data),
					NewBytes: 0,
					Patch:    patch,
				})
				patchBuf.WriteString(patch)
			}
			continue
		}

		upFile, inUpper := c.upper[p]
		if !inUpper {
			continue
		}
		baseFile, inBase := c.base[p]
		if !inBase {
			patch := buildUnifiedPatch(p, "", string(upFile.data), "create")
			entries = append(entries, types.VFSDiffEntry{
				Op:       "create",
				Path:     p,
				OldBytes: 0,
				NewBytes: len(upFile.data),
				Patch:    patch,
			})
			patchBuf.WriteString(patch)
			continue
		}
		if !bytes.Equal(baseFile.data, upFile.data) {
			patch := buildUnifiedPatch(p, string(baseFile.data), string(upFile.data), "modify")
			entries = append(entries, types.VFSDiffEntry{
				Op:       "modify",
				Path:     p,
				OldBytes: len(baseFile.data),
				NewBytes: len(upFile.data),
				Patch:    patch,
			})
			patchBuf.WriteString(patch)
		}
	}

	entries = append(entries, c.blocked...)
	return entries, patchBuf.String()
}

func (c *CoWFS) lookupLocked(clean string) (vfsFile, bool) {
	if c.whiteouts[clean] {
		return vfsFile{}, false
	}
	if f, ok := c.upper[clean]; ok {
		return f, true
	}
	f, ok := c.base[clean]
	return f, ok
}

func (c *CoWFS) sortedLivePathsLocked() []string {
	seen := make(map[string]struct{}, len(c.base)+len(c.upper))
	for p := range c.base {
		if !c.whiteouts[p] {
			seen[p] = struct{}{}
		}
	}
	for p := range c.upper {
		if !c.whiteouts[p] {
			seen[p] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (c *CoWFS) isDirLocked(dir string) bool {
	prefix := dir + "/"
	for _, p := range c.sortedLivePathsLocked() {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func (c *CoWFS) readDirLocked(dir string) []fs.DirEntry {
	prefix := ""
	if dir != "." {
		prefix = dir + "/"
	}

	children := make(map[string]fs.DirEntry)
	for _, p := range c.sortedLivePathsLocked() {
		if prefix != "" && !strings.HasPrefix(p, prefix) {
			continue
		}
		rest := strings.TrimPrefix(p, prefix)
		if rest == "" {
			continue
		}
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			sub := rest[:slash]
			if _, exists := children[sub]; !exists {
				children[sub] = cowDirEntry{
					info: cowFileInfo{
						name:  sub,
						isDir: true,
						mode:  fs.ModeDir | 0o755,
					},
				}
			}
		} else {
			f, _ := c.lookupLocked(p)
			children[rest] = cowDirEntry{
				info: cowFileInfo{
					name: rest,
					size: int64(len(f.data)),
					mode: f.mode,
				},
			}
		}
	}

	names := make([]string, 0, len(children))
	for name := range children {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]fs.DirEntry, 0, len(names))
	for _, name := range names {
		out = append(out, children[name])
	}
	return out
}

func normalizeRelPath(raw string) (string, error) {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	for strings.HasPrefix(s, "/") {
		s = strings.TrimPrefix(s, "/")
	}
	s = strings.TrimPrefix(s, "./")
	if s == "" {
		return ".", nil
	}
	cleaned := path.Clean(s)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fs.ErrInvalid
	}
	return cleaned, nil
}

func matchGlob(pattern, filePath string) (bool, error) {
	patSegs := strings.Split(pattern, "/")
	pathSegs := strings.Split(filePath, "/")
	// Validate every non-** segment syntax upfront so bad patterns always return error.
	for _, seg := range patSegs {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return false, err
		}
	}
	return matchSegments(patSegs, pathSegs)
}

func matchSegments(patSegs, pathSegs []string) (bool, error) {
	if len(patSegs) == 0 {
		return len(pathSegs) == 0, nil
	}
	if patSegs[0] == "**" {
		// Collapse consecutive ** segments.
		for len(patSegs) > 1 && patSegs[1] == "**" {
			patSegs = patSegs[1:]
		}
		if len(patSegs) == 1 {
			return true, nil
		}
		for i := 0; i <= len(pathSegs); i++ {
			ok, err := matchSegments(patSegs[1:], pathSegs[i:])
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
		return false, nil
	}
	if len(pathSegs) == 0 {
		return false, nil
	}
	ok, err := path.Match(patSegs[0], pathSegs[0])
	if err != nil || !ok {
		return false, err
	}
	return matchSegments(patSegs[1:], pathSegs[1:])
}

func buildUnifiedPatch(filePath, oldText, newText, op string) string {
	var b strings.Builder
	oldLines := splitLines(oldText)
	newLines := splitLines(newText)

	switch op {
	case "create":
		fmt.Fprintf(&b, "--- /dev/null\n+++ b/%s\n", filePath)
		if len(newLines) > 0 {
			fmt.Fprintf(&b, "@@ -0,0 +1,%d @@\n", len(newLines))
			for _, l := range newLines {
				b.WriteByte('+')
				b.WriteString(l)
				b.WriteByte('\n')
			}
		}
		return b.String()
	case "delete":
		fmt.Fprintf(&b, "--- a/%s\n+++ /dev/null\n", filePath)
		if len(oldLines) > 0 {
			fmt.Fprintf(&b, "@@ -1,%d +0,0 @@\n", len(oldLines))
			for _, l := range oldLines {
				b.WriteByte('-')
				b.WriteString(l)
				b.WriteByte('\n')
			}
		}
		return b.String()
	default:
		fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", filePath, filePath)
		edits := diffLines(oldLines, newLines)
		oldStart := 1
		if len(oldLines) == 0 {
			oldStart = 0
		}
		newStart := 1
		if len(newLines) == 0 {
			newStart = 0
		}
		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", oldStart, len(oldLines), newStart, len(newLines))
		for _, e := range edits {
			b.WriteByte(e.op)
			b.WriteString(e.line)
			b.WriteByte('\n')
		}
		return b.String()
	}
}

type lineEdit struct {
	op   byte
	line string
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

func diffLines(a, b []string) []lineEdit {
	n, m := len(a), len(b)
	// Fallback to simple delete+add for huge files to keep O(n*m) bounded.
	if n*m > 250000 {
		out := make([]lineEdit, 0, n+m)
		for _, l := range a {
			out = append(out, lineEdit{op: '-', line: l})
		}
		for _, l := range b {
			out = append(out, lineEdit{op: '+', line: l})
		}
		return out
	}

	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var out []lineEdit
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			out = append(out, lineEdit{op: ' ', line: a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			out = append(out, lineEdit{op: '-', line: a[i]})
			i++
		} else {
			out = append(out, lineEdit{op: '+', line: b[j]})
			j++
		}
	}
	for i < n {
		out = append(out, lineEdit{op: '-', line: a[i]})
		i++
	}
	for j < m {
		out = append(out, lineEdit{op: '+', line: b[j]})
		j++
	}
	return out
}

type cowFile struct {
	name   string
	data   []byte
	mode   fs.FileMode
	reader *bytes.Reader
}

func (f *cowFile) Stat() (fs.FileInfo, error) {
	return cowFileInfo{name: f.name, size: int64(len(f.data)), mode: f.mode}, nil
}

func (f *cowFile) Read(p []byte) (int, error) {
	return f.reader.Read(p)
}

func (f *cowFile) Close() error {
	return nil
}

type cowDir struct {
	name    string
	entries []fs.DirEntry
	offset  int
}

func (d *cowDir) Stat() (fs.FileInfo, error) {
	return cowFileInfo{name: d.name, isDir: true, mode: fs.ModeDir | 0o755}, nil
}

func (d *cowDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.name, Err: fs.ErrInvalid}
}

func (d *cowDir) Close() error {
	return nil
}

func (d *cowDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		rem := d.entries[d.offset:]
		d.offset = len(d.entries)
		return rem, nil
	}
	if d.offset >= len(d.entries) {
		return nil, io.EOF
	}
	end := d.offset + n
	if end > len(d.entries) {
		end = len(d.entries)
	}
	slice := d.entries[d.offset:end]
	d.offset = end
	return slice, nil
}

type cowFileInfo struct {
	name  string
	size  int64
	mode  fs.FileMode
	isDir bool
}

func (fi cowFileInfo) Name() string       { return fi.name }
func (fi cowFileInfo) Size() int64        { return fi.size }
func (fi cowFileInfo) Mode() fs.FileMode  { return fi.mode }
func (fi cowFileInfo) ModTime() time.Time { return time.Time{} }
func (fi cowFileInfo) IsDir() bool        { return fi.isDir }
func (fi cowFileInfo) Sys() any           { return nil }

type cowDirEntry struct {
	info cowFileInfo
}

func (de cowDirEntry) Name() string               { return de.info.Name() }
func (de cowDirEntry) IsDir() bool                { return de.info.IsDir() }
func (de cowDirEntry) Type() fs.FileMode          { return de.info.Mode().Type() }
func (de cowDirEntry) Info() (fs.FileInfo, error) { return de.info, nil }
