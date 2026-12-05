# wirevcr (npm wrapper)

Portable Node.js wrapper for [`imadeddinedz/wirevcr`](https://github.com/imadeddinedz/wirevcr) — the single-binary AI coding-agent & MCP flight recorder, Copy-on-Write VFS sandbox replay engine, Needleman-Wunsch differ, and capability firewall.

```bash
npx wirevcr discover
npx wirevcr inspect
```

Resolves `WIREVCR_BIN`, an existing `wirevcr` binary on `PATH`, or downloads & SHA-256 verifies the matching OS/CPU release binary from GitHub Releases into `~/.cache/wirevcr/npm/`.
