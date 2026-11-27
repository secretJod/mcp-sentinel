# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - unreleased

### Added
- `scan`, `pin` and `rules` commands.
- Loader for JSON-RPC responses, `tools/list` results, bare tool lists and multi-server snapshots.
- `--stdio` mode that asks a local stdio server for its tool list.
- Text rules (`MCPS-TXT-*`) and structural rules (`MCPS-STR-*`).
- Lockfile pinning with `MCPS-LOCK-001..003` for added, changed and removed tools.
- Text, JSON and SARIF 2.1.0 output; exit codes 0 / 1 / 2.
