# Changelog

All notable changes to Keel will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

Initial public release of Keel — a fast, local-first SSH client for macOS and Windows with an encrypted vault, Rust core, Tauri 2 shells, and Svelte 5 + xterm.js UI.

### Added

- **Encrypted vault**: local vault encrypted with XChaCha20-Poly1305; vault key wrapped with your master password (Argon2id) and a recovery key. Saved passwords and private keys are never sent back to the UI.
- **Native SSH client**: built on `russh` with the `ring` crypto backend, tabbed xterm.js terminals, unknown host key approval, changed host key warnings, and quick reconnect on Enter after a session closes.
- **Smart sign-in & SSH config import**: `Automatic` mode follows `ssh` behavior (keyless login such as Tailscale SSH, key files from `~/.ssh/config`, then the SSH agent). Supports `Host` aliases and one-click SSH config import.
- **Key management**: generate, paste, import from file, or drag and drop SSH private keys, with one-click public key copying.
- **Groups & inheritance**: organize hosts into nested groups with inherited username, port, sign-in method, and macOS session settings (`host` → `group` → `parent groups` → `~/.ssh/config`).
- **Auto-lock & manual lock**: configurable inactivity auto-lock (15 minutes by default) hides the app while keeping sessions alive; manual lock closes active sessions.
- **Mosh & tmux (macOS)**: optional persistent `keel` tmux session shared across tabs to the same host, and Mosh support for surviving sleep and network changes.
- **Snippets**: save reusable commands and paste or run them straight from the collapsible terminal side panel.
- **Optional self-hosted sync server (`keel-server`)**: stores one encrypted vault per account with optimistic concurrency, version history, account reset, Docker deployment behind a reverse proxy, and either token-based or OIDC sign-in. Syncs on unlock, after each change, and every minute.
- **End-to-end encrypted sharing**: share hosts or groups by email on OIDC-backed sync servers using signed updates, single-use invite codes (7-day expiry, email-bound), per-user managed SSH keys, and tagged `authorized_keys` entries (`keel:<email>`) with automatic backup (`authorized_keys.keel-backup`).
- **Cross-platform builds & releases**: GitHub Actions CI (`ui` build, tests, clippy), macOS (`.dmg`, Apple Silicon) and Windows (`.exe` NSIS installer) release packaging with `SHA256SUMS.txt`.
- **Keyboard shortcuts & macOS menu bar**: shortcuts for tabs, navigation, sidebar collapse, snippets, lock, and terminal copy/paste.
