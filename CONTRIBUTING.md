# Contributing to Keel

Thanks for helping improve Keel! This guide covers local setup, checks, and how changes flow into `main`.

## Code of Conduct

All contributors are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security Issues

Please do **not** open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) to report them privately.

## Prerequisites

- **Rust** 1.88+ (edition 2024, workspace resolver 3)
- **Node.js** 20.19+ or 22.12+ (CI uses Node 22)
- **Windows only**: Visual Studio 2022 Build Tools (C++ workload) and WebView2

## Project Layout

| Path | Description |
| --- | --- |
| `crates/keel-core` | Data model, encrypted vault, and share signing |
| `crates/keel-ssh` | SSH sessions, key handling, and mosh integration (macOS) |
| `crates/keel-sync` | Client-side sync and sharing protocol |
| `crates/keel-app` | Tauri commands shared across desktop platforms |
| `apps/macos`, `apps/windows` | Per-platform Tauri shell, config, and packaging |
| `ui` | Shared Svelte 5 + xterm.js frontend |
| `server` | Self-hosted `keel-server` sync backend and Docker setup |

## Local Development

Install JS dependencies once from the repository root:

```sh
npm ci
```

Run the desktop app in development mode:

```sh
npm run mac      # macOS
npm run windows  # Windows
```

Build installers locally:

```sh
npm run mac:build
npm run windows:build
```

## Checks & Formatting

Before opening a pull request, run:

```sh
npm run check
cargo fmt --all -- --check
npm test -w ui
```

On Linux without GTK/WebKit system packages, you can run the core/server crates directly:

```sh
cargo test -p keel-core -p keel-ssh -p keel-sync -p keel-server --locked
cargo clippy -p keel-core -p keel-ssh -p keel-sync -p keel-server --all-targets --locked -- -D warnings
```

`rustfmt.toml` sets `max_width = 120`. `.editorconfig` defines indentation and line endings (`LF`).

## Pull Requests

1. Fork or create a branch from `main`.
2. Keep changes focused and include tests for new logic or bug fixes.
3. Verify CI checks pass (UI, Rust fmt, Linux/macOS/Windows Rust checks, and Docker build).
4. Attach screenshots or short recordings for UI changes.
5. Never commit secrets, SSH keys, or personal vault files.

## Releases

Releases are driven by Git tags matching `vX.Y.Z`:

1. Update the version to `X.Y.Z` in:
   - `Cargo.toml` (`[workspace.package].version`)
   - `apps/macos/tauri.conf.json` (`version`)
   - `apps/windows/tauri.conf.json` (`version`)
2. Commit and push to `main`.
3. Create and push tag `vX.Y.Z` — `.github/workflows/release.yml` verifies all versions match, builds macOS `.dmg`, Windows NSIS `.exe`, and static Linux `keel-server`, generates `SHA256SUMS.txt`, and publishes the GitHub Release.
