<div align="center">

<img src="docs/icon.svg" width="84" alt="Keel icon" />

# Keel

A fast, local-first SSH client with an encrypted vault, persistent sessions, and optional self-hosted sync.

[![CI](https://github.com/aria-dev/keel/actions/workflows/ci.yml/badge.svg)](https://github.com/aria-dev/keel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/aria-dev/keel)](https://github.com/aria-dev/keel/releases/latest)
[![License: MIT](https://img.shields.io/github/license/aria-dev/keel)](LICENSE)
![Platform: macOS | Windows](https://img.shields.io/badge/platform-macOS%20%7C%20Windows-111422)
![Built with Rust, Tauri 2, Svelte 5](https://img.shields.io/badge/built%20with-Rust%20%C2%B7%20Tauri%202%20%C2%B7%20Svelte%205-22c27d)

[Features](#features) · [Screenshots](#screenshots) · [Download](#download) · [Build](#build-from-source) · [Security](#security) · [Self-Hosting](server/README.md)

</div>

<p align="center">
  <img src="docs/screenshots/hosts.jpg" alt="Keel hosts view showing grouped servers, search bar, and sidebar navigation" width="900" />
</p>

## Features

- **Encrypted vault** — Hosts, keys, passwords, and snippets are stored in a local vault encrypted with XChaCha20-Poly1305. Unlock with your master password (Argon2id) or a recovery key.
- **Smart SSH** — Rust SSH engine (`russh`) with tabbed xterm.js terminals, `Automatic` sign-in matching `ssh`, one-click `~/.ssh/config` import, and strict host key verification.
- **Groups & inheritance** — Nest hosts inside groups that set default username, port, sign-in method, and session options so you configure shared settings once.
- **Persistent sessions (macOS)** — Keep work alive across disconnects, sleep, and network changes with built-in **tmux** and **Mosh** support.
- **Snippets** — Save frequently used commands and paste or run them straight from a slide-out side panel inside any open terminal tab.
- **Optional self-hosted sync** — Sync your encrypted vault across devices through your own `keel-server` instance over Tailscale or HTTPS, using token or OIDC sign-in.
- **End-to-end encrypted sharing** — Share hosts and groups by email without ever sharing passwords or private keys. Signed updates, single-use invite codes, and managed `authorized_keys` keep access explicit and revocable.

## Screenshots

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/terminal.jpg" alt="Tabbed SSH terminal with the Snippets side panel open" />
      <br />
      <sub><b>Terminal & Snippets</b> — Tabbed xterm.js sessions with one-click Paste and Run commands.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/group.jpg" alt="Group settings drawer with inherited SSH defaults" />
      <br />
      <sub><b>Group Inheritance</b> — Configure username, port, auth, Mosh, and tmux once per group.</sub>
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <img src="docs/screenshots/keys.jpg" alt="Keys view for generating, importing, and copying SSH keys" width="70%" />
      <br />
      <sub><b>Key Management</b> — Generate, paste, or drag in private keys and copy public keys in a click.</sub>
    </td>
  </tr>
</table>

## Download

Prebuilt desktop installers are published on [GitHub Releases](https://github.com/aria-dev/keel/releases/latest):

- **macOS (Apple Silicon):** `.dmg` disk image
- **Windows (x64):** `.exe` NSIS installer

> [!NOTE]
> macOS builds are currently ad-hoc signed. If Gatekeeper shows a warning after dragging Keel to `/Applications`, clear the quarantine attribute and open it again:
>
> ```sh
> xattr -cr /Applications/Keel.app
> ```

### Verify downloads

Each release includes `SHA256SUMS.txt` so you can verify your installer before running it:

```sh
# macOS
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

```powershell
# Windows (PowerShell)
Get-FileHash .\Keel_*_x64-setup.exe -Algorithm SHA256
```

## Architecture

Keel shares its Rust core and Svelte 5 UI across desktop shells.

| Folder | What it holds |
|---|---|
| `crates/keel-core` | Data model, group inheritance, and encrypted vault |
| `crates/keel-ssh` | SSH sessions (`russh` + `ring`), host keys, and key handling |
| `crates/keel-sync` | Sync client, encrypted document sealing, and signed sharing |
| `crates/keel-app` | Application state and commands shared by every platform |
| `ui` | Svelte 5 and xterm.js screens shared by every platform |
| `apps/macos` | macOS Tauri 2 shell, menu bar, and `.dmg` packaging |
| `apps/windows` | Windows Tauri 2 shell, config, and NSIS packaging |
| `server` | Optional self-hosted sync server (`keel-server`), Docker, and deploy scripts |

## Build from source

Requires **Rust 1.88+** and **Node.js 20.19+ or 22.12+**. Keel uses `russh` with the `ring` crypto backend, so no CMake or NASM is required.

Install frontend dependencies once:

```sh
npm install
```

| | macOS | Windows |
|---|---|---|
| Develop | `npm run mac` | `npm run windows` |
| Build installer | `npm run mac:build` | `npm run windows:build` |

- **Windows** also requires the Visual Studio Build Tools (C++ workload) and WebView2 (included on Windows 11). See [apps/windows/README.md](apps/windows/README.md) for `winget` setup commands.
- Packaged installers are written to `target/release/bundle/`.
- Run the full check (UI build, tests, and clippy with `-D warnings`):

```sh
npm run check
```

## Usage essentials

### Signing in

**Automatic** sign-in mirrors `ssh`: keyless login (such as Tailscale SSH), key files configured in `~/.ssh/config`, then the SSH agent. The host address can be a `Host` alias from your SSH config, and **Import SSH config** adds all configured hosts at once.

`ProxyJump` and `ProxyCommand` are not supported yet. Passphrase-protected key files work only through the SSH agent.

### Groups, locking, and reconnecting

A group can define a username, port, and sign-in method. Resolution follows this order: **host → group → parent groups → `~/.ssh/config`**.

Auto-lock (15 minutes by default) hides the app while keeping active sessions running; the **Lock** button closes them. Press **Enter** in a closed session to reconnect.

### Mosh and tmux (macOS only)

Enable either option on a host or a group:

- **tmux** attaches to a session named `keel` on the remote host so work survives disconnects. Multiple tabs to the same host share it. Requires `tmux` on the host.
- **Mosh** survives laptop sleep and network switches. Requires `brew install mosh` locally, `mosh-server` on the host, and UDP ports `60000–61000` open (already open over Tailscale). Mosh does not keep scrollback.

### Snippets

Save reusable commands under **Snippets**. Inside any terminal session, open the **Snippets** panel: **Paste** types the command into the terminal, and **Run** also presses Enter.

### Sharing

With an OIDC account sign-in on a self-hosted sync server, you can share a group or host by email. Passwords and private keys are never shared — each member signs in with their own credentials. Only the owner's changes reach others; local edits stay on your own devices until you choose **Reset to shared**. When the owner changes an address or port, or adds a host, your password or key is not sent there until you allow it.

1. The owner enters the recipient's email and sends them the **invite code** (for example, `7KQ4M-XD2PA-9RHTW-C5N8E-J3FVB`) outside Keel.
2. The recipient enters the code via the key button at the top right, and the host or group appears under **Shared** immediately.
3. Each invite code works once, lasts 7 days, and is bound to that email address.
4. Updates are signed so the sync server cannot forge them or roll them back, and typically arrive within about a minute.

Keel generates a dedicated SSH key per user for shared servers and keeps it in their vault. While the owner's app is open, it adds that key to `~/.ssh/authorized_keys` on each shared server (signing in the same way the owner does) and removes it when the member or share is removed. Managed lines are tagged `keel:<email>`, other entries are never touched, and the previous file is saved as `authorized_keys.keel-backup`. Already-open sessions are not terminated. The sync server must be at least as new as the app.

### Self-hosting sync

Devices can share one encrypted vault through your own `keel-server` instance (over Tailscale or behind an HTTPS reverse proxy). Keel syncs on unlock, after each change, and every minute. See [server/README.md](server/README.md) for deployment, Docker Compose, token/OIDC accounts, and backup details.

## Keyboard shortcuts

On macOS, these and additional actions are also available in the menu bar.

| Action | macOS | Windows |
|---|---|---|
| Close tab | `⌘W` | `Ctrl+Shift+W` |
| Collapse sidebar | `⌘B` | `Ctrl+Shift+B` |
| New host / group | `⌘N` / `⇧⌘N` | — |
| Hosts, Keys, Snippets, Sync | `⌘1` to `⌘4` | — |
| Previous / next tab | `⇧⌘[` / `⇧⌘]` | — |
| Snippet panel | `⇧⌘S` | — |
| Lock vault | `⌘L` | — |
| Copy / paste in terminal | `⌘C` / `⌘V` | `Ctrl+C` (with selection) or `Ctrl+Shift+C` / `Ctrl+V` |

## Security

- **Encryption at rest:** the vault is encrypted with **XChaCha20-Poly1305**. Its key is wrapped by your master password (**Argon2id**) and by a recovery key.
- **Secret isolation:** saved passwords and private keys are never sent back to the UI layer.
- **Host key verification:** unknown host keys require explicit approval, and changed host keys are flagged.
- **Vault file location:**
  - macOS: `~/Library/Application Support/dev.keel.app/vault.json`
  - Windows: `%APPDATA%\dev.keel.app\`

For vulnerability disclosures and security policy details, see [SECURITY.md](SECURITY.md).

## Roadmap

- SFTP file browser and transfer
- Local and remote port forwarding
- Keyboard-interactive (OTP) login
- SSH certificates
- Mosh and tmux outside macOS
- Mobile shells

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and follow our [Code of Conduct](CODE_OF_CONDUCT.md) before opening an issue or pull request.

## License

Keel is released under the [MIT License](LICENSE).
