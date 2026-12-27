# Tosh

A personal SSH client with an encrypted vault. Rust core, Tauri 2 shells, Svelte and xterm.js UI.

## Layout

| Folder | What it holds |
|---|---|
| `crates/tosh-core` | Data model and encrypted vault |
| `crates/tosh-ssh` | SSH sessions and key handling |
| `crates/tosh-app` | Commands shared by every platform |
| `ui` | Screens shared by every platform |
| `apps/{macos,windows,android,ios}` | Per-platform shell, config and packaging |
| `server` | Sync server, its build and deploy scripts |

## Build

Needs Rust 1.88+ and Node 20+. Run `npm install` once.

| | macOS | Windows |
|---|---|---|
| Develop | `npm run mac` | `npm run windows` |
| Installer | `npm run mac:build` | `npm run windows:build` |

Windows also needs the Visual Studio Build Tools (C++ workload) and WebView2.
Output goes to `target/release/bundle/`.

`npm run check` builds the UI, runs the tests and lints.

## Signing in

"Automatic" does what `ssh` does: keyless login (Tailscale SSH), key files from `~/.ssh/config`, then the SSH agent.
The address can be a `Host` name from your SSH config, and "Import SSH config" adds them all.
`ProxyJump` and `ProxyCommand` are not supported yet. Passphrase-protected key files work only through the agent.

## Groups, locking and reconnecting

A group can set a username, port and sign-in method. A host's own value wins, then its group's, then parent groups', then your SSH config.
Auto-lock (15 minutes by default) hides the app and keeps sessions running; the Lock button closes them.
Press Enter in a closed session to reconnect.

## Mosh and tmux (macOS only)

Set either on a host or a group.

- **tmux** attaches to a session named `tosh` on the host, so work survives a disconnect. Tabs to the same host share it. The host needs `tmux`.
- **Mosh** survives sleep and network changes. It needs `brew install mosh` here, `mosh-server` on the host and UDP ports 60000-61000 open (open already over Tailscale). Mosh keeps no scrollback.

## Sync

Devices share one vault through your own server, reached over Tailscale. It syncs on unlock,
after each change and every minute. See [server/README.md](server/README.md).

## Sharing

With an account sign-in, share a group or host with someone by email. Passwords and private keys are
never shared; each person signs in with their own. Only the owner's changes reach others: yours stay
on your devices until you choose **Reset to shared**. When the owner changes an address or port, or
adds a host, your password or key is not sent there until you allow it.

To share, the owner enters the other person's email and sends them the **invite code** (such as
`7KQ4M-XD2PA-9RHTW-C5N8E-J3FVB`) outside Tosh, for example by chat. They enter it with the key button at
the top right, and the group or host opens under **Shared** at once. The code works once, lasts 7 days
and only for that email. The owner's changes are signed, so the sync server cannot forge them or put
back older ones, and arrive within about a minute.

Each person has their own SSH key for servers shared with them, made by Tosh and kept in their vault.
While the owner's app is open it adds that key to `~/.ssh/authorized_keys` on each shared server,
signing in as the owner does, and removes it when the person or the share is removed. Its lines are
tagged `tosh:<email>`, others are never touched, and the previous file is kept as
`authorized_keys.tosh-backup`. Sessions already open are not ended. The sync server must be at least as new as the app.

## Snippets

Save commands under Snippets. In a session, the Snippets button lists them: Paste types the command, Run also presses Enter.

## Shortcuts

macOS also lists these and other actions in the menu bar.

| | macOS | Windows |
|---|---|---|
| Close tab | ⌘W | Ctrl+Shift+W |
| Collapse sidebar | ⌘B | Ctrl+Shift+B |
| New host / group | ⌘N / ⇧⌘N | |
| Hosts, Keys, Snippets, Sync | ⌘1 to ⌘4 | |
| Previous / next tab | ⇧⌘[ / ⇧⌘] | |
| Snippet panel | ⇧⌘S | |
| Lock | ⌘L | |
| Copy / paste in terminal | ⌘C / ⌘V | Ctrl+C with a selection, or Ctrl+Shift+C / Ctrl+V |

## Security

- The vault is encrypted with XChaCha20-Poly1305. Its key is wrapped by your master password (Argon2id) and by a recovery key.
- Saved passwords and private keys are never sent back to the UI.
- Unknown host keys need your approval; changed ones are flagged.
- Vault file: `~/Library/Application Support/dev.tosh.app/vault.json` (Windows: `%APPDATA%\dev.tosh.app\`).

## Not yet done

SFTP, port forwarding, keyboard-interactive (OTP) login, SSH certificates, mosh and tmux outside macOS.
