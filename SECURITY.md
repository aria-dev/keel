# Security Policy

## Supported Versions

Security fixes are applied to the latest release on `main`:

| Version | Supported |
| --- | --- |
| `0.1.x` (latest) | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities **privately** using GitHub Security Advisories:

- **https://github.com/aria-dev/keel/security/advisories/new**

Please do **not** file a public GitHub issue, discussion, or pull request for an undisclosed vulnerability.

When reporting, include as much of the following as helpful:

- Affected component (desktop app, vault/crypto, SSH layer, sync/sharing, or `keel-server`)
- Keel version or commit SHA and OS
- Steps to reproduce or a proof of concept
- Potential impact

### Response Expectations

- We aim to acknowledge reports within **3 business days**.
- We will share an assessment and fix timeline as soon as we verify the report.
- Coordinated disclosure is appreciated so users can update before details are published.

## Scope

In scope:

- **Encrypted vault & cryptography**: XChaCha20-Poly1305 encryption, Argon2id key derivation, recovery key wrapping, key zeroization, and vault file handling
- **Secret isolation**: ensuring saved passwords, private keys, and vault keys are never exposed to the webview UI or sync server
- **SSH security**: host-key verification (unknown/changed host key checks), key handling, and `authorized_keys` management for shared servers
- **Sync & sharing**: Ed25519 share signing/verification, sealed-box key exchange, single-use invite codes, and replay protection
- **Desktop shell**: Tauri IPC command boundaries and Content Security Policy (CSP)
- **Self-hosted server**: `keel-server` authentication (JWT verification), authorization, storage, and Docker hardening

Out of scope:

- Vulnerabilities in third-party identity providers, OpenSSH servers, or upstream dependencies without a Keel-specific impact (though dependency bumps are welcome)
- Issues requiring an already-compromised local OS account with full memory/disk control
- Social engineering or phishing
