## Summary

<!-- Briefly describe what changed and why. -->

## Related issues

<!-- Optional: Closes #123 -->

## Checklist

- [ ] `npm run check` passes locally (or relevant checks for the packages touched)
- [ ] `cargo fmt --all -- --check` passes (if Rust code changed)
- [ ] `npm test -w ui` and `npm run build -w ui` pass (if UI code changed)
- [ ] Screenshots or short recordings attached (for UI changes)
- [ ] No secrets, keys, or personal vault data included in code, tests, or fixtures
- [ ] Security impact considered (if touching vault crypto, SSH host-key verification, auth, sync, or Tauri IPC/CSP)
