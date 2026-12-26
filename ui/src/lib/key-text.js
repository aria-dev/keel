/** Whether the text is a private key that is locked with a passphrase. */
export function needsPassphrase(text) {
  // PuTTY names the cipher in an "Encryption" header.
  if (text.startsWith('PuTTY-User-Key-File-')) return /^Encryption:(?!\s*none\b)/m.test(text);
  if (!/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(text)) return false;
  if (/BEGIN ENCRYPTED PRIVATE KEY|Proc-Type: 4,ENCRYPTED/.test(text)) return true;
  const body = text.match(/-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]*?)-----END/)?.[1];
  if (!body) return false;
  try {
    // "openssh-key-v1\0", a four byte length, then the cipher name ("none" if unlocked).
    const bytes = atob(body.replace(/\s/g, ''));
    return bytes.startsWith('openssh-key-v1\0') && bytes.slice(19, 23) !== 'none';
  } catch {
    return false;
  }
}
