/**
 * Clipboard keys for Windows and Linux terminals, where Ctrl+C belongs to the
 * shell. macOS uses ⌘, which the Edit menu already handles.
 * Returns 'copy', 'paste' or null (leave the key to the shell).
 */
export function clipboardAction(event, hasSelection) {
  if (event.type !== 'keydown' || !event.ctrlKey || event.altKey || event.metaKey) return null;
  // As in Windows Terminal: Ctrl+C copies only while text is selected.
  if (event.code === 'KeyC') return event.shiftKey || hasSelection ? 'copy' : null;
  if (event.code === 'KeyV') return 'paste';
  return null;
}
