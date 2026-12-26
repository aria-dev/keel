// The app's own right-click menu, in place of the webview's.
//
// An item is { label, icon, run, danger?, disabled? } or SEPARATOR.
// Falsy entries are skipped, so an item can be written as `condition && { … }`.
let current = $state.raw(null); // { x, y, items, opener }

export const SEPARATOR = { separator: true };

export const menu = {
  get current() {
    return current;
  },
};

/** Text fields keep the native menu for cut, copy and paste. The terminal's hidden textarea does not count. */
const isTextField = (target) =>
  !!target.closest?.('textarea, input:not([type=checkbox], [type=radio], [type=file]), [contenteditable]:not([contenteditable=false])') &&
  !target.closest('.xterm');

/** For the window: hides the webview's menu wherever Tosh has nothing of its own to show. */
export function suppressNativeMenu(event) {
  if (!isTextField(event.target)) event.preventDefault();
}

export function openMenu(x, y, items) {
  const opener = current?.opener ?? document.activeElement;
  const shown = items.filter(Boolean);
  current = shown.length ? { x, y, items: shown, opener } : null;
}

/** Closes the menu and gives focus back to where it was. */
export function closeMenu() {
  const opener = current?.opener;
  if (!current) return;
  current = null;
  opener?.focus?.({ preventScroll: true });
}

/**
 * Attachment: right-click, the Menu key or Shift+F10 on the element opens the items.
 * The innermost element with a menu wins.
 */
export const contextMenu = (items) => (node) => {
  function show(event, x, y) {
    if (isTextField(event.target)) return;
    event.preventDefault();
    event.stopPropagation();
    openMenu(x, y, items());
  }
  const click = (event) => show(event, event.clientX, event.clientY);
  function key(event) {
    if (event.key !== 'ContextMenu' && !(event.shiftKey && event.key === 'F10')) return;
    const box = event.target.getBoundingClientRect();
    show(event, box.left + 12, box.bottom - 4);
  }
  node.addEventListener('contextmenu', click);
  node.addEventListener('keydown', key);
  return () => {
    node.removeEventListener('contextmenu', click);
    node.removeEventListener('keydown', key);
  };
};
