// Webviews do not provide window.prompt or window.confirm, so Tosh draws its own.
export const dialog = $state({ current: null });

const show = (options) =>
  new Promise((resolve) => {
    dialog.current?.resolve(null);
    dialog.current = { ...options, resolve };
  });

export const ask = (title, value = '') => show({ title, value, input: true, confirm: 'Save' });

export const confirm = (title, message, confirmLabel = 'Delete', danger = true) =>
  show({ title, message, confirm: confirmLabel, danger }).then(Boolean);

export function settle(result) {
  dialog.current?.resolve(result);
  dialog.current = null;
}
