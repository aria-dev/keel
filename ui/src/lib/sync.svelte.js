import { api } from './api.js';

const EVERY = 60_000;
const AFTER_CHANGE = 2_000;

export const sync = $state({ status: null, error: '', busy: false });

let changed = () => {};
let allowed = () => false;
let pending;

export async function loadStatus() {
  try {
    sync.status = await api.syncStatus();
    if (!sync.status) sync.error = '';
  } catch (e) {
    sync.error = String(e);
  }
}

export async function syncNow() {
  if (sync.busy || !sync.status || !allowed()) return;
  sync.busy = true;
  try {
    const outcome = await api.syncNow();
    sync.error = '';
    if (outcome.changed) await changed();
  } catch (e) {
    sync.error = String(e);
  } finally {
    sync.busy = false;
    await loadStatus().catch(() => {});
  }
}

/** Groups a burst of edits into one upload. */
export function syncSoon() {
  clearTimeout(pending);
  pending = setTimeout(syncNow, AFTER_CHANGE);
}

/** Syncs on unlock and then regularly. Returns the function that stops it. */
export function startSync(onChanged, isAllowed) {
  changed = onChanged;
  allowed = isAllowed;
  sync.status = null;
  sync.error = '';
  // Outside the caller's effect, so reading state here does not restart it.
  queueMicrotask(() => loadStatus().then(syncNow));
  const timer = setInterval(syncNow, EVERY);
  return () => {
    clearInterval(timer);
    clearTimeout(pending);
    allowed = () => false;
  };
}
