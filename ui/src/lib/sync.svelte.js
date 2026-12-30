import { api } from './api.js';
import { confirm } from './dialog.svelte.js';

const EVERY = 60_000;
const AFTER_CHANGE = 2_000;
// While a code is out, its use is what the person is waiting for.
const AWAITING = 10_000;

export const sync = $state({ status: null, error: '', busy: false, pending: [], round: 0 });
// Members' keys on our servers, as last found.
export const access = $state({ grants: [], error: '', busy: false });

let changed = () => {};
let allowed = () => false;
let pending;
let awaiting;
let again = false;

export async function loadStatus() {
  try {
    sync.status = await api.syncStatus();
    if (!sync.status) {
      sync.error = '';
      sync.pending = [];
    }
  } catch (e) {
    sync.error = String(e);
  }
}

export async function syncNow() {
  if (sync.busy || !sync.status || !allowed()) return;
  sync.busy = true;
  try {
    const outcome = await api.syncNow();
    sync.error = outcome.problems.join(' ');
    sync.pending = outcome.pending;
    if (outcome.changed) await changed();
    // Not waited for: a slow server must not hold up syncing.
    applyAccess();
    clearTimeout(awaiting);
    if ((await api.shareCodes()).length) awaiting = setTimeout(syncNow, AWAITING);
  } catch (e) {
    sync.error = String(e);
  } finally {
    sync.busy = false;
    sync.round += 1;
    await loadStatus().catch(() => {});
  }
}

/** Puts members' keys on the servers shared with them, and takes off the rest. */
export async function applyAccess(retry = false) {
  if (access.busy) {
    again = true;
    return;
  }
  if (!sync.status || !allowed()) return;
  access.busy = true;
  try {
    const applied = await api.accessApply(retry);
    access.grants = applied.grants;
    access.error = '';
    if (applied.changed) syncSoon();
  } catch (e) {
    access.error = String(e);
  } finally {
    access.busy = false;
  }
  if (again) {
    again = false;
    await applyAccess();
  }
}

/** Removes the account from this device. Returns whether it did. */
export async function signOut() {
  const again = sync.status?.account ? 'sign in again' : 'connect with your token again';
  const detail = `Your hosts and keys are removed from this device and open sessions close. They stay on the server: ${again} and enter your master password to get them back.`;
  if (!(await confirm('Sign out?', detail, 'Sign out'))) return false;
  try {
    let result = await api.syncSignOut(false);
    if (result.status === 'unsynced') {
      const lost = `Your latest changes could not be uploaded (${result.reason}). Signing out now loses them.`;
      if (!(await confirm('Sign out without syncing?', lost, 'Lose changes and sign out'))) return false;
      result = await api.syncSignOut(true);
    }
    return result.status === 'ok';
  } catch (e) {
    sync.error = String(e);
    return false;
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
  sync.pending = [];
  access.grants = [];
  access.error = '';
  // Outside the caller's effect, so reading state here does not restart it.
  queueMicrotask(() => loadStatus().then(syncNow));
  const timer = setInterval(syncNow, EVERY);
  // Coming back to Keel, what others changed is wanted straight away.
  window.addEventListener('focus', syncNow);
  return () => {
    window.removeEventListener('focus', syncNow);
    clearInterval(timer);
    clearTimeout(pending);
    clearTimeout(awaiting);
    allowed = () => false;
  };
}
