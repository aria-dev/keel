import { autoLockMinutes } from './auto-lock.js';

const AUTO_LOCK = 'tosh.auto-lock-minutes';

/** Preferences of this device. They hold nothing secret, so they live outside the vault. */
export const settings = $state({ autoLockMinutes: autoLockMinutes(localStorage.getItem(AUTO_LOCK)) });

export function setAutoLock(minutes) {
  settings.autoLockMinutes = minutes;
  localStorage.setItem(AUTO_LOCK, String(minutes));
}
