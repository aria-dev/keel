const AUTO_LOCK = 'tosh.auto-lock-minutes';

/** Preferences of this device. They hold nothing secret, so they live outside the vault. */
export const settings = $state({ autoLockMinutes: Number(localStorage.getItem(AUTO_LOCK) ?? 15) });

export function setAutoLock(minutes) {
  settings.autoLockMinutes = minutes;
  localStorage.setItem(AUTO_LOCK, String(minutes));
}
