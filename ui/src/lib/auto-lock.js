const CHOICES = [0, 5, 15, 60];
const DEFAULT = 15;

/** The stored auto-lock minutes. Anything unexpected gives the default, never "off". */
export function autoLockMinutes(stored) {
  const choice = CHOICES.find((minutes) => String(minutes) === stored);
  return choice ?? DEFAULT;
}
