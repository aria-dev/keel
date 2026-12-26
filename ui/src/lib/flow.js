/** Less than the app's high-water mark, so what is left unreported never pauses it. */
export const ACK_STEP = 64 * 1024;

/**
 * Tells the app how much of one session's output the terminal has processed.
 * Uses no timers, which a hidden window would throttle.
 */
export function acknowledger() {
  let total = 0;
  let reported = 0;
  let send = null;
  function report() {
    if (!send || total - reported < ACK_STEP) return;
    reported = total;
    send(total);
  }
  return {
    consumed(bytes) {
      total += bytes;
      report();
    },
    /** `report` is called with the running total, once the session is known. */
    attach(sender) {
      send = sender;
      report();
    },
  };
}
