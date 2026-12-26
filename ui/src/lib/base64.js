/** The indexed loop, for webviews without `Uint8Array.fromBase64`. */
export function decodeWithLoop(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export const decodeBase64 = Uint8Array.fromBase64 ? (base64) => Uint8Array.fromBase64(base64) : decodeWithLoop;
