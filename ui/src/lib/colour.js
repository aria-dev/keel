const palette = ['#e8663d', '#3d82e8', '#8b5cf6', '#0ea5a0', '#d9488b', '#c58a12', '#4f9d3a', '#5b6ee1'];

/** The same id always gets the same colour. */
export function colour(id) {
  let hash = 0;
  for (const char of id) hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
  return palette[hash % palette.length];
}
