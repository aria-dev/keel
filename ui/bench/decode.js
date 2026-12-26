// Terminal output decoding, in ms per MiB of output. Run with: node ui/bench/decode.js
import { decodeWithLoop } from '../src/lib/base64.js';

const MIB = 1024 * 1024;
const chunk = (size) => Buffer.from(Uint8Array.from({ length: size }, (_, i) => i % 256)).toString('base64');
const decoders = {
  'before: Uint8Array.from(atob)': (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)),
  'after: indexed loop': decodeWithLoop,
  'after: Uint8Array.fromBase64': Uint8Array.fromBase64 && ((s) => Uint8Array.fromBase64(s)),
};

for (const size of [4096, 65536]) {
  const encoded = chunk(size);
  for (const [name, decode] of Object.entries(decoders)) {
    if (!decode) continue;
    const times = (32 * MIB) / size;
    const run = () => {
      const start = performance.now();
      let total = 0;
      for (let i = 0; i < times; i++) total += decode(encoded).length;
      return (performance.now() - start) / (total / MIB);
    };
    run(); // warm up
    const results = [run(), run(), run()].sort((a, b) => a - b);
    console.log(`${String(size / 1024).padStart(2)} KiB  ${name.padEnd(32)} ${results[1].toFixed(2)} ms/MiB`);
  }
}
