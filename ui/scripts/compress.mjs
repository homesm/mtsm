// Writes a gzip copy (zlib level 9) beside every text file in dist/. build.rs embeds the
// compressed copy where there is one, and mtsm sends it with Content-Encoding: gzip.
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync, constants } from 'node:zlib';

const DIST = fileURLToPath(new URL('../dist/', import.meta.url));
const TEXT = /\.(js|css|html|svg|json)$/;

const walk = (dir) =>
  readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });

let n = 0;
for (const p of walk(DIST)) {
  if (!TEXT.test(p)) continue;
  writeFileSync(`${p}.gz`, gzipSync(readFileSync(p), { level: constants.Z_BEST_COMPRESSION }));
  n++;
}
console.log(`compressed ${n} files`);
