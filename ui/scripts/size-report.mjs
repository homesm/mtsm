// Prints the size of every file in dist/ and fails the build when a budget is exceeded:
// - the first load (index.html, the styles it links, the entry script and every chunk it
//   imports statically), compressed: at most 150 KB;
// - the whole of dist/ (the files and their .gz copies): at most 1 MB.
// Chunks imported with import() load when their page is first opened and are listed apart.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIST = fileURLToPath(new URL('../dist/', import.meta.url));
const FIRST_LOAD_BUDGET = 150_000;
const DIST_BUDGET = 1_000_000;

const walk = (dir) =>
  readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
const all = walk(DIST).map((p) => ({ path: relative(DIST, p).split(sep).join('/'), size: statSync(p).size }));
const files = all.filter((f) => !f.path.endsWith('.gz'));
const gz = (f) => {
  const p = join(DIST, `${f.path}.gz`);
  return existsSync(p) ? statSync(p).size : f.size;
};
const byPath = new Map(files.map((f) => [f.path, f]));
const kb = (n) => `${(n / 1000).toFixed(1)} KB`;
const sum = (list, size = (f) => f.size) => list.reduce((s, f) => s + size(f), 0);

// What the first load reads: index.html, what it refers to, and the static imports of scripts.
const html = readFileSync(join(DIST, 'index.html'), 'utf8');
const first = new Set(['index.html']);
for (const m of html.matchAll(/<(?:script[^>]*\ssrc|link[^>]*\shref)="\/([^"]+)"/g)) {
  if (byPath.has(m[1]) && !m[1].endsWith('.svg')) first.add(m[1]);
}
const missing = [...html.matchAll(/<(?:script[^>]*\ssrc|link[^>]*\shref)="\/([^"]+)"/g)].map((m) => m[1]).filter((p) => !byPath.has(p));
const staticImports = (path) =>
  [...readFileSync(join(DIST, path), 'utf8').matchAll(/(?:\bfrom|\bimport)\s*["']\.\/([^"']+\.js)["']/g)].map((m) => `assets/${m[1]}`);
const todo = [...first].filter((p) => p.endsWith('.js'));
while (todo.length) {
  const p = todo.pop();
  for (const q of staticImports(p)) {
    if (!first.has(q) && byPath.has(q)) {
      first.add(q);
      todo.push(q);
    }
  }
}

console.log('\nmtsm UI build:\n');
console.log(`  ${'raw'.padStart(10)} ${'gzip'.padStart(10)}  file  (* first load)`);
const sorted = [...files].sort((a, b) => Number(first.has(b.path)) - Number(first.has(a.path)) || b.size - a.size);
for (const f of sorted) {
  console.log(`${first.has(f.path) ? '*' : ' '} ${kb(f.size).padStart(10)} ${kb(gz(f)).padStart(10)}  ${f.path}`);
}
const firstFiles = files.filter((f) => first.has(f.path));
const firstRaw = sum(firstFiles);
const firstGz = sum(firstFiles, gz);
const later = files.filter((f) => !first.has(f.path) && /\.(js|css)$/.test(f.path));
const distAll = sum(all);
const embedded = sum(files, gz);
console.log(`\n* first load: ${kb(firstRaw)} raw, ${kb(firstGz)} gzip (budget ${kb(FIRST_LOAD_BUDGET)} gzip)`);
console.log(`  loaded later, when a page is first opened: ${kb(sum(later))} raw, ${kb(sum(later, gz))} gzip`);
console.log(`  dist: ${kb(sum(files))} raw files + their .gz = ${kb(distAll)} (budget ${kb(DIST_BUDGET)}); embedded into mtsm: ${kb(embedded)}\n`);

let failed = false;
const fail = (s) => {
  console.error(`size check: ${s}`);
  failed = true;
};
if (missing.length) fail(`index.html refers to files that are not in dist: ${missing.join(', ')}`);
if (!firstFiles.some((f) => f.path.endsWith('.js'))) fail('no entry script was found in index.html');
if (firstGz > FIRST_LOAD_BUDGET) fail(`the first load is ${kb(firstGz - FIRST_LOAD_BUDGET)} over its budget`);
if (distAll > DIST_BUDGET) fail(`dist is ${kb(distAll - DIST_BUDGET)} over its budget`);
if (failed) process.exit(1);
