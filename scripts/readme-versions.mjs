#!/usr/bin/env node
// Rewrites the Version column of the root README package table from each
// package's package.json, so the table never carries a hand-typed version.
//   node scripts/readme-versions.mjs          rewrite README.md in place
//   node scripts/readme-versions.mjs --check  exit 1 if README.md is stale
// Wired into `npm run version`, so the Version PR carries the refreshed table.
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readmePath = path.join(root, 'README.md');
const check = process.argv.includes('--check');

// | `@dekimuhq/name` | [`dir/pkg`](dir/pkg) | 1.2.3 |
const ROW = /^(\| `(@dekimuhq\/[^`]+)` \| \[`([^`]+)`\]\([^)]*\) \| )([^|]+?)( \|)$/;

let stale = 0;
const out = readFileSync(readmePath, 'utf8')
  .split('\n')
  .map((line) => {
    const m = ROW.exec(line);
    if (!m) return line;
    const [, head, name, dir, current, tail] = m;
    const pkg = JSON.parse(readFileSync(path.join(root, dir, 'package.json'), 'utf8'));
    if (pkg.name !== name) throw new Error(`README row ${name} points at ${dir}, which is ${pkg.name}`);
    if (pkg.version === current) return line;
    stale++;
    return `${head}${pkg.version}${tail}`;
  })
  .join('\n');

if (check) {
  if (stale) {
    console.error(`README.md package table is stale (${stale} rows). Run: node scripts/readme-versions.mjs`);
    process.exit(1);
  }
  console.log('README.md package table is current.');
} else {
  writeFileSync(readmePath, out);
  console.log(`README.md: ${stale} version cell(s) updated.`);
}
