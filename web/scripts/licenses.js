// SPDX-License-Identifier: AGPL-3.0-only
// Writes dist/.vite/licenses.txt: the licenses of everything that is part of the panel. Vite lists
// the JavaScript. It does not see packages that only give styles or fonts, nor copied logos, so
// those are named here.
import { readFileSync, writeFileSync } from 'node:fs';

const STYLES = ['@fontsource/inter', '@fontsource/ibm-plex-mono', 'tailwindcss'];
const root = new URL('../', import.meta.url);
const read = (path) => readFileSync(new URL(path, root), 'utf8').trim();

const parts = STYLES.map((name) => {
  const { version, license } = JSON.parse(read(`node_modules/${name}/package.json`));
  return `## ${name} - ${version} (${license})\n\n${read(`node_modules/${name}/LICENSE`)}`;
});
const logos = `## Logo of Tencent Cloud, from @lobehub/icons (MIT)\n\n${read('src/lib/dns-logos/LICENSE-lobehub.txt')}`;
const text = [read('dist/.vite/license.md'), ...parts, logos].join('\n\n');
writeFileSync(new URL('dist/.vite/licenses.txt', root), `${text}\n`);
