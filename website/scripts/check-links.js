// SPDX-License-Identifier: AGPL-3.0-only
// Checks the finished website: every link inside it leads somewhere, no callout stayed as text, and
// a page loads nothing from another server.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = fileURLToPath(new URL('../dist/', import.meta.url));
const site = 'https://waf.rakitra.app';
// Added by deploy/site/build.sh, after this.
const later = /^\/(install\.sh$|apt\/|rpm\/|apk\/|keys\/|static\/)/;

const pages = readdirSync(dist, { recursive: true }).filter((name) => name.endsWith('.html'));
const texts = new Map(pages.map((page) => [page, readFileSync(join(dist, page), 'utf8')]));
const ids = new Map();
const idsOf = (page) => {
  if (!ids.has(page)) ids.set(page, new Set([...texts.get(page).matchAll(/\sid="([^"]+)"/g)].map((id) => id[1])));
  return ids.get(page);
};

const wrong = new Set();
for (const [page, text] of texts) {
  const here = new URL(page.replace(/index\.html$/, ''), `${site}/`);
  if (/<blockquote>\s*<p>\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]/.test(text)) {
    wrong.add(`${page}: a callout is still text`);
  }
  for (const [, tag, rest] of text.matchAll(/<(a|link|script|img|source|iframe)\b([^>]*)>/g)) {
    if (/rel="canonical"/.test(rest)) continue;
    const loads = tag !== 'a' && !/rel="(alternate|sitemap|license)[^"]*"/.test(rest);
    for (const [, value] of rest.matchAll(/\s(?:href|src)="([^"]*)"/g)) {
      const url = new URL(value.replaceAll('&amp;', '&'), here);
      if (url.origin !== site) {
        if (loads && url.protocol !== 'data:') wrong.add(`${page}: loads ${value} from another server`);
        continue;
      }
      const path = decodeURIComponent(url.pathname);
      if (later.test(path)) continue;
      const file = path.endsWith('/') ? `${path}index.html` : path;
      const place = join(dist, file);
      if (!existsSync(place) || statSync(place).isDirectory()) wrong.add(`${page}: ${value} leads to nothing`);
      else if (url.hash && file.endsWith('.html') && !idsOf(file.slice(1)).has(decodeURIComponent(url.hash.slice(1))))
        wrong.add(`${page}: ${value} has no such heading`);
    }
  }
}

if (wrong.size) {
  console.error([...wrong].sort().join('\n'));
  process.exit(1);
}
console.log(`${pages.length} pages, and every link in them works`);
