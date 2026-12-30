// SPDX-License-Identifier: AGPL-3.0-only
// Copies docs/ into the website. docs/ is the only source: it is written to be read on GitHub, and
// this script changes what a website does in another way. Runs before every start and build.
//
// The order of the menu comes from the "Next" link at the end of each page.
import { execFileSync } from 'node:child_process';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, posix, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
const target = fileURLToPath(new URL('../src/content/docs/docs/', import.meta.url));
const repository = 'https://github.com/rakitra-apps/rakitra-waf';

const files = readdirSync(join(root, 'docs'), { recursive: true })
  .map((name) => name.replaceAll('\\', '/'))
  .filter((name) => name.endsWith('.md'));
const texts = new Map(files.map((file) => [file, readFileSync(join(root, 'docs', file), 'utf8')]));
const footer = /\n---\n+((?:Previous|Next): \[.*)\n*$/;

/** The files in reading order. */
function order() {
  const found = [];
  for (let file = 'README.md'; file; ) {
    if (!texts.has(file)) throw new Error(`docs/${found.at(-1)}: next is docs/${file}, which does not exist`);
    if (found.includes(file)) throw new Error(`docs/${found.at(-1)}: next is docs/${file}, which came before`);
    found.push(file);
    const links = footer.exec(texts.get(file))?.[1] ?? '';
    const next = /Next: \[[^\]]*\]\(([^)#]+)\)/.exec(links)?.[1];
    file = next && posix.join(posix.dirname(file), next);
  }
  const lost = files.filter((file) => !found.includes(file));
  if (lost.length) throw new Error(`No page leads to these with "Next": ${lost.join(', ')}`);
  return found;
}

/** When each file changed last. Nothing in a copy without the whole history: dates would be wrong. */
function dates() {
  const git = (...args) =>
    execFileSync('git', args, { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28 });
  const found = new Map();
  try {
    if (git('rev-parse', '--is-shallow-repository').trim() === 'true') return found;
    let date;
    for (const line of git('log', '--format=@%cI', '--name-only', '--', 'docs').split('\n')) {
      if (line.startsWith('@')) date = line.slice(1);
      else if (line && !found.has(line)) found.set(line, date);
    }
  } catch {
    // An archive of the source has no history.
  }
  return found;
}

const address = (file) =>
  `/docs/${file.replace(/(^|\/)README\.md$/, '$1').replace(/\.md$/, '/')}`;

function link(file, href) {
  if (/^([a-z]+:|#|\/)/i.test(href)) return href;
  const [path, hash] = href.split('#');
  const place = posix.join('docs', posix.dirname(file), path);
  const anchor = hash ? `#${hash}` : '';
  const page = posix.relative('docs', place);
  if (texts.has(page)) return address(page) + anchor;
  if (place.startsWith('..') || !existsSync(join(root, place)))
    throw new Error(`docs/${file}: the link ${href} leads to nothing`);
  const kind = statSync(join(root, place)).isDirectory() ? 'tree' : 'blob';
  return `${repository}/${kind}/HEAD/${place.replace(/\/$/, '')}${anchor}`;
}

/** Changes only what is outside of code. */
function outsideCode(text, change) {
  return text
    .split(/(^ *```[^\n]*\n[\s\S]*?^ *``` *$)/m)
    .map((part, block) =>
      block % 2
        ? part
        : part
            .split(/(`+[^`]*`+)/)
            .map((piece, code) => (code % 2 ? piece : change(piece)))
            .join(''),
    )
    .join('');
}

const plain = (text) =>
  text
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/[`*]/g, '')
    .replace(/\s+/g, ' ')
    .trim();

/** The first sentences of a page, for search engines and shared links. */
function description(body, title) {
  const parts = body.split(/^## /m)[0].split(/\n{2,}/);
  const text = plain(parts.find((part) => /^(?!```)[A-Z`[]/.test(part) && !/:\s*$/.test(part)) ?? '');
  if (!text) return `${title}, in the documentation of Rakitra WAF.`;
  if (text.length <= 160) return text;
  const sentences = /^.{40,158}[.?!](?=\s)/.exec(text)?.[0];
  return sentences ?? `${text.slice(0, 157).replace(/\s\S*$/, '')}...`;
}

/** Short names for the menu, where the group already says "CLI" or "API". */
function label(file, title) {
  if (file === 'README.md') return 'Overview';
  const short = title
    .replace(/^API: /, '')
    .replace(/ (in|with) the (CLI|TUI|web panel)$/, '')
    .replace(/ tutorial$/, '');
  return short[0].toUpperCase() + short.slice(1);
}

const changed = dates();
rmSync(target, { recursive: true, force: true });
order().forEach((file, position) => {
  const text = texts.get(file);
  const title = plain(/^# (.+)\n/.exec(text)?.[1] ?? '');
  if (!title) throw new Error(`docs/${file}: the first line has to be the title`);
  const body = outsideCode(
    text
      .replace(/^# .+\n+/, '')
      .replace(/^\[Rakitra WAF documentation\]\([^\n]*\n+/, '')
      .replace(footer, '\n'),
    (part) => part.replace(/\]\(([^)\s]+)\)/g, (_, href) => `](${link(file, href)})`),
  );
  const name = label(file, title);
  const facts = {
    title,
    description: description(body, title),
    source: `docs/${file}`,
    sidebar: file.endsWith('/README.md')
      ? { order: position, group: { label: name } }
      : { order: position, label: name },
  };
  // JSON is also YAML, except that a date must not be a text.
  const lines = Object.entries(facts).map(([key, value]) => `${key}: ${JSON.stringify(value)}`);
  const date = changed.get(`docs/${file}`);
  if (date) lines.push(`lastUpdated: ${date}`);
  const place = join(target, file.replace(/(^|\/)README\.md$/, '$1index.md'));
  mkdirSync(dirname(place), { recursive: true });
  writeFileSync(place, `---\n${lines.join('\n')}\n---\n\n${body.trim()}\n`);
});
// The icon of the panel is also the icon of the website.
const icons = fileURLToPath(new URL('../public/', import.meta.url));
mkdirSync(icons, { recursive: true });
copyFileSync(join(root, 'web/public/favicon-32.png'), join(icons, 'favicon.png'));

console.log(`${files.length} pages from docs/ to ${relative(process.cwd(), target)}`);
