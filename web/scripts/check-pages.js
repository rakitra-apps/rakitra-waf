// SPDX-License-Identifier: AGPL-3.0-only
// Opens every page of the panel in a real browser, on a phone and on a computer, light and dark.
// Fails when a page is too wide, something cannot be reached or seen with the keyboard, has no
// name, has too little contrast, or loads anything from another server (UI-02 to UI-04, UI-06,
// UI-07).
//   node web/scripts/check-pages.js target/debug/rakitra-waf [path of Chrome or Chromium]
import { execFileSync, spawn } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const [program, chosen] = process.argv.slice(2);
if (!program) throw new Error('Usage: check-pages.js <rakitra-waf> [browser]');
const browser =
  chosen ??
  [
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ].find(existsSync);
if (!browser) throw new Error('Chrome was not found. Give its path.');

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const until = async (what, check) => {
  for (let i = 0; i < 150; i++) {
    const value = await Promise.resolve()
      .then(check)
      .catch(() => undefined);
    if (value) return value;
    await sleep(100);
  }
  throw new Error(`Waited too long: ${what}`);
};

const folder = mkdtempSync(join(tmpdir(), 'rw-pages-'));
const children = [];
const start = (file, args, stdio = 'ignore') => {
  const child = spawn(file, args, { stdio });
  children.push(child);
  return child;
};
const upstream = createServer((_, response) => response.end('hello'));

// ---- A server with data ----

async function prepare() {
  await new Promise((done) => upstream.listen(0, '127.0.0.1', done));
  const [proxy, panel] = await Promise.all([freePort(), freePort()]);
  const config = join(folder, 'waf.yaml');
  const socket = join(folder, 'a.sock');
  writeFileSync(
    config,
    `version: 1
proxy: {listen: ['127.0.0.1:${proxy}']}
admin: {socket: '${socket}', listen: '127.0.0.1:${panel}'}
storage: {path: '${folder}/data/waf.db'}
live_traffic: {enabled: true, sharing: true}
apps:
- {name: shop, domains: [shop.test], upstreams: ['127.0.0.1:${upstream.address().port}'], mode: block}
- {name: blog, domains: [blog.test], upstreams: ['127.0.0.1:${upstream.address().port}'], mode: detect}
rules:
- {id: traversal-001, name: Files outside the site, detector: path_traversal, mode: block, score: 5}
- {id: xss-001, name: Scripts, detector: xss, mode: detect, score: 5}
`,
  );
  start(resolve(program), ['run', '--config', config]);
  const cli = (...args) =>
    JSON.parse(
      execFileSync(resolve(program), [...args, '--socket', socket, '--json'], { stdio: 'pipe' }),
    );
  await until('the server starts', () => cli('status'));
  const visit = (host, path) =>
    new Promise((done, failed) =>
      request({ port: proxy, host: '127.0.0.1', path, headers: { host } }, (answer) => {
        answer.resume();
        answer.on('end', done);
      })
        .on('error', failed)
        .end(),
    );
  for (const host of ['shop.test', 'blog.test']) {
    for (const path of ['/', '/a/../../etc/passwd', '/?q=%3Cscript%3Ealert(1)%3C/script%3E']) {
      await visit(host, path);
    }
  }
  const incidents = await until('incidents', () => {
    const list = cli('incident', 'list');
    const items = Array.isArray(list) ? list : Object.values(list).find(Array.isArray);
    return items?.length && items;
  });
  return { panel: `http://127.0.0.1:${panel}`, token: cli('init', '--web').token, incidents };
}

const freePort = () =>
  new Promise((done) => {
    const server = createServer().listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => done(port));
    });
  });

/** The code that an authenticator app shows now, or so many periods later. */
function code(secret, later = 0) {
  const bits = [...secret]
    .map((letter) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(letter).toString(2).padStart(5, '0'))
    .join('');
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  const time = Buffer.alloc(8);
  time.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + later));
  const hash = createHmac('sha1', key).update(time).digest();
  const number = hash.readUInt32BE(hash[19] & 15) & 0x7fffffff;
  return String(number % 1000000).padStart(6, '0');
}

// ---- The browser ----

async function openBrowser() {
  start(browser, [
    '--headless=new',
    '--remote-debugging-port=0',
    `--user-data-dir=${join(folder, 'browser')}`,
    '--no-first-run',
    '--no-sandbox',
    '--disable-background-networking',
    'about:blank',
  ]);
  const port = await until('the browser starts', () =>
    readFileSync(join(folder, 'browser/DevToolsActivePort'), 'utf8').split('\n')[0],
  );
  return `http://127.0.0.1:${port}`;
}

/** A tab of its own, so that several can be looked at together. */
async function openTab(debug) {
  const target = await (await fetch(`${debug}/json/new?about:blank`, { method: 'PUT' })).json();
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((done) => (socket.onopen = done));
  const waiting = new Map();
  const listeners = [];
  let last = 0;
  socket.onmessage = ({ data }) => {
    const answer = JSON.parse(data);
    if (!answer.id) return listeners.forEach((listener) => listener(answer));
    const { done, failed } = waiting.get(answer.id);
    waiting.delete(answer.id);
    if (answer.error) failed(new Error(answer.error.message));
    else done(answer.result);
  };
  const send = (method, params = {}) =>
    new Promise((done, failed) => {
      waiting.set(++last, { done, failed });
      socket.send(JSON.stringify({ id: last, method, params }));
    });
  const run = async (work, ...args) => {
    const { result, exceptionDetails } = await send('Runtime.evaluate', {
      expression: `(${work})(...${JSON.stringify(args)})`,
      awaitPromise: true,
      returnByValue: true,
    });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? 'failed');
    return result.value;
  };
  const press = async (key, shift = false) => {
    const code = { Tab: 9, Enter: 13, Escape: 27 }[key];
    const about = { key, code: key, windowsVirtualKeyCode: code, modifiers: shift ? 8 : 0 };
    await send('Input.dispatchKeyEvent', {
      type: 'keyDown',
      ...about,
      ...(key === 'Enter' && { text: '\r' }),
    });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', ...about });
  };
  return { send, run, press, listeners };
}

// ---- What runs in the page ----

/** Everything that is wrong with how the page looks. */
function look() {
  const wrong = [];
  const about = (element) =>
    `<${element.tagName.toLowerCase()}> "${(element.textContent || element.getAttribute('aria-label') || '').trim().slice(0, 40)}"`;
  const page = document.documentElement;
  if (page.scrollWidth > innerWidth) {
    wrong.push(`wider than the window: ${page.scrollWidth} px of ${innerWidth}`);
  }

  // The browser turns every way to write a color into red, green, blue, and alpha.
  const canvas = Object.assign(document.createElement('canvas'), { width: 1, height: 1 });
  const paint = canvas.getContext('2d', { willReadFrequently: true });
  const mix = (colors) => {
    paint.clearRect(0, 0, 1, 1);
    for (const color of colors) {
      paint.fillStyle = color;
      paint.fillRect(0, 0, 1, 1);
    }
    return [...paint.getImageData(0, 0, 1, 1).data];
  };
  const light = ([red, green, blue]) => {
    const [r, g, b] = [red, green, blue]
      .map((value) => value / 255)
      .map((value) => (value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  const seen = new Set();
  while (walker.nextNode()) {
    const element = walker.currentNode.parentElement;
    if (!walker.currentNode.data.trim() || seen.has(element)) continue;
    seen.add(element);
    if (!element.checkVisibility({ opacityProperty: true, visibilityProperty: true })) continue;
    // What cannot be used now does not have to be readable (WCAG 1.4.3).
    if (element.closest(':disabled, [aria-disabled=true], svg, .sr-only, .shimmer, option')) continue;
    const layers = [];
    let picture = false;
    for (let part = element; part; part = part.parentElement) {
      const style = getComputedStyle(part);
      picture ||= style.backgroundImage !== 'none' && !part.matches('select');
      layers.unshift(style.backgroundColor);
    }
    if (picture) continue;
    const style = getComputedStyle(element);
    const behind = light(mix(layers));
    const text = light(mix([...layers, style.color]));
    const contrast = (Math.max(behind, text) + 0.05) / (Math.min(behind, text) + 0.05);
    const size = parseFloat(style.fontSize);
    const large = size >= 24 || (size >= 18.66 && style.fontWeight >= 600);
    if (contrast < (large ? 3 : 4.5)) {
      wrong.push(`contrast ${contrast.toFixed(2)}: ${about(element)}`);
    }
  }
  return wrong;
}

/** Marks what the Tab key has to reach, and returns how many there are. */
function mark() {
  const groups = new Set();
  let count = 0;
  for (const element of document.querySelectorAll('[data-expected]')) {
    delete element.dataset.expected;
  }
  // An open dialog keeps the focus inside.
  for (const element of (document.querySelector('dialog[open]') ?? document).querySelectorAll(
    'a[href], button, input, select, textarea, summary, [tabindex]',
  )) {
    if (element.disabled || element.tabIndex < 0 || element.closest('[inert]')) continue;
    if (!element.checkVisibility({ visibilityProperty: true })) continue;
    // Arrow keys move inside a group, so Tab only stops there once.
    if (element.type === 'radio') {
      const group = `${element.name}`;
      const checked = document.querySelector(`input[type=radio][name="${CSS.escape(group)}"]:checked`);
      if (checked ? checked !== element : groups.has(group)) continue;
      groups.add(group);
    }
    element.dataset.expected = 'yes';
    count++;
  }
  document.activeElement?.blur();
  getSelection()?.removeAllRanges();
  return count;
}

/** What is wrong with the element that has the focus now, and how many were not reached yet. */
function focused() {
  const element = document.activeElement;
  const wrong = [];
  if (element && element !== document.body && element.dataset.expected) {
    delete element.dataset.expected;
    const about = `<${element.tagName.toLowerCase()}> "${(element.textContent || element.getAttribute('aria-label') || element.name || '').trim().slice(0, 40)}"`;
    // Hidden inputs show the focus on the part around them.
    let visible = false;
    let part = element;
    for (let i = 0; i < 3 && part; i++, part = part.parentElement) {
      const style = getComputedStyle(part);
      visible ||= style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) >= 2;
      for (const next of i ? [] : [part.nextElementSibling].filter(Boolean)) {
        const other = getComputedStyle(next);
        visible ||= other.outlineStyle !== 'none' && parseFloat(other.outlineWidth) >= 2;
      }
    }
    if (!visible) wrong.push(`focus cannot be seen: ${about}`);
    const box = element.getBoundingClientRect();
    if (box.bottom < 0 || box.top > innerHeight) wrong.push(`focus is outside the window: ${about}`);
  }
  const left = [...document.querySelectorAll('[data-expected]')].map(
    (item) => `<${item.tagName.toLowerCase()}> "${(item.textContent || item.getAttribute('aria-label') || item.name || '').trim().slice(0, 40)}"`,
  );
  return { wrong, left };
}

// ---- The check ----

const views = [
  { name: 'phone, light', width: 360, height: 740, scheme: 'light', phone: true },
  { name: 'phone, dark', width: 360, height: 740, scheme: 'dark', phone: true },
  { name: 'computer, light', width: 1280, height: 800, scheme: 'light' },
  { name: 'computer, dark', width: 1280, height: 800, scheme: 'dark' },
];
const problems = [];

async function openView(debug, panel, view) {
  const { send, run, press, listeners } = await openTab(debug);
  let place = 'start';
  const add = (list) =>
    list.forEach((problem) => problems.push(`${place} (${view.name}): ${problem}`));
  listeners.push(({ method, params }) => {
    // The browser draws its own controls with data: addresses. Ours are refused by the policy.
    if (method === 'Network.requestWillBeSent' && !/^(data|about):/.test(params.request.url)) {
      if (!params.request.url.startsWith(`${panel}/`)) add([`loads ${params.request.url}`]);
    }
    if (method === 'Runtime.exceptionThrown') {
      add([`error: ${params.exceptionDetails.exception?.description?.split('\n')[0]}`]);
    }
    if (method === 'Log.entryAdded' && params.entry.source === 'security') {
      add([`refused by the browser: ${params.entry.text}`]);
    }
  });
  for (const part of ['Page', 'Network', 'Runtime', 'Log', 'Accessibility']) {
    await send(`${part}.enable`);
  }
  await send('Emulation.setFocusEmulationEnabled', { enabled: true });
  await send('Emulation.setDeviceMetricsOverride', {
    width: view.width,
    height: view.height,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await send('Emulation.setEmulatedMedia', {
    features: [
      { name: 'prefers-color-scheme', value: view.scheme },
      { name: 'prefers-reduced-motion', value: 'reduce' },
    ],
  });

  const go = async (path) => {
    place = path;
    await send('Page.navigate', { url: panel + path });
    await until(`${path} is loaded`, () =>
      run(
        (path) =>
          location.pathname + location.hash === path &&
          document.readyState === 'complete' &&
          document.querySelector('main h1, main h2, main form, #content *') &&
          !document.querySelector('[role=status]')?.textContent.includes('Loading'),
        path,
      ),
    );
    await sleep(250);
  };
  const names = async () => {
    const { nodes } = await send('Accessibility.getFullAXTree');
    const nameless = nodes.filter(
      ({ ignored, role, name, properties }) =>
        !ignored &&
        !['RootWebArea', 'main', 'dialog', 'generic'].includes(role.value) &&
        properties?.some(({ name, value }) => name === 'focusable' && value.value) &&
        !name?.value.trim(),
    );
    return Promise.all(
      nameless.map(async ({ backendDOMNodeId }) => {
        const { outerHTML } = await send('DOM.getOuterHTML', { backendNodeId: backendDOMNodeId });
        return `no name for a screen reader: ${outerHTML.replace(/ class="[^"]*"/g, "").slice(0, 160)}`;
      }),
    );
  };
  const check = async () => {
    add(await run(look));
    add(await names());
    const count = await run(mark);
    let left = [];
    for (let i = 0; i < count + 10; i++) {
      await press('Tab');
      const result = await run(focused);
      add(result.wrong);
      left = result.left;
      if (!left.length) break;
    }
    add(left.map((item) => `Tab does not reach ${item}`));
  };
  const checkPages = async (paths) => {
    for (const path of paths) {
      await go(path);
      const dark = await run(() => document.documentElement.classList.contains('dark'));
      if (dark !== (view.scheme === 'dark')) add(['does not follow the theme of the system']);
      await check();
    }
  };
  const checkMenu = async () => {
    await go('/');
    place = 'menu';
    const open = async () => {
      await run(() => document.querySelector('header button').focus());
      await press('Enter');
      return run(() => Boolean(document.querySelector('dialog[open] nav a')));
    };
    if (!(await open())) return add(['does not open with Enter']);
    await check();
    await run(() => document.querySelector('dialog[open] a[href="/apps"]').focus());
    await press('Enter');
    await until('the menu leads to another page', () => run(() => location.pathname === '/apps'));
    await open();
    await press('Escape');
    if (await run(() => Boolean(document.querySelector('dialog[open]')))) {
      add(['does not close with Escape']);
    }
  };
  /** The button goes through light, dark, and the system again. */
  const checkTheme = async () => {
    await go('/');
    place = 'theme button';
    const found = [];
    for (let i = 0; i < 3; i++) {
      await run(() => document.querySelector('header button[aria-label^="Theme"]').click());
      found.push(await run(() => document.documentElement.classList.contains('dark')));
    }
    const expected = [false, true, view.scheme === 'dark'];
    if (found.join() !== expected.join()) add([`dark is ${found}, not ${expected}`]);
  };
  return { send, run, go, checkPages, checkMenu, checkTheme };
}

/** Every page of the menu, and one of each kind that a list leads to. */
function pagesOfTheMenu(incident) {
  const menu = readFileSync(new URL('../src/lib/navigation.ts', import.meta.url), 'utf8');
  const examples = {
    '/apps/': 'shop',
    '/activity/incidents/': incident,
    '/protection/rules/': 'traversal-001',
  };
  const pages = [
    ...menu.matchAll(/path: "([^"]+)",\s+label: [^\n]+\n(?:\s+scope: [^\n]+\n)?\s+load:/g),
  ].map(([, path]) => {
    if (!path.endsWith('/') || path === '/') return path;
    if (!examples[path]) throw new Error(`Give an example for ${path}`);
    return path + examples[path];
  });
  if (pages.length < 30) throw new Error(`Only ${pages.length} pages were found in the menu`);
  return pages;
}

async function main() {
  const { panel, token, incidents } = await prepare();
  const debug = await openBrowser();
  const tabs = await Promise.all(views.map((view) => openView(debug, panel, view)));
  const all = (work) => Promise.all(tabs.map((tab, i) => work(tab, views[i])));

  await all((tab) => tab.checkPages(['/setup']));
  const ask = (path, body) =>
    tabs[0].run(
      async (path, body) => {
        const answer = await fetch(`/api/v1/${path}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        });
        if (!answer.ok) throw new Error(`${path}: ${answer.status} ${await answer.text()}`);
        return answer.json();
      },
      path,
      body,
    );
  const password = randomBytes(18).toString('hex');
  const { secret } = await ask('auth/enroll', { token, name: 'Ana', email: 'ana@shop.test', password });
  await ask('auth/confirm', { token, code: code(secret) });

  const pages = pagesOfTheMenu(incidents[0].id);
  await all(async (tab, view) => {
    await tab.checkPages(pages);
    if (view.phone) await tab.checkMenu();
  });
  // The tabs share what the browser remembers, so one after the other.
  for (const tab of tabs) await tab.checkTheme();

  // Someone with a link, before and after this browser uses it.
  const share = await ask('shares', { hours: 1, code: code(secret, 1) });
  await tabs[0].send('Network.clearBrowserCookies');
  await all((tab) => tab.checkPages([share.path]));
  await ask('share/claim', { token: share.path.split('#')[1] });
  await all((tab) => tab.checkPages([share.path, '/live#wrong']));

  await all((tab) => tab.checkPages(['/login']));
  console.log(`${pages.length + 5} pages in ${views.length} views`);
}

try {
  await main();
} catch (error) {
  problems.push(String(error?.stack ?? error));
} finally {
  children.forEach((child) => child.kill());
  upstream.close();
  await sleep(500);
  rmSync(folder, { recursive: true, force: true, maxRetries: 5 });
}
const unique = [...new Set(problems)];
unique.forEach((problem) => console.log(problem));
console.log(unique.length ? `FAILED: ${unique.length} problems` : 'PASSED');
process.exit(unique.length ? 1 : 0);
