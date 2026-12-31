// SPDX-License-Identifier: AGPL-3.0-only
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, beforeAll, expect, test, vi } from 'vitest';
import App from '../src/App.svelte';
import { router } from '../src/lib/router.svelte';
import { serve } from './server';

beforeAll(() => {
  // jsdom does not have these.
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
    this.dispatchEvent(new Event('close'));
  };
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: () => {} }));
});

afterEach(() => {
  cleanup();
  router.go('/');
});

const settings = {
  name: 'shop',
  domains: ['shop.test'],
  upstreams: [{ address: '127.0.0.1:1', weight: 1, backup: false }],
  balance: 'round_robin',
  upstream_http2: false,
  upstream_tls: { verify: true, server_name: null, ca: null },
  health_check: null,
  timeouts: { connect_seconds: 5, read_seconds: 60 },
  client_ip: { trusted_proxies: [], header: 'x-forwarded-for' },
  websocket: true,
  tls: null,
  mode: 'block',
  threshold: 5,
  on_engine_error: 'reject',
  limits: {
    url_bytes: 1,
    headers: 1,
    header_bytes: 1,
    parameters: 1,
    depth: 32,
    body_bytes: 1,
    text_bytes: 1,
    response_bytes: 1,
    inspection_ms: 1,
  },
  access: {},
  endpoints: [],
  block_page: {
    status: 403,
    title: null,
    message: null,
    contact: null,
    logo: '/data/block/shop-1.png' as string | null,
    html: null,
    json: null,
  },
};
const plan = { applied: false, version: null, diff: '-a\n+b\n', loosened: [], warnings: [] };
const app = {
  name: 'shop',
  domains: ['shop.test'],
  mode: 'block',
  upstreams: [{ address: '127.0.0.1:1', backup: false, healthy: true, active: 0 }],
};
const everything = ['apps:read', 'apps:mode', 'config:read', 'config:write', 'replay'];
const options = {
  profiles: [
    { id: 'wordpress', title: 'WordPress', rules: ['Secret files', 'XML-RPC'] },
    { id: 'general', title: 'General site', rules: ['Secret files'] },
  ],
  technologies: [
    { id: 'wordpress', title: 'WordPress', also: 'woocommerce', profile: 'wordpress', popular: true },
    { id: 'django', title: 'Django', also: 'python', profile: 'general', popular: true },
    { id: 'go', title: 'Go', also: 'golang gin', profile: 'general', popular: false },
  ],
  http: true,
  https: true,
  acme: false,
};
const extras = { profile: null, acme: null, certificate: null, logo: null };
const routes = (scopes: string[]) => ({
  'GET /auth/me': { body: { name: 'a', role: 'admin', scopes, apps: [], recovery_codes: 9 } },
  'GET /apps': { body: [app] },
  'GET /apps/shop': { body: { settings, revision: 'r1', rules: [] } },
  'GET /readiness': { body: [] },
  'GET /app-options': { body: options },
});
const change = async (label: string, value: string) =>
  fireEvent.input(await screen.findByLabelText(label), { target: { value } });
/** Types into a field that makes tags, and leaves it. */
const addTag = async (label: string, value: string) => {
  await change(label, value);
  await fireEvent.blur(screen.getByLabelText(label));
};
const press = async (name: string) =>
  fireEvent.click(await screen.findByRole('button', { name }));

test('changes settings only after they were shown', async () => {
  const loosened = ['application shop: threshold 5 becomes 9'];
  const sent = serve({
    ...routes(everything),
    'POST /apps/shop': (body) => {
      const { dry_run } = body as { dry_run: boolean };
      return { body: { ...plan, loosened, version: dry_run ? null : 2, applied: !dry_run } };
    },
  });
  router.go('/apps/shop/detection');
  render(App);
  await change('Points needed to block', '9');
  await press('Review changes');
  const apply: HTMLButtonElement = await screen.findByRole('button', { name: 'Apply' });
  expect(apply.disabled).toBe(true);
  await fireEvent.click(screen.getByLabelText('I accept this weaker protection'));
  await fireEvent.click(apply);
  expect(await screen.findByText('Version 2 is active.')).toBeTruthy();
  const bodies = sent.filter(({ method }) => method === 'POST').map(({ body }) => body);
  const wanted = { ...extras, settings: { ...settings, threshold: 9 }, revision: 'r1', note: '',
    secrets: { captcha_secret: null, gate_password: null, gate_secret: null } };
  expect(bodies).toEqual([
    { ...wanted, dry_run: true, accept_loosening: false },
    { ...wanted, dry_run: false, accept_loosening: true },
  ]);
});

test('keeps changes while looking at another part', async () => {
  serve(routes(everything));
  router.go('/apps/shop/proxy');
  render(App);
  await addTag('Domain', 'https://WWW.shop.test/cart');
  await fireEvent.click(screen.getByRole('link', { name: 'HTTPS' }));
  expect(await screen.findByText(/Without HTTPS, anyone/)).toBeTruthy();
  await fireEvent.click(screen.getByRole('link', { name: 'Connection' }));
  expect(await screen.findByText('www.shop.test')).toBeTruthy();
  await press('Discard');
  expect(await screen.findByRole('button', { name: 'Remove shop.test' })).toBeTruthy();
  expect(screen.queryByText('www.shop.test')).toBeNull();
});

test('durations and sizes are shown in units that people use', async () => {
  const limits = { ...settings.limits, body_bytes: 8 * 1024 * 1024 };
  const sent = serve({
    ...routes(everything),
    'GET /apps/shop': { body: { settings: { ...settings, limits }, revision: 'r1', rules: [] } },
    'POST /apps/shop': { body: plan },
  });
  router.go('/apps/shop/detection');
  render(App);
  const size: HTMLInputElement = await screen.findByLabelText('Whole request');
  expect(size.value).toBe('8');
  await change('Whole request', '20');
  await fireEvent.click(screen.getByRole('link', { name: 'Connection' }));
  const wait: HTMLInputElement = await screen.findByLabelText('Longest silence during an answer');
  expect(wait.value).toBe('1');
  await change('Longest silence during an answer', '5');
  await press('Review changes');
  await screen.findByText('Apply');
  expect(sent.at(-1)?.body).toMatchObject({
    settings: {
      limits: { body_bytes: 20 * 1024 * 1024 },
      timeouts: { connect_seconds: 5, read_seconds: 300 },
    },
  });
});

test('the list finds applications by name, domain and state', async () => {
  const blog = { ...app, name: 'blog', domains: ['news.test'], mode: 'detect' };
  serve({ ...routes(everything), 'GET /apps': { body: [app, blog] } });
  router.go('/apps');
  render(App);
  expect(await screen.findByRole('link', { name: 'blog' })).toBeTruthy();
  await change('Search applications', 'news');
  expect(screen.queryByRole('link', { name: 'shop' })).toBeNull();
  expect(screen.getByRole('link', { name: 'blog' })).toBeTruthy();
  await change('Search applications', '');
  await fireEvent.click(screen.getByRole('radio', { name: 'Protect' }));
  expect(screen.queryByRole('link', { name: 'blog' })).toBeNull();
  await fireEvent.click(screen.getByRole('radio', { name: 'Needs attention' }));
  expect(screen.getByText(/No application matches/)).toBeTruthy();
});

test('without applications, the list says how to start', async () => {
  serve({ ...routes(everything), 'GET /apps': { body: [] } });
  router.go('/apps');
  render(App);
  expect(await screen.findByText('Protect your first application')).toBeTruthy();
  await press('+ Add application');
  expect(await screen.findByText('Where is your application?')).toBeTruthy();
});

test('an operator can turn protection off for a while, with a reason', async () => {
  const sent = serve({
    ...routes(['apps:read', 'apps:mode', 'config:read']),
    'POST /apps/shop/mode': { body: plan },
  });
  router.go('/apps/shop');
  render(App);
  await fireEvent.click(await screen.findByRole('radio', { name: /Off/ }));
  await change('Reason', 'repair');
  await press('Review changes');
  expect(await screen.findByText('Change the mode of shop')).toBeTruthy();
  expect(sent.at(-1)?.body).toEqual({
    mode: 'off',
    reason: 'repair',
    hours: 1,
    dry_run: true,
    accept_loosening: false,
  });
  expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
});

test('the wizard tests the upstream, and adds an application that it then checks', async () => {
  const sent = serve({
    ...routes([...everything, 'events:read']),
    'POST /upstream-test': (body) => ({
      body:
        (body as { address: string }).address === '127.0.0.1:3000'
          ? { status: 200, milliseconds: 12, problem: null, technology: 'wordpress' }
          : { status: null, milliseconds: null, problem: 'refused the connection' },
    }),
    'POST /apps': (body) => {
      const { dry_run } = body as { dry_run: boolean };
      return { body: { ...plan, version: dry_run ? null : 2, applied: !dry_run } };
    },
    'POST /apps/blog/check': {
      body: {
        domains: [{ domain: 'blog.test', addresses: [], here: false }],
        visit: { passed: true, message: 'The application answered (HTTP 200)', status: 200, milliseconds: 3 },
        attack: { passed: true, message: 'The sample attack was blocked', event: 'RKT-1' },
      },
    },
  });
  router.go('/apps');
  render(App);
  await press('+ Add application');
  await addTag('Domain', 'blog.test');
  // The name follows the domain.
  expect((await screen.findByLabelText<HTMLInputElement>('Name in this panel')).value).toBe('blog');
  await change('Application address 1', '127.0.0.1:1');
  await press('Test address 1');
  expect(await screen.findByText(/refused the connection/)).toBeTruthy();
  await change('Application address 1', '127.0.0.1:3000');
  // The answer was about another address.
  expect(screen.queryByText(/refused the connection/)).toBeNull();
  await press('Test address 1');
  expect(await screen.findByText('✓ 12 ms')).toBeTruthy();

  await press('Continue');
  // It is only a suggestion.
  expect(await screen.findByText('This looks like WordPress.')).toBeTruthy();
  const unknown: HTMLInputElement = screen.getByRole('radio', { name: /Not listed/ });
  expect(unknown.checked).toBe(true);
  await press('Use WordPress');
  expect(screen.getByRole<HTMLInputElement>('radio', { name: 'WordPress' }).checked).toBe(true);
  expect(screen.queryByText('This looks like WordPress.')).toBeNull();
  expect(screen.getByText(/plus 2 extra rules for WordPress/)).toBeTruthy();
  await press('Continue');
  await fireEvent.click(await screen.findByRole('radio', { name: /Let's Encrypt/ }));
  await change('Email', 'a@blog.test');
  const terms: HTMLInputElement = screen.getByRole('checkbox', { name: /terms of service/ });
  expect(terms.required).toBe(true);
  await fireEvent.click(terms);
  await press('Continue');
  expect(await screen.findByText(/2 extra rules for WordPress/)).toBeTruthy();
  await press('Review and add');
  await press('Apply');
  expect(await screen.findByText(/Version 2 is active./)).toBeTruthy();
  expect(screen.getByText('Point your domain to this server')).toBeTruthy();

  const [first, second] = sent.filter(
    ({ method, path }) => method === 'POST' && path === '/apps',
  );
  expect(first?.body).toEqual({
    settings: {
      name: 'blog',
      domains: ['blog.test'],
      upstreams: [{ address: '127.0.0.1:3000', weight: 1, backup: false }],
      upstream_http2: false,
      client_ip: { header: 'x-forwarded-for', trusted_proxies: [] },
      tls: {
        acme: true,
        certificate: null,
        key: null,
        min_version: '1.2',
        redirect: true,
        hsts: false,
      },
      mode: 'block',
    },
    profile: 'wordpress',
    acme: { email: 'a@blog.test', accept_terms: true },
    secrets: { captcha_secret: null, gate_password: null, gate_secret: null },
    certificate: null,
    logo: null,
    revision: null,
    note: '',
    dry_run: true,
    accept_loosening: false,
  });
  expect(second?.body).toMatchObject({ dry_run: false });

  await press('Test now');
  expect(await screen.findByText(/Not found/)).toBeTruthy();
  expect(screen.getByText(/The sample attack was blocked/)).toBeTruthy();
  expect(screen.getByRole('button', { name: 'View event' })).toBeTruthy();
});

test('nobody needs to find their technology in the list', async () => {
  const sent = serve({ ...routes(everything), 'POST /apps': { body: plan } });
  router.go('/apps');
  render(App);
  await press('+ Add application');
  await addTag('Domain', 'blog.test');
  await change('Application address 1', '127.0.0.1:3000');
  await press('Continue');
  expect(screen.queryByRole('radio', { name: 'Go' })).toBeNull();
  await change('Search technologies', 'golang');
  await fireEvent.click(screen.getByRole('radio', { name: 'Go' }));
  expect(screen.getByText(/Go needs no special rules/)).toBeTruthy();
  await change('Search technologies', 'cobol');
  expect(screen.getByText(/“cobol” is not in the list, and that is fine/)).toBeTruthy();
  await fireEvent.keyDown(screen.getByLabelText('Search technologies'), { key: 'Enter' });
  expect(screen.getByRole<HTMLInputElement>('radio', { name: /Not listed/ }).checked).toBe(true);
  await press('Continue');
  await press('Continue');
  await press('Review and add');
  await screen.findByText('Apply');
  expect(sent.at(-1)?.body).toMatchObject({ profile: 'general' });
});

test('certificates are only offered when the proxy accepts HTTPS', async () => {
  serve({ ...routes(everything), 'GET /app-options': { body: { ...options, https: false } } });
  router.go('/apps/shop/tls');
  render(App);
  for (const name of [/Let's Encrypt/, 'Upload a certificate', 'Files on the server']) {
    expect((await screen.findByRole<HTMLInputElement>('radio', { name })).disabled).toBe(true);
  }
  expect(screen.getByText(/The proxy does not accept HTTPS yet/)).toBeTruthy();
});

test('uploads a certificate, and forgets the key afterwards', async () => {
  const sent = serve({
    ...routes(everything),
    'POST /apps/shop': (body) => {
      const { dry_run } = body as { dry_run: boolean };
      return { body: { ...plan, version: dry_run ? null : 3, applied: !dry_run } };
    },
  });
  router.go('/apps/shop/tls');
  render(App);
  await fireEvent.click(await screen.findByRole('radio', { name: 'Upload a certificate' }));
  for (const [label, text] of [
    ['Certificate', 'certificate contents'],
    ['Private key', 'key contents'],
  ] as const) {
    const input = await screen.findByLabelText(label, { selector: 'input[type=file]' });
    const file = new File([text], 'a.pem');
    file.text = async () => text;
    await fireEvent.change(input, { target: { files: [file] } });
  }
  expect((await screen.findAllByText('✓ Loaded.')).length).toBe(2);
  await press('Review changes');
  expect(sent.at(-1)?.body).toMatchObject({
    settings: { tls: { acme: false, certificate: null, key: null } },
    certificate: { certificate: 'certificate contents', key: 'key contents' },
    acme: null,
  });
  await press('Apply');
  expect(await screen.findByText('Version 3 is active.')).toBeTruthy();
  expect(screen.queryByText('✓ Loaded.')).toBeNull();
});

test('the block page is previewed by the server, with the changes that are not applied yet', async () => {
  const previews: unknown[] = [];
  HTMLFormElement.prototype.submit = function () {
    expect(document.querySelector(`iframe[name="${this.target}"]`)).toBeTruthy();
    previews.push(JSON.parse(String(new FormData(this).get('preview'))));
  };
  const sent = serve({ ...routes(everything), 'POST /apps/shop': { body: plan } });
  router.go('/apps/shop/blocking');
  render(App);
  await change('Title', 'Sorry');
  await press('Remove logo');
  await fireEvent.click(await screen.findByLabelText('Use custom JSON'));
  const wanted = {
    ...settings.block_page,
    title: 'Sorry',
    logo: null,
    json: '{"error": "request_rejected", "id": "{{id}}"}',
  };
  await vi.waitFor(() => expect(previews.at(-1)).toEqual({ settings: wanted, logo: null }), 2000);
  await press('Review changes');
  await screen.findByText('Apply');
  expect(sent.at(-1)?.body).toMatchObject({ settings: { block_page: wanted }, logo: null });
});

test('the wizard makes the DNS records after the application is there', async () => {
  const record = {
    id: null, kind: 'A', name: 'blog.test', content: '203.0.113.7', data: null, priority: null, ttl: 1,
    proxied: true, comment: '', tags: [], flatten: false, ipv4_only: false, ipv6_only: false, modified: '',
  };
  const link = {
    domain: 'blog.test', state: 'add', zone: 'blog.test', before: [], after: [record], proxied: true, proxiable: true, note: null,
  };
  const proxy = { header: 'cf-connecting-ip', networks: ['192.0.2.0/24'] };
  let failed = true;
  const sent = serve({
    ...routes([...everything, 'dns:read', 'dns:write']),
    'POST /apps': (body) => {
      const { dry_run } = body as { dry_run: boolean };
      return { body: { ...plan, version: dry_run ? null : 2, applied: !dry_run } };
    },
    'POST /dns/check': { body: { domains: [link], proxy } },
    'POST /dns/link': () =>
      failed
        ? { status: 503, body: { error: 'main answered HTTP 503' } }
        : { body: { domains: [{ ...link, state: 'done' }], proxy } },
  });
  router.go('/apps');
  render(App);
  await press('+ Add application');
  await addTag('Domain', 'blog.test');
  await change('Application address 1', '127.0.0.1:3000');
  expect(await screen.findByText('Has no DNS record yet.')).toBeTruthy();
  await press('Continue');
  await press('Continue');
  await press('Continue');
  await press('Review and add');
  await press('Apply');
  // The application stays, and the records can be tried again.
  expect(await screen.findByText(/main answered HTTP 503/i)).toBeTruthy();
  failed = false;
  await press('Try again');
  expect(await screen.findByText('Leads to this server now.')).toBeTruthy();
  const changes = sent.filter(({ method, path }) => method === 'POST' && /^\/(apps|dns\/link)$/.test(path));
  expect(changes.map(({ path }) => path)).toEqual(['/apps', '/apps', '/dns/link', '/dns/link']);
  expect(changes[0]?.body).toMatchObject({
    settings: { client_ip: { header: 'cf-connecting-ip', trusted_proxies: ['192.0.2.0/24'] } },
  });
});
