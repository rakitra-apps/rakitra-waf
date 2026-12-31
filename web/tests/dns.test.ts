// SPDX-License-Identifier: AGPL-3.0-only
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte';
import { afterEach, beforeAll, expect, test, vi } from 'vitest';
import App from '../src/App.svelte';
import { trust } from '../src/lib/dns-link.svelte';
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

const scopes = ['apps:read', 'config:read', 'config:write', 'dns:read', 'dns:write'];
const me = { body: { name: 'a', role: 'admin', scopes, apps: [], recovery_codes: 9 } };
const types = [
  { name: 'A', proxiable: true, priority: false, fields: [] },
  {
    name: 'CAA',
    proxiable: false,
    priority: false,
    fields: [
      { name: 'flags', number: true, min: 0, max: 255, choices: [] },
      { name: 'tag', number: false, min: 0, max: 0, choices: ['issue', 'iodef'] },
      { name: 'value', number: false, min: 0, max: 0, choices: [] },
    ],
  },
];
const record = {
  id: 'r1',
  kind: 'A',
  name: 'shop.test',
  content: '198.51.100.9',
  data: null,
  priority: null,
  ttl: 1,
  proxied: true,
  comment: '',
  tags: [],
  flatten: false,
  ipv4_only: false,
  ipv6_only: false,
  modified: '2027-01-01T00:00:00Z',
};
const zone = {
  provider: 'main',
  kind: 'cloudflare',
  name: 'shop.test',
  status: 'active',
  paused: false,
  name_servers: [],
};
const cloudflare = {
  kind: 'cloudflare',
  title: 'Cloudflare',
  credentials: [{ name: 'token', label: 'API token', secret: true, choices: [] }],
  steps: ['Create the token, copy it, and paste it here.'],
  link: 'https://cloudflare.test/tokens',
  types,
  name_label: 'Name',
  value_label: 'Content',
  comment_label: 'Comment' as string | null,
  ttl: { min: 30, max: 86400, usual: 1, automatic: true },
  proxy: true,
  tags: true,
  flatten: true,
  dnssec: true,
  sets: false,
};
/** Several credentials, no proxy, and words of its own. */
const ovh = {
  ...cloudflare,
  kind: 'ovhcloud',
  title: 'OVHcloud',
  credentials: [
    {
      name: 'region',
      label: 'Region of the account',
      secret: false,
      choices: [
        { value: 'eu', label: 'Europe', link: 'https://eu.test/' },
        { value: 'ca', label: 'Canada and Asia', link: 'https://ca.test/' },
      ],
    },
    { name: 'application_key', label: 'Application key', secret: false, choices: [] },
    { name: 'consumer_key', label: 'Consumer key', secret: true, choices: [] },
  ],
  types: types.map((one) => ({ ...one, proxiable: false })),
  name_label: 'Sub-domain',
  value_label: 'Target',
  comment_label: null,
  proxy: false,
  tags: false,
  flatten: false,
};
const overview = {
  addresses: ['203.0.113.7'],
  providers: [{ name: 'main', kind: 'cloudflare', error: null }],
  kinds: [cloudflare, ovh],
};
const plan = { applied: false, version: null, diff: '+ x', loosened: [], warnings: [] };
const link = { domain: 'shop.test', zone: 'shop.test', before: [], after: [], proxied: true, proxiable: true, note: null };
const proxy = { header: 'cf-connecting-ip', networks: ['192.0.2.0/24'] };
const press = async (name: string | RegExp) =>
  fireEvent.click(await screen.findByRole('button', { name }));
const change = async (label: string, value: string) =>
  fireEvent.input(await screen.findByLabelText(label), { target: { value } });

test('the token is sent once and never shown again', async () => {
  const sent = serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /dns': { body: { ...overview, addresses: [], providers: [] } },
    'GET /dns/zones': { body: { zones: [], problems: [] } },
    'POST /dns/test': { body: { message: 'It works. Domains: shop.test' } },
    'POST /dns': { body: plan },
  });
  router.go('/dns/provider');
  render(App);
  await press('Cloudflare');
  const field: HTMLInputElement = await screen.findByLabelText(/token/i);
  expect(field.type).toBe('password');
  await fireEvent.input(field, { target: { value: 'secret' } });
  const form = field.closest('form');
  if (form) await fireEvent.submit(form);
  expect(await screen.findByRole('button', { name: 'Apply' })).toBeTruthy();
  const paths = sent.filter(({ method }) => method === 'POST');
  expect(paths.map(({ path }) => path)).toEqual(['/dns/test', '/dns']);
  expect(paths[1]?.body).toMatchObject({ provider: { kind: 'cloudflare', credentials: { token: 'secret' } }, dry_run: true });
});

test('every provider asks for its own credentials', async () => {
  const sent = serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /dns': { body: { ...overview, addresses: [], providers: [] } },
    'GET /dns/zones': { body: { zones: [], problems: [] } },
    'POST /dns/test': { body: { message: 'It works. Domains: shop.test' } },
    'POST /dns': { body: plan },
  });
  router.go('/dns/provider');
  render(App);
  const choice = await screen.findByRole('button', { name: 'OVHcloud' });
  expect(choice.querySelector('img')?.getAttribute('src')).toContain('ovhcloud');
  await press('OVHcloud');
  expect(screen.queryByLabelText('API token')).toBeNull();
  const page = () => screen.getByRole('link', { name: 'Open OVHcloud' }).getAttribute('href');
  expect(page()).toBe('https://eu.test/');
  const region = screen.getByLabelText('Region of the account');
  await fireEvent.change(region, { target: { value: 'ca' } });
  expect(page()).toBe('https://ca.test/');
  await change('Application key', 'key');
  expect(screen.getByLabelText<HTMLInputElement>('Consumer key').type).toBe('password');
  await change('Consumer key', 'secret');
  const form = region.closest('form');
  if (form) await fireEvent.submit(form);
  expect(await screen.findByRole('button', { name: 'Apply' })).toBeTruthy();
  expect(sent.filter(({ method }) => method === 'POST').at(-1)?.body).toMatchObject({
    provider: {
      kind: 'ovhcloud',
      credentials: { region: 'ca', application_key: 'key', consumer_key: 'secret' },
    },
  });
});

test('records only have what their provider can do', async () => {
  const locked = { ...record, id: 'r2', name: 'www.shop.test', proxied: false, locked: 'It is locked at Alibaba Cloud.' };
  serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /dns': { body: { ...overview, providers: [{ name: 'main', kind: 'ovhcloud', error: null }] } },
    'GET /dns/zones': { body: { zones: [{ ...zone, kind: 'ovhcloud' }], problems: [] } },
    'POST /dns/zones/shop.test/search': {
      body: { records: [{ ...record, proxied: false }, locked], total: 2, page: 1, pages: 1 },
    },
  });
  router.go('/dns');
  render(App);
  expect(await screen.findByRole('button', { name: 'Remove A shop.test' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Remove A www.shop.test' })).toBeNull();
  expect(screen.queryByText('Proxied')).toBeNull();
  await press('Add a record');
  const form = within(await screen.findByRole('dialog'));
  expect(form.getByLabelText(/Sub-domain/)).toBeTruthy();
  expect(form.getByLabelText(/Target/)).toBeTruthy();
  expect(form.queryByLabelText(/Comment/)).toBeNull();
  expect(form.queryByLabelText(/through/i)).toBeNull();
});

test('a record is only removed after its warnings were accepted', async () => {
  const warned = {
    applied: false,
    changes: [{ action: 'remove', kind: 'A', name: 'shop.test', before: '198.51.100.9', after: null }],
    warnings: ['visitors of the application shop use shop.test'],
    note: null,
  };
  const sent = serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /dns': { body: overview },
    'GET /dns/zones': { body: { zones: [zone], problems: [] } },
    'POST /dns/zones/shop.test/search': { body: { records: [record], total: 1, page: 1, pages: 1 } },
    'POST /dns/zones/shop.test/records': (body) => ({
      body: { ...warned, applied: !(body as { dry_run: boolean }).dry_run },
    }),
  });
  router.go('/dns');
  render(App);
  await press('Remove A shop.test');
  const apply = await screen.findByRole<HTMLButtonElement>('button', { name: 'Apply' });
  expect(apply.disabled).toBe(true);
  await fireEvent.click(screen.getByLabelText('I want this'));
  await fireEvent.click(apply);
  expect(await screen.findByText('Your DNS provider has the change.')).toBeTruthy();
  const changes = sent.filter(({ path }) => path.endsWith('/records')).map(({ body }) => body);
  expect(changes).toEqual([
    { remove: [record], dry_run: true, accept_warnings: false },
    { remove: [record], dry_run: false, accept_warnings: true },
  ]);

  // The form has what the type needs.
  await press('Add a record');
  const form = within(await screen.findByRole('dialog'));
  await fireEvent.change(form.getByLabelText('Type'), { target: { value: 'CAA' } });
  expect(await form.findByLabelText('flags')).toBeTruthy();
  expect(form.queryByLabelText(/Through the proxy/)).toBeNull();
});

test('a domain that leads elsewhere is only replaced when someone chooses that', async () => {
  const after = { ...record, id: null, content: '203.0.113.7' };
  const elsewhere = { ...link, domain: 'waf.shop.test', state: 'elsewhere', before: [record], after: [after] };
  const sent = serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /remote-access': {
      body: {
        listen: '0.0.0.0:443', urls: ['https://waf.shop.test'], allow: [], trusted_proxies: [],
        client_ip_header: 'x-forwarded-for', acme: true, days_left: 80, fingerprint: null, error: null,
        certificate: null, key: null, acme_error: null, acme_retry: null, level: 'danger',
      },
    },
    'GET /remote-access/vpn': { body: { open: null, interfaces: [] } },
    'GET /app-options': { body: { acme: true, http: true, https: true, profiles: [], technologies: [] } },
    'POST /dns/check': { body: { domains: [elsewhere], proxy } },
    'POST /dns/link': { body: { domains: [{ ...elsewhere, state: 'done' }], proxy } },
  });
  router.go('/server/remote');
  render(App);
  await press('DNS records');
  const keep = await screen.findByRole<HTMLInputElement>('radio', { name: 'Leave it as it is' });
  expect(keep.checked).toBe(true);
  expect(screen.queryByRole('button', { name: 'Make the records' })?.hasAttribute('disabled') ?? true).toBe(true);
  await fireEvent.click(screen.getByRole('radio', { name: /Replace it/ }));
  await press('Make the records');
  expect(await screen.findByText('Leads to this server now.')).toBeTruthy();
  expect(sent.find(({ path }) => path === '/dns/link')?.body).toEqual({
    domains: ['waf.shop.test'],
    vpn: false,
    proxied: true,
    replace: [record],
  });
});

test('the panel is opened in the VPN for some devices', async () => {
  const sent = serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /remote-access': { body: null },
    'GET /remote-access/vpn': {
      body: {
        open: null,
        interfaces: [
          { name: 'eth0', address: '10.11.0.5', network: '10.11.0.0/22', outgoing: true },
          { name: 'wg0', address: '10.8.0.1', network: '10.8.0.0/24', outgoing: false },
        ],
      },
    },
    'GET /app-options': { body: { acme: true, http: true, https: true, profiles: [], technologies: [] } },
    'POST /remote-access/vpn': { body: { ...plan, loosened: ['admin.vpn was opened'] } },
  });
  router.go('/server/remote');
  render(App);
  await fireEvent.click(await screen.findByRole('switch', { name: 'Open in the VPN' }));
  // Never the address that leads to the internet.
  const address = await screen.findByLabelText<HTMLInputElement>('Address of this server in the VPN');
  expect(address.value).toBe('10.8.0.1');
  await change('Devices in the VPN that may connect', '10.8.0.2, 10.8.0.3');
  const form = address.closest('form');
  if (form) await fireEvent.submit(form);
  const apply = await screen.findByRole<HTMLButtonElement>('button', { name: 'Apply' });
  expect(apply.disabled).toBe(true);
  expect(sent.find(({ method, path }) => method === 'POST' && path === '/remote-access/vpn')?.body).toEqual({
    enabled: true,
    address: '10.8.0.1',
    allow: ['10.8.0.2', '10.8.0.3'],
    dry_run: true,
    accept_loosening: false,
  });
});

test('a new proxy is trusted next to those that are there', () => {
  const none = { header: 'x-forwarded-for', trusted_proxies: [] };
  expect(trust(none, undefined)).toBe(none);
  expect(trust(none, proxy)).toEqual({ header: 'cf-connecting-ip', trusted_proxies: ['192.0.2.0/24'] });
  const other = { header: 'x-real-ip', trusted_proxies: ['10.0.0.1', '192.0.2.0/24'] };
  expect(trust(other, proxy)).toEqual(other);
});

const options = { acme: true, http: true, https: true, profiles: [], technologies: [] };
const addDomain = async (value: string) => {
  await change('Domain', value);
  await fireEvent.blur(screen.getByLabelText('Domain'));
};

test('the wizard asks about a proxy once, and not when the provider knows it', async () => {
  const fresh = { ...link, state: 'add', after: [{ ...record, id: null, content: '203.0.113.7' }] };
  let known = true;
  serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /apps': { body: [] },
    'GET /app-options': { body: options },
    'POST /dns/check': () => ({
      body: known
        ? { domains: [fresh], proxy }
        : { domains: [{ ...fresh, state: 'manual', proxiable: false, proxied: false }], proxy: null },
    }),
  });
  router.go('/apps');
  render(App);
  await press('+ Add application');
  const question = 'Do visitors come through a CDN or another proxy first?';
  expect(await screen.findByText(question)).toBeTruthy();
  await addDomain('shop.test');
  const through = await screen.findByRole<HTMLInputElement>('radio', { name: /Through the proxy of your DNS provider/ });
  expect(through.checked).toBe(true);
  expect(screen.queryByText(question)).toBeNull();
  expect(screen.queryByRole('checkbox', { name: /proxy/i })).toBeNull();

  known = false;
  await addDomain('other.test');
  expect(await screen.findByText(question)).toBeTruthy();
  expect(screen.queryByRole('radio', { name: /Through the proxy of your DNS provider/ })).toBeNull();
});

test('a domain that is added to an application shows where it leads', async () => {
  const settings = {
    name: 'shop',
    domains: ['shop.test'],
    upstreams: [{ address: '127.0.0.1:1', weight: 1, backup: false }],
    balance: 'round_robin',
    upstream_tls: { verify: true, server_name: null, ca: null },
    health_check: null,
    timeouts: { connect_seconds: 5, read_seconds: 60 },
    client_ip: { trusted_proxies: [], header: 'x-forwarded-for' },
    tls: null,
    mode: 'block',
  };
  let now = settings;
  const app = { name: 'shop', domains: ['shop.test'], mode: 'block', upstreams: [] };
  const fresh = {
    ...link,
    domain: 'www.shop.test',
    state: 'add',
    after: [{ ...record, id: null, name: 'www.shop.test', content: '203.0.113.7' }],
  };
  const sent = serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /apps': { body: [app] },
    'GET /apps/shop': () => ({ body: { settings: now, revision: 'r1', rules: [] } }),
    'GET /readiness': { body: [] },
    'GET /app-options': { body: options },
    'POST /dns/check': { body: { domains: [fresh], proxy } },
    'POST /dns/link': { body: { domains: [{ ...fresh, state: 'done' }], proxy } },
    'POST /apps/shop': (body) => {
      const { dry_run, settings: wanted } = body as { dry_run: boolean; settings: typeof settings };
      if (!dry_run) now = wanted;
      return { body: { ...plan, applied: !dry_run, version: dry_run ? null : 2 } };
    },
  });
  router.go('/apps/shop/proxy');
  render(App);
  await screen.findByRole('button', { name: 'Remove shop.test' });
  expect(screen.queryByText('Where your new domains lead')).toBeNull();
  await addDomain('www.shop.test');
  expect(await screen.findByText('Where your new domains lead')).toBeTruthy();
  expect(await screen.findByText('Has no DNS record yet.')).toBeTruthy();
  expect(sent.find(({ path }) => path === '/dns/check')?.body).toMatchObject({ domains: ['www.shop.test'] });
  await press('Review changes');
  await press('Apply');
  expect(await screen.findByText('Leads to this server now.')).toBeTruthy();
  const saved = sent.filter(({ method, path }) => method === 'POST' && path === '/apps/shop').at(-1)?.body;
  expect(saved).toMatchObject({
    settings: { client_ip: { header: 'cf-connecting-ip', trusted_proxies: ['192.0.2.0/24'] } },
  });
  expect(sent.find(({ path }) => path === '/dns/link')?.body).toEqual({
    domains: ['www.shop.test'],
    vpn: false,
    proxied: true,
    replace: [],
  });
});
