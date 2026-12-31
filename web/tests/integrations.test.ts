// SPDX-License-Identifier: AGPL-3.0-only
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte';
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
  localStorage.clear();
});

const me = {
  body: {
    name: 'a',
    role: 'admin',
    scopes: ['config:read', 'config:write', 'events:read'],
    apps: [], recovery_codes: 9,
  },
};
const status = { last_sent: null, error: null };
const integrations = {
  metrics: null,
  notifications: {
    telegram: { chat_id: '-100', status },
    discord: null,
    webhook: null,
    block_spikes: true,
    upstreams: true,
    certificates: true,
    every_block: false,
    pause_minutes: 15,
  },
  syslog: null,
};
const plan = { applied: false, version: null as number | null, diff: '+ x', loosened: [], warnings: [] };
const applied = { ...plan, applied: true, version: 4 };
const press = async (name: string) =>
  fireEvent.click(await screen.findByRole('button', { name }));
const change = async (label: string, value: string) =>
  fireEvent.input(await screen.findByLabelText(label), { target: { value } });
const bodies = (sent: { path: string; body: unknown }[], path: string) =>
  sent.filter((request) => request.path === path).map(({ body }) => body);

test('a channel keeps its secret unless there is a new one', async () => {
  let answer = plan;
  const sent = serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /integrations': { body: integrations },
    'POST /integrations/notifications': () => ({ body: answer }),
    'POST /integrations/test': { status: 422, body: { error: 'Telegram: refused' } },
  });
  router.go('/settings/notifications');
  render(App);
  await change('Chat', '-200');
  await fireEvent.click(await screen.findByLabelText('Discord'));
  await change('Webhook address', 'https://discord.test/secret');
  await press('Review and save notifications');
  await screen.findByRole('button', { name: 'Apply' });
  answer = applied;
  await press('Apply');
  expect(await screen.findByText(/Version 4 is active/)).toBeTruthy();
  const last = bodies(sent, '/integrations/notifications').at(-1);
  expect(last).toMatchObject({
    telegram: { chat_id: '-200', token: null },
    discord: { url: 'https://discord.test/secret' },
    webhook: null,
    pause_minutes: 15,
    dry_run: false,
  });
  // It is not kept in the page either.
  const field: HTMLInputElement = screen.getByLabelText('Webhook address');
  expect(field.value).toBe('');
  await press('Send a test message to Telegram');
  expect(await screen.findByText('Telegram: refused.')).toBeTruthy();
  expect(bodies(sent, '/integrations/test')).toEqual([{ target: 'telegram' }]);
});

test('a new token for metrics is shown once', async () => {
  let answer = { plan, token: null as string | null };
  const sent = serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /integrations': { body: integrations },
    'POST /integrations/metrics': () => ({ body: answer }),
  });
  router.go('/server/metrics');
  render(App);
  await fireEvent.click(await screen.findByLabelText('Share the numbers'));
  // Other computers may only read them with a token.
  await fireEvent.click(screen.getByLabelText('On another computer'));
  expect(screen.queryByLabelText('Ask for a token')).toBeNull();
  await fireEvent.click(screen.getByLabelText('On this server'));
  await fireEvent.click(screen.getByLabelText('Ask for a token'));
  await press('Review and save');
  await screen.findByRole('button', { name: 'Apply' });
  answer = { plan: applied, token: 'rwm_once' };
  await press('Apply');
  expect(await screen.findByText('rwm_once')).toBeTruthy();
  expect(bodies(sent, '/integrations/metrics').at(-1)).toMatchObject({
    enabled: true,
    listen: '127.0.0.1:9100',
    token: 'new',
  });
});

test('the panel is opened on a domain after agreeing to the terms', async () => {
  let answer = { ...plan, loosened: ['admin.remote was opened'] };
  const sent = serve({
    'GET /auth/me': me,
    'GET /alerts': { body: [] },
    'GET /remote-access': { body: null },
    'GET /remote-access/vpn': { body: { open: null, interfaces: [] } },
    'GET /app-options': { body: { acme: false, http: true, https: true, profiles: [], technologies: [] } },
    'POST /remote-access': () => ({ body: answer }),
  });
  router.go('/server/remote');
  render(App);
  expect(await screen.findByText('Closed for other computers')).toBeTruthy();
  await fireEvent.click(screen.getByLabelText('Allow other computers'));
  await change('Domains of this panel', 'waf.shop.test');
  await change('Who may connect', '203.0.113.7, 203.0.113.0/24');
  const proxies = screen.getByLabelText('Trusted proxies');
  await fireEvent.paste(proxies, { clipboardData: { getData: () => '198.51.100.0/24\n2001:db8::/32' } });
  await change("Header with the visitor's address", 'cf-connecting-ip');
  await fireEvent.click(screen.getByLabelText(/I accept/));
  // The form for the VPN has the same button.
  const form = within(proxies.closest('form') ?? document.body);
  await fireEvent.click(form.getByRole('button', { name: 'Review and save' }));
  const apply = await screen.findByRole('button', { name: 'Apply' });
  expect((apply as HTMLButtonElement).disabled).toBe(true);
  await fireEvent.click(screen.getByLabelText('I want this'));
  answer = { ...applied, loosened: [] };
  await press('Apply');
  expect(await screen.findByText(/Version 4 is active/)).toBeTruthy();
  expect(bodies(sent, '/remote-access').filter(Boolean).at(-1)).toEqual({
    enabled: true,
    listen: '',
    names: ['waf.shop.test'],
    allow: ['203.0.113.7', '203.0.113.0/24'],
    trusted_proxies: ['198.51.100.0/24', '2001:db8::/32'],
    client_ip_header: 'cf-connecting-ip',
    acme: true,
    source: 'acme',
    upload: null,
    certificate: null,
    key: null,
    consent: { email: '', accept_terms: true },
    dry_run: false,
    accept_loosening: true,
  });
});

test('the bell counts what is new', async () => {
  const alert = { time: 5, kind: 'upstream', app: 'shop', text: 'Upstream x of shop is down' };
  serve({ 'GET /auth/me': me, 'GET /alerts': { body: [alert] } });
  router.go('/protection/api');
  render(App);
  await press('Notifications, 1 new');
  expect(await screen.findByText('Upstream x of shop is down')).toBeTruthy();
  await press('Close');
  expect(await screen.findByRole('button', { name: 'Notifications' })).toBeTruthy();
});
