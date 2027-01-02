// SPDX-License-Identifier: AGPL-3.0-only
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { Alarm } from '../src/lib/alarm.svelte';
import { type Standard, danger, defaults, loadStandard } from '../src/lib/danger';
import { session } from '../src/lib/session.svelte';
import { choose, effectOf, sound, type Settings } from '../src/lib/sound.svelte';
import { Watch, type Request } from '../src/lib/watch.svelte';
import { MOST, chosen, originOf, server } from '../src/lib/world-traffic';
import { places } from '../src/lib/world';
import Sidebar from '../src/lib/components/sidebar.svelte';
import ShareLinks from '../src/lib/components/share-links.svelte';
import LivePage from '../src/pages/live.svelte';
import { serve } from './server';

const NOW = 1_800_000_000_000;
let number = 0;
const request = (more: Partial<Request> = {}): Request => ({
  number: ++number,
  time: NOW,
  app: 'shop',
  method: 'GET',
  path: '/products',
  status: 200,
  milliseconds: 12,
  client: '203.0.113.7',
  country: 'ID',
  browser: 'Firefox',
  system: 'Linux',
  action: 'passed',
  attack: false,
  category: null,
  rules: [],
  score: 0,
  threshold: 5,
  event: null,
  ...more,
});
const attack = (more: Partial<Request> = {}) =>
  request({
    action: 'blocked',
    attack: true,
    category: 'sql_injection',
    status: 403,
    score: 5,
    rules: [{ id: 'sqli-001', name: 'SQL commands' }],
    event: 'RKT-0000-0001',
    ...more,
  });
const limited = () => request({ action: 'blocked', category: 'rate', status: 429 });

beforeEach(() => localStorage.clear());
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  history.replaceState(null, '', '/');
});

test('each condition for danger works alone, and can be turned off', () => {
  const none: Standard = { on: true, passed: false, score: 0, many: 0, ignored: [] };
  const passed = attack({ action: 'flagged' });
  const serious = attack({ score: 10 });
  const many = Array<number>(20).fill(NOW);
  expect(danger(passed, [], { ...none, passed: true })).toBe('passed');
  expect(danger(serious, [], { ...none, score: 10 })).toBe('score');
  expect(danger(attack({ score: 9 }), [], { ...none, score: 10 })).toBeUndefined();
  expect(danger(attack(), many, { ...none, many: 20 })).toBe('many');
  expect(danger(attack(), many.slice(1), { ...none, many: 20 })).toBeUndefined();
  // Longer ago than a minute.
  expect(danger(attack(), many.map((time) => time - 60_000), { ...none, many: 20 })).toBeUndefined();
  for (const item of [passed, serious]) {
    expect(danger(item, many, none)).toBeUndefined();
    expect(danger(item, many, { ...defaults, on: false })).toBeUndefined();
    expect(danger(item, many, { ...defaults, ignored: ['sql_injection'] })).toBeUndefined();
  }
  expect(danger(limited(), many, defaults)).toBeUndefined();
});

test('the alarm rings once in 30 seconds, and the warning counts on', () => {
  const ring = vi.fn();
  const alarm = new Alarm(ring);
  const serious = () => attack({ score: 15 });
  alarm.see([attack()], NOW);
  expect(alarm.warning).toBeUndefined();
  alarm.see([serious(), serious()], NOW);
  alarm.see([serious()], NOW + 29_999);
  expect(ring).toHaveBeenCalledTimes(1);
  expect(alarm.warning?.count).toBe(3);
  alarm.see([serious()], NOW + 30_000);
  expect(ring).toHaveBeenCalledTimes(2);
  alarm.close();
  expect(alarm.warning).toBeUndefined();
  alarm.change({ on: false });
  alarm.see([serious()], NOW + 90_000);
  expect(ring).toHaveBeenCalledTimes(2);
  expect(loadStandard().on).toBe(false);
});

test('twenty attacks within a minute are dangerous', () => {
  const alarm = new Alarm(() => {});
  alarm.see(Array.from({ length: 19 }, () => attack()));
  expect(alarm.warning).toBeUndefined();
  alarm.see([attack()]);
  expect(alarm.warning?.reason).toBe('many');
});

test('broken settings are replaced by the usual ones', () => {
  localStorage.setItem('live-danger', '{"score":"x","many":-1,"ignored":5}');
  expect(loadStandard()).toEqual(defaults);
  localStorage.setItem('live-danger', 'nonsense');
  expect(loadStandard()).toEqual(defaults);
});

test('sounds are off at first, and the most important one comes first', () => {
  expect(sound.settings.on).toBe(false);
  expect([request(), limited(), attack()].map(effectOf)).toEqual(['access', 'block', 'attack']);
  const on: Settings = { on: true, access: true, block: true, attack: true, alarm: true, volume: 50 };
  const all = [request(), request(), limited(), attack(), attack()];
  expect(choose(all, on)).toEqual(['attack', 'block', 'access']);
  expect(choose(all, { ...on, attack: false, access: false })).toEqual(['block']);
  expect(choose(all, { ...on, on: false })).toEqual([]);
});

test('draws a mix when there are many requests', () => {
  const many = (count: number, make: () => Request) => Array.from({ length: count }, make);
  const count = (some: Request[]) => [
    some.filter(({ action }) => action === 'passed').length,
    some.filter(({ attack }) => attack).length,
    some.length,
  ];
  const some = chosen([...many(60, limited), ...many(60, attack), ...many(60, request)]);
  expect(count(some)).toEqual([30, 10, MOST]);
  // Not all at once.
  expect(count(some.slice(0, MOST / 2))).toEqual([15, 5, MOST / 2]);
  expect(count(chosen([...many(30, attack), ...many(20, request)]))).toEqual([20, 6, 26]);
  // A quiet site shows each of them.
  expect(count(chosen([attack(), request(), attack()]))).toEqual([1, 2, 3]);
  expect(count(chosen(many(50, attack)))).toEqual([0, 5, 5]);
});

test('a request starts in its country, or at the edge when nobody knows', () => {
  expect(originOf(request({ country: 'BR' }))).toEqual(places.get('BR'));
  expect(originOf(request({ country: null })).x).toBe(0);
  // The server is drawn in Indonesia. Requests from there must still be seen moving.
  const { x, y } = originOf(request({ country: 'ID' }));
  expect(Math.hypot(x - server.x, y - server.y)).toBeCloseTo(17);
});

test('the menu shows live traffic below Home, only while it is on', () => {
  const me = { name: 'a', role: 'viewer', scopes: ['events:read', 'apps:read'], apps: [] };
  const menu = () => screen.getAllByRole('link').map((link) => link.textContent?.trim());
  session.me = { ...me, live_traffic: false };
  render(Sidebar);
  expect(menu()).not.toContain('Live traffic');
  cleanup();
  session.me = { ...me, live_traffic: true };
  render(Sidebar);
  expect(menu().slice(0, 2)).toEqual(['Home', 'Live traffic']);
});

test('only what comes later is new', async () => {
  vi.useFakeTimers();
  const [old, later] = [request(), request()];
  const answers = [
    { enabled: true, next: 1, total: 5, flagged: 0, blocked: 1, requests: [old] },
    { enabled: true, next: 2, total: 10, flagged: 1, blocked: 3, requests: [later] },
    { enabled: false, next: 2, total: 0, flagged: 0, blocked: 0, requests: [] },
  ];
  const load = vi.fn(async () => answers.shift());
  const onnew = vi.fn();
  const watch = new Watch(load, onnew);
  watch.start();
  await vi.advanceTimersByTimeAsync(0);
  expect(onnew).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(1000);
  expect(load).toHaveBeenLastCalledWith(1);
  expect(onnew).toHaveBeenCalledWith([later]);
  expect(watch.requests).toEqual([later, old]);
  expect(watch.uncounted).toBe(4);
  // Also those that are not in the list.
  expect(watch.counts).toEqual({ passed: 2, flagged: 1, blocked: 2 });
  expect(watch.rate).toBe(5);
  // Turned off: nothing is shown, and nothing more is asked.
  await vi.advanceTimersByTimeAsync(1000);
  expect([watch.enabled, watch.requests]).toEqual([false, []]);
  await vi.advanceTimersByTimeAsync(20_000);
  expect(load).toHaveBeenCalledTimes(3);
});

const open = (answer: () => unknown, more = {}) => {
  history.replaceState(null, '', '/live#rws_secret');
  const sent = serve({ 'POST /share/traffic': () => ({ body: answer() }), ...more });
  render(LivePage);
  return sent;
};

test('a link is only used after a click', async () => {
  let state = 'new';
  const found = attack({ client: '203.0.113.x', event: null });
  const traffic = { enabled: true, next: 1, total: 1, flagged: 0, blocked: 1, requests: [found] };
  const expires = Date.now() + 3_600_000;
  const sent = open(
    () => (state === 'new' ? { state } : { state, expires, hours: 1, traffic }),
    {
      'POST /share/claim': () => {
        state = 'active';
        return { body: { message: 'ok' } };
      },
    },
  );
  const button = await screen.findByRole('button', { name: 'Use it on this device' });
  expect(sent.some(({ path }) => path === '/share/claim')).toBe(false);
  await fireEvent.click(button);
  const row = await screen.findByRole('button', { name: /GET \/products/ });
  expect(row.textContent).toMatch(/SQL injection/);
  await fireEvent.click(row);
  expect(screen.getByText('SQL commands')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Show the event' })).toBeNull();
});

test('an expired link asks for a code', async () => {
  let state = 'expired';
  const sent = open(() => ({ state, hours: 24, expires: 1 }), {
    'POST /share/renew': () => {
      state = 'other';
      return { body: { message: 'ok' } };
    },
  });
  await fireEvent.input(await screen.findByLabelText('6-digit code'), { target: { value: '123456' } });
  await fireEvent.click(screen.getByRole('button', { name: 'Renew' }));
  expect(await screen.findByText('This link is used on another device')).toBeTruthy();
  const renewed = sent.find(({ path }) => path === '/share/renew');
  expect(renewed?.body).toEqual({ token: 'rws_secret', code: '123456' });
});

test('a withdrawn link says so and stops asking', async () => {
  history.replaceState(null, '', '/live#rws_secret');
  const gone = { status: 404, body: { error: 'this link does not work anymore' } };
  const sent = serve({ 'POST /share/traffic': gone });
  render(LivePage);
  expect(await screen.findByText('This link does not work')).toBeTruthy();
  expect(sent).toHaveLength(1);
});

test('makes a link with a code, and warns about whole IP addresses', async () => {
  const settings = { enabled: true, sharing: true, max_links: 1 };
  const shares: unknown[] = [];
  const urls = ['https://waf.example.com'];
  const share = {
    id: 'a',
    creator: 'ana@example.com',
    apps: [],
    addresses: 'full',
    hours: 168,
    created: NOW,
    expires: Date.now() + 1000,
    state: 'active',
    device: null,
  };
  const sent = serve({
    'GET /shares': () => ({ body: { settings, urls, shares } }),
    'POST /shares': () => {
      shares.push(share);
      return { body: { path: '/live#rws_new', urls, share } };
    },
  });
  HTMLDialogElement.prototype.showModal ??= () => {};
  render(ShareLinks, { apps: [{ name: 'shop' }], onclose: () => {} });
  await fireEvent.click(await screen.findByLabelText('7 days'));
  expect(screen.queryByText(/personal data/)).toBeNull();
  await fireEvent.click(screen.getByLabelText('Show'));
  expect(screen.getByText(/personal data/)).toBeTruthy();
  const code = screen.getByLabelText('Code from your authenticator app');
  await fireEvent.input(code, { target: { value: '123456' } });
  await fireEvent.click(screen.getByText('Create link'));
  expect(await screen.findByText('https://waf.example.com/live#rws_new')).toBeTruthy();
  const made = sent.find(({ method, path }) => method === 'POST' && path === '/shares');
  expect(made?.body).toEqual({ apps: [], addresses: 'full', hours: 168, code: '123456' });
  // The only link is taken, so there is no form for another one.
  await waitFor(() => expect(screen.queryByText('Create link')).toBeNull());
});
