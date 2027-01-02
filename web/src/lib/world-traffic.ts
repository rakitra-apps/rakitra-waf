// SPDX-License-Identifier: AGPL-3.0-only
// Real requests on their way over the world map. Looks the same as the map on the first page of
// the website, see website/src/scripts/world-map.ts. There, the requests are made up.
import { columns, places, rows } from './world';
import type { Request } from './watch.svelte';

type Point = { x: number; y: number };
type Kind = 'passed' | 'flagged' | 'blocked';
type Trip = {
  request: Request;
  kind: Kind;
  from: Point;
  bend: Point;
  /** Where it ends: at the server, or on the shield. */
  to: Point;
  started: number;
  duration: number;
};
type Hit = Point & { at: number; kind: Kind; angle: number };

export const width = columns;
export const height = rows.length;
/** Only a place to draw it. Nobody knows where the server really is. */
export const server: Point = { x: 163, y: 63 };
const shield = 5.5;
/** Requests that start together, at most. The list has all of them. */
export const MOST = 40;
/** Blocked and flagged requests that are drawn, however few others there are. */
const FEW = 5;
/** Milliseconds over which they are spread, so that they do not fly as a block. */
const SPREAD = 1000;

const angleOf = (number: number) => (number * 2.4) % (Math.PI * 2);

/** Where a request starts. Without a known country, that is the edge of the map. */
export function originOf({ country, number }: Request): Point {
  const place = country ? places.get(country) : undefined;
  if (!place) return { x: 0, y: 12 + ((number * 17) % (height - 34)) };
  // From close by there would be nothing to see, so they come from all around.
  if (Math.hypot(place.x - server.x, place.y - server.y) < shield * 2) {
    const angle = angleOf(number);
    return { x: server.x + Math.cos(angle) * 17, y: server.y + Math.sin(angle) * 17 };
  }
  return place;
}

/**
 * What is drawn. On a busy site at most a quarter of it was blocked or flagged, attacks first, so
 * that the map does not look worse than it is. A few are always drawn.
 */
export function chosen(requests: Request[]): Request[] {
  const passed = requests.filter(({ action }) => action === 'passed');
  const found = requests.filter(({ action }) => action !== 'passed');
  found.sort((a, b) => Number(b.attack) - Number(a.attack));
  found.splice(Math.min(Math.max(FEW, Math.floor(passed.length / 3)), MOST / 4));
  passed.splice(MOST - found.length);
  // Both spread over the whole time.
  const spread = (some: Request[]) =>
    some.map((request, index) => ({ request, at: (index + 0.5) / some.length }));
  return [...spread(passed), ...spread(found)].sort((a, b) => a.at - b.at).map(({ request }) => request);
}

function curve({ from, bend, to }: Trip, t: number): Point {
  const s = 1 - t;
  return {
    x: s * s * from.x + 2 * s * t * bend.x + t * t * to.x,
    y: s * s * from.y + 2 * s * t * bend.y + t * t * to.y,
  };
}

/** The dots of the land, as one line for each stretch. The pattern of the line makes the dots. */
export const land = rows
  .flatMap((row, y) => {
    const lines: string[] = [];
    let x = 0;
    let start = -1;
    const end = () => {
      if (start >= 0) lines.push(`M${start}.5 ${y}.5h${x - start - 1}.1`);
      start = -1;
    };
    for (const part of row.split(' ').filter(Boolean)) {
      const country = /^[A-Z]/.test(part);
      if (!country) end();
      else if (start < 0) start = x;
      x += Number(country ? part.slice(2) : part);
    }
    end();
    return lines;
  })
  .join('');

/** Draws on a canvas, and only while something moves. */
export class WorldTraffic {
  private context: CanvasRenderingContext2D | null;
  private trips: Trip[] = [];
  private hits: Hit[] = [];
  private colors: Record<Kind | 'shield', string> = { passed: '', flagged: '', blocked: '', shield: '' };
  private frame = 0;
  /** Time in the animation. It stands still while nobody looks. */
  private now = 0;
  private last = 0;
  private playing = false;
  private sizes?: ResizeObserver;
  private theme: MutationObserver;

  constructor(
    private canvas: HTMLCanvasElement,
    private onarrive: (request: Request) => void,
  ) {
    this.context = canvas.getContext('2d');
    this.readColors();
    if (typeof ResizeObserver === 'function') {
      this.sizes = new ResizeObserver(() => this.resize());
      this.sizes.observe(canvas);
    }
    this.theme = new MutationObserver(() => {
      this.readColors();
      this.draw();
    });
    this.theme.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
  }

  send(requests: Request[]) {
    if (!this.playing || document.hidden) return;
    const some = chosen(requests);
    some.forEach((request, index) => {
      const kind = request.action as Kind;
      const from = originOf(request);
      const distance = Math.hypot(from.x - server.x, from.y - server.y);
      const bend = {
        x: (from.x + server.x) / 2,
        y: Math.max((from.y + server.y) / 2 - distance * 0.28, -6),
      };
      // What is blocked stops where its path meets the shield.
      const angle = Math.atan2(bend.y - server.y, bend.x - server.x);
      const to =
        kind === 'blocked'
          ? { x: server.x + Math.cos(angle) * shield, y: server.y + Math.sin(angle) * shield }
          : server;
      const started = this.now + (index / some.length) * SPREAD;
      this.trips.push({ request, kind, from, bend, to, started, duration: 1100 + distance * 11 });
    });
    this.wake();
  }

  play(playing: boolean) {
    this.playing = playing;
    cancelAnimationFrame(this.frame);
    this.frame = 0;
    if (playing) this.wake();
  }

  close() {
    this.play(false);
    this.sizes?.disconnect();
    this.theme.disconnect();
  }

  private wake() {
    if (this.frame || !this.playing || !(this.trips.length || this.hits.length)) return;
    this.last = performance.now();
    this.frame = requestAnimationFrame(this.step);
  }

  private step = (time: number) => {
    this.now += Math.max(0, Math.min(time - this.last, 50));
    this.last = time;
    const there = (trip: Trip) => this.now - trip.started >= trip.duration;
    for (const trip of this.trips.filter(there)) {
      const angle = Math.atan2(trip.bend.y - server.y, trip.bend.x - server.x);
      this.hits.push({ ...trip.to, at: this.now, kind: trip.kind, angle });
      this.onarrive(trip.request);
    }
    this.trips = this.trips.filter((trip) => !there(trip));
    this.hits = this.hits.filter((hit) => this.now - hit.at < 800);
    this.draw();
    const more = this.trips.length || this.hits.length;
    this.frame = more ? requestAnimationFrame(this.step) : 0;
  };

  private readColors() {
    const style = getComputedStyle(this.canvas);
    for (const name of ['passed', 'flagged', 'blocked', 'shield'] as const) {
      this.colors[name] = style.getPropertyValue(`--map-${name}`).trim();
    }
  }

  private resize() {
    const box = this.canvas.getBoundingClientRect();
    const scale = Math.min(devicePixelRatio, 2);
    this.canvas.width = Math.round(box.width * scale);
    this.canvas.height = Math.round(box.height * scale);
    this.draw();
  }

  private dot({ x, y }: Point, radius: number, color: string, opacity = 1) {
    const { context } = this;
    if (!context) return;
    context.globalAlpha = opacity;
    context.fillStyle = color;
    context.beginPath();
    context.arc(x, y, radius, 0, Math.PI * 2);
    context.fill();
  }

  private draw() {
    const { canvas, colors, context } = this;
    if (!context) return;
    context.setTransform(canvas.width / width, 0, 0, canvas.height / height, 0, 0);
    context.clearRect(0, 0, width, height);
    context.lineCap = 'round';
    for (const trip of this.trips) this.drawTrip(context, trip);
    for (const hit of this.hits) this.drawHit(context, hit);

    context.globalAlpha = 0.12;
    context.fillStyle = colors.shield;
    context.beginPath();
    context.arc(server.x, server.y, shield, 0, Math.PI * 2);
    context.fill();
    context.globalAlpha = 0.85;
    context.strokeStyle = colors.shield;
    context.lineWidth = 0.35;
    context.stroke();
    this.dot(server, 1.4, colors.shield);
    context.globalAlpha = 1;
  }

  private drawTrip(context: CanvasRenderingContext2D, trip: Trip) {
    const t = Math.min((this.now - trip.started) / trip.duration, 1);
    if (t < 0) return;
    const color = this.colors[trip.kind];
    const found = trip.kind !== 'passed';
    this.dot(trip.from, 0.7, color, 0.9 * (1 - t));
    const pieces = 18;
    const tail = 0.32;
    let before = curve(trip, Math.max(t - tail, 0));
    for (let i = 1; i <= pieces; i++) {
      const point = curve(trip, Math.max(t - tail * (1 - i / pieces), 0));
      context.globalAlpha = (i / pieces) ** 2 * (found ? 0.95 : 0.7);
      context.strokeStyle = color;
      context.lineWidth = found ? 0.5 : 0.34;
      context.beginPath();
      context.moveTo(before.x, before.y);
      context.lineTo(point.x, point.y);
      context.stroke();
      before = point;
    }
    this.dot(before, found ? 0.75 : 0.5, color);
  }

  private drawHit(context: CanvasRenderingContext2D, hit: Hit) {
    const age = (this.now - hit.at) / 800;
    const ease = 1 - (1 - age) ** 3;
    if (hit.kind === 'blocked') {
      // It breaks into pieces, and the shield lights up where it was hit.
      for (let i = 0; i < 9; i++) {
        const angle = hit.angle + (i - 4) * 0.33;
        const way = ease * (4 + ((i * 7) % 5));
        const piece = { x: hit.x + Math.cos(angle) * way, y: hit.y + Math.sin(angle) * way };
        this.dot(piece, 0.45 * (1 - age), this.colors.blocked, 1 - age);
      }
      context.globalAlpha = 1 - age;
      context.strokeStyle = this.colors.shield;
      context.lineWidth = 1.1;
      context.beginPath();
      context.arc(server.x, server.y, shield, hit.angle - 0.75, hit.angle + 0.75);
      context.stroke();
      return;
    }
    context.globalAlpha = 0.5 * (1 - age);
    context.strokeStyle = this.colors[hit.kind];
    context.lineWidth = 0.3;
    context.beginPath();
    context.arc(server.x, server.y, 1.5 + ease * 2.5, 0, Math.PI * 2);
    context.stroke();
  }
}
