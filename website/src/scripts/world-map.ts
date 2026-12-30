// SPDX-License-Identifier: AGPL-3.0-only
// The moving part of the world map on the first page. Everything here is made up. Normal requests
// and attacks both come from every country equally often, so that the map accuses nobody.
import { mount } from '@cloudflare/nimbus-docs/client';

type Point = { x: number; y: number };
type Request = {
  from: Point;
  bend: Point;
  /** Where it ends: at the server, or on the shield. */
  to: Point;
  attack: boolean;
  started: number;
  duration: number;
  done: boolean;
};
type Hit = Point & { at: number; attack: boolean; angle: number };

const width = 200;
const height = 98;
const server: Point = { x: 163, y: 63 };
const shield = 5.5;
const pause = { normal: 260, attack: 1700 };

const normal = [
  ['GET', '/'],
  ['GET', '/products'],
  ['GET', '/products/42'],
  ['POST', '/cart'],
  ['GET', '/images/shoes.webp'],
  ['POST', '/checkout'],
  ['GET', '/search?q=red+shoes'],
  ['GET', '/api/orders'],
] as const;
const attacks = [
  ['SQL injection', 'GET', "/products?id=1' OR 1=1--"],
  ['Path traversal', 'GET', '/download?file=../../etc/passwd'],
  ['XSS', 'POST', '/comments <script>'],
  ['Command execution', 'GET', '/ping?host=;cat /etc/passwd'],
  ['SSRF', 'GET', '/fetch?url=http://169.254.169.254'],
  ['Webshell', 'POST', '/uploads/shell.php'],
] as const;

/** Goes through all of a list in a random order before it repeats anything. */
function deck<T>(list: readonly T[]): () => T {
  let rest: T[] = [];
  return () => {
    if (!rest.length) rest = list.map((item) => [Math.random(), item] as const).sort((a, b) => a[0] - b[0]).map(([, item]) => item);
    return rest.pop()!;
  };
}

const eventId = () => {
  const four = () => Math.floor(Math.random() * 0x10000).toString(16).toUpperCase().padStart(4, '0');
  return `RKT-${four()}-${four()}`;
};

function curve({ from, bend, to }: Request, t: number): Point {
  const s = 1 - t;
  return {
    x: s * s * from.x + 2 * s * t * bend.x + t * t * to.x,
    y: s * s * from.y + 2 * s * t * bend.y + t * t * to.y,
  };
}

function start(root: HTMLElement): () => void {
  const canvas = root.querySelector('canvas')!;
  const context = canvas.getContext('2d')!;
  const log = root.querySelector<HTMLElement>('[data-log]')!;
  const verdict = root.querySelector<HTMLElement>('[data-verdict]')!;
  const button = root.querySelector<HTMLElement>('[data-toggle]')!;
  const counts = {
    passed: root.querySelector<HTMLElement>('[data-count=passed]')!,
    blocked: root.querySelector<HTMLElement>('[data-count=blocked]')!,
  };
  const origins = canvas.dataset.origins!.split(' ').map((text) => {
    const [x, y] = text.split(',').map(Number);
    return { x: x!, y: y! };
  }).filter(({ x, y }) => Math.hypot(x - server.x, y - server.y) > shield * 2);

  const next = {
    normalFrom: deck(origins),
    attackFrom: deck(origins),
    normal: deck(normal),
    attack: deck(attacks),
  };
  const calm = matchMedia('(prefers-reduced-motion: reduce)');
  const controller = new AbortController();
  const { signal } = controller;

  let requests: Request[] = [];
  let hits: Hit[] = [];
  let colors = { normal: '', attack: '', primary: '' };
  let wanted = !calm.matches;
  let visible = false;
  let frame = 0;
  // Time in the animation. It stands still while nobody looks.
  let now = 0;
  let last = 0;
  let nextNormal = 0;
  let nextAttack = 900;
  let hideVerdict = 0;

  function readColors() {
    const style = getComputedStyle(root);
    colors = {
      normal: style.getPropertyValue('--map-normal').trim(),
      attack: style.getPropertyValue('--map-attack').trim(),
      primary: style.getPropertyValue('--nb-primary').trim(),
    };
  }

  function send(attack: boolean): Request {
    const from = attack ? next.attackFrom() : next.normalFrom();
    const distance = Math.hypot(from.x - server.x, from.y - server.y);
    const bend = {
      x: (from.x + server.x) / 2,
      y: Math.max((from.y + server.y) / 2 - distance * 0.28, -6),
    };
    // Attacks stop where their path meets the shield.
    const angle = Math.atan2(bend.y - server.y, bend.x - server.x);
    const to = attack
      ? { x: server.x + Math.cos(angle) * shield, y: server.y + Math.sin(angle) * shield }
      : server;
    return { from, bend, to, attack, started: now, duration: 1100 + distance * 11, done: false };
  }

  function write(attack: boolean) {
    const row = document.createElement('li');
    const status = document.createElement('b');
    const text = document.createElement('span');
    status.textContent = attack ? '403' : '200';
    if (attack) {
      const [kind, method, path] = next.attack();
      row.dataset.attack = '';
      text.textContent = `${method} ${path}`;
      verdict.querySelector('[data-kind]')!.textContent = kind;
      verdict.querySelector('[data-id]')!.textContent = eventId();
      verdict.dataset.visible = '';
      hideVerdict = now + 1300;
    } else {
      text.textContent = next.normal().join(' ');
    }
    row.append(status, text);
    // The newest row is first in the list and at the bottom of the panel.
    log.prepend(row);
    while (log.childElementCount > 9) log.lastElementChild!.remove();
    const count = attack ? counts.blocked : counts.passed;
    count.textContent = String(Number(count.textContent) + 1);
  }

  function arrive(request: Request) {
    request.done = true;
    const angle = Math.atan2(request.to.y - server.y, request.to.x - server.x);
    hits.push({ ...request.to, at: now, attack: request.attack, angle });
    write(request.attack);
  }

  function dot({ x, y }: Point, radius: number, color: string, opacity = 1) {
    context.globalAlpha = opacity;
    context.fillStyle = color;
    context.beginPath();
    context.arc(x, y, radius, 0, Math.PI * 2);
    context.fill();
  }

  function draw() {
    context.setTransform(canvas.width / width, 0, 0, canvas.height / height, 0, 0);
    context.clearRect(0, 0, width, height);
    context.lineCap = 'round';

    for (const request of requests) {
      const t = Math.min((now - request.started) / request.duration, 1);
      const color = request.attack ? colors.attack : colors.normal;
      dot(request.from, 0.7, color, 0.9 * (1 - t));
      const pieces = 18;
      const tail = 0.32;
      let before = curve(request, Math.max(t - tail, 0));
      for (let i = 1; i <= pieces; i++) {
        const point = curve(request, Math.max(t - tail * (1 - i / pieces), 0));
        context.globalAlpha = (i / pieces) ** 2 * (request.attack ? 0.95 : 0.7);
        context.strokeStyle = color;
        context.lineWidth = request.attack ? 0.5 : 0.34;
        context.beginPath();
        context.moveTo(before.x, before.y);
        context.lineTo(point.x, point.y);
        context.stroke();
        before = point;
      }
      dot(before, request.attack ? 0.75 : 0.5, color);
    }

    for (const hit of hits) {
      const age = (now - hit.at) / 800;
      const ease = 1 - (1 - age) ** 3;
      if (hit.attack) {
        // The attack breaks into pieces, and the shield lights up where it was hit.
        for (let i = 0; i < 9; i++) {
          const angle = hit.angle + (i - 4) * 0.33;
          const way = ease * (4 + ((i * 7) % 5));
          dot({ x: hit.x + Math.cos(angle) * way, y: hit.y + Math.sin(angle) * way }, 0.45 * (1 - age), colors.attack, 1 - age);
        }
        context.globalAlpha = 1 - age;
        context.strokeStyle = colors.primary;
        context.lineWidth = 1.1;
        context.beginPath();
        context.arc(server.x, server.y, shield, hit.angle - 0.75, hit.angle + 0.75);
        context.stroke();
      } else {
        context.globalAlpha = 0.5 * (1 - age);
        context.strokeStyle = colors.normal;
        context.lineWidth = 0.3;
        context.beginPath();
        context.arc(server.x, server.y, 1.5 + ease * 2.5, 0, Math.PI * 2);
        context.stroke();
      }
    }

    context.globalAlpha = 0.12;
    context.fillStyle = colors.primary;
    context.beginPath();
    context.arc(server.x, server.y, shield, 0, Math.PI * 2);
    context.fill();
    context.globalAlpha = 0.85;
    context.strokeStyle = colors.primary;
    context.lineWidth = 0.35;
    context.stroke();
    dot(server, 1.4, colors.primary);
    context.globalAlpha = 1;
  }

  function step(time: number) {
    frame = requestAnimationFrame(step);
    now += Math.min(time - last, 50);
    last = time;
    if (now >= nextNormal) {
      requests.push(send(false));
      nextNormal = now + pause.normal * (0.6 + Math.random() * 0.8);
    }
    if (now >= nextAttack) {
      requests.push(send(true));
      nextAttack = now + pause.attack * (0.8 + Math.random() * 0.4);
    }
    for (const request of requests) if (now - request.started >= request.duration) arrive(request);
    requests = requests.filter((request) => !request.done);
    hits = hits.filter((hit) => now - hit.at < 800);
    if (now > hideVerdict) delete verdict.dataset.visible;
    draw();
  }

  /** One picture for people who asked for less motion. */
  function still() {
    for (let i = 0; i < 6; i++) write(false);
    for (let i = 0; i < 14; i++) {
      const request = send(i % 4 === 0);
      request.started = now - request.duration * (0.35 + (i % 5) * 0.14);
      requests.push(request);
    }
    const hit = send(true);
    now += 250;
    hits.push({ ...hit.to, at: now - 250, attack: true, angle: Math.atan2(hit.to.y - server.y, hit.to.x - server.x) });
    write(true);
    draw();
  }

  function update() {
    const playing = wanted && visible && !document.hidden;
    root.toggleAttribute('data-playing', wanted);
    button.setAttribute('aria-label', wanted ? 'Pause the animation' : 'Play the animation');
    cancelAnimationFrame(frame);
    if (playing) {
      last = performance.now();
      frame = requestAnimationFrame(step);
    }
  }

  function resize() {
    const box = canvas.getBoundingClientRect();
    const scale = Math.min(devicePixelRatio, 2);
    canvas.width = Math.round(box.width * scale);
    canvas.height = Math.round(box.height * scale);
    draw();
  }

  readColors();
  if (!wanted) still();
  const sizes = new ResizeObserver(resize);
  sizes.observe(canvas);
  const sight = new IntersectionObserver(([entry]) => {
    visible = entry!.isIntersecting;
    update();
  });
  sight.observe(root);
  const theme = new MutationObserver(() => {
    readColors();
    draw();
  });
  theme.observe(document.documentElement, { attributes: true, attributeFilter: ['data-mode'] });
  document.addEventListener('visibilitychange', update, { signal });
  calm.addEventListener('change', () => { wanted = !calm.matches; update(); }, { signal });
  button.addEventListener('click', () => { wanted = !wanted; update(); }, { signal });
  update();

  return () => {
    controller.abort();
    cancelAnimationFrame(frame);
    sizes.disconnect();
    sight.disconnect();
    theme.disconnect();
  };
}

mount('[data-world-map]', start);
