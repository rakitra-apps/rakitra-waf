<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Requests from all over the world on their way to the server, as on the website. The list on
     the same page says the same in words. -->
<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import Pause from '@lucide/svelte/icons/pause';
  import Play from '@lucide/svelte/icons/play';
  import ShieldCheck from '@lucide/svelte/icons/shield-check';
  import Badge from '$lib/components/ui/badge.svelte';
  import { badge, badges } from '$lib/badges';
  import { formatNumber } from '$lib/format';
  import { kindOf } from '$lib/live-traffic';
  import type { Request, Watch } from '$lib/watch.svelte';
  import { WorldTraffic, height, land, width } from '$lib/world-traffic';
  import { t } from '$lib/i18n';

  let { watch }: { watch: Watch } = $props();

  const calm = typeof matchMedia === 'function' ? matchMedia('(prefers-reduced-motion: reduce)') : undefined;
  let playing = $state(!calm?.matches);
  let canvas = $state<HTMLCanvasElement>();
  /** What arrived last, the newest first. */
  let log = $state.raw<Request[]>([]);
  let verdict = $state.raw<Request>();
  let hide: ReturnType<typeof setTimeout> | undefined;
  let map: WorldTraffic | undefined;

  function arrive(request: Request) {
    log = [request, ...log].slice(0, 9);
    if (!request.attack) return;
    verdict = request;
    clearTimeout(hide);
    hide = setTimeout(() => (verdict = undefined), 1800);
  }

  onMount(() => {
    if (!canvas) return;
    map = new WorldTraffic(canvas, arrive);
    map.play(playing);
    return () => {
      clearTimeout(hide);
      map?.close();
    };
  });

  // What was there when the page was opened is not on its way anymore.
  let last: number | undefined;
  $effect(() => {
    const { requests, enabled } = watch;
    untrack(() => {
      if (!enabled) return;
      const before = last;
      last = requests[0]?.number ?? last ?? 0;
      if (before === undefined) return;
      const fresh = requests.filter(({ number }) => number > before).reverse();
      if (!fresh.length) return;
      map?.send(fresh);
      // Without the picture, nothing arrives later.
      if (!playing) fresh.slice(-9).forEach(arrive);
    });
  });

  function toggle() {
    playing = !playing;
    map?.play(playing);
  }
</script>

<div class="map relative overflow-hidden rounded-card border bg-card" data-playing={playing || undefined}>
  <div class="flex min-h-12 flex-wrap items-center gap-x-4 gap-y-1 border-b px-4 py-1">
    <p class="flex items-center gap-2 font-semibold">
      <span class={['size-2 rounded-full', watch.error ? 'bg-border' : 'live-dot']} aria-hidden="true"></span>
      {watch.error ? t('Connecting…') : t('Live')}
      <span class="font-normal text-muted-foreground tabular-nums">
        {t('{count} requests/s', { count: formatNumber(watch.rate) })}
      </span>
    </p>
    <div class="ml-auto flex items-center gap-3 text-muted-foreground tabular-nums sm:gap-5" aria-hidden="true">
      {#each [['passed', 'ok'], ['flagged', 'flagged'], ['blocked', 'blocked']] as const as [kind, name] (kind)}
        <span class="flex items-center gap-1.5">
          <i class="size-2 rounded-full" style:background="var(--map-{kind})"></i>
          <span class="max-sm:hidden">{badges[name].text}</span>
          <b class="font-semibold text-foreground">{formatNumber(watch.counts[kind])}</b>
        </span>
      {/each}
    </div>
    <button
      type="button"
      class="flex size-10 items-center justify-center rounded-control text-muted-foreground hover:bg-background hover:text-foreground"
      aria-label={playing ? t('Pause animation') : t('Play animation')}
      onclick={toggle}
    >
      {#if playing}<Pause class="size-4" aria-hidden="true" />{:else}<Play class="size-4" aria-hidden="true" />{/if}
    </button>
  </div>
  <div class="relative">
    <div
      role="img"
      aria-label={t('World map. Requests travel from their country to the server. What is blocked breaks on the shield in front of it.')}
      class="stage relative"
      style:aspect-ratio="{width} / {height}"
    >
      <svg viewBox="0 0 {width} {height}" aria-hidden="true" class="absolute inset-0 size-full">
        <path d={land} fill="none" stroke="var(--map-land)" stroke-width="0.62" stroke-linecap="round" stroke-dasharray="0 1" />
      </svg>
      <canvas bind:this={canvas} class="absolute inset-0 size-full"></canvas>
    </div>
    <p class={['verdict', verdict && 'visible']} aria-hidden="true">
      {#if verdict}
        <ShieldCheck class="size-4 shrink-0 text-brand" />
        <span class="font-semibold">{kindOf(verdict)}</span>
        <Badge name={badge(verdict.action)} />
        {#if verdict.event}<span class="font-mono text-muted-foreground max-sm:hidden">{verdict.event}</span>{/if}
      {/if}
    </p>
    <ol class="log" aria-hidden="true">
      {#each log as request (request.number)}
        <li data-action={request.action}>
          <b>{request.status ?? '–'}</b>
          <span>{request.method} {request.path}</span>
        </li>
      {/each}
    </ol>
  </div>
</div>

<style>
  .map {
    --map-land: oklch(0.8 0 0);
    --map-passed: #257de0;
    --map-flagged: #b07a00;
    --map-blocked: #d3313b;
    --map-shield: var(--primary);
  }
  :global(.dark) .map {
    --map-land: oklch(0.38 0 0);
    --map-passed: #4d9dee;
    --map-flagged: #f8d975;
    --map-blocked: #ff6b72;
  }
  .stage {
    background: radial-gradient(
      circle at 81.5% 64%,
      color-mix(in oklch, var(--primary) 16%, transparent),
      transparent 32%
    );
  }
  .live-dot {
    background: var(--primary);
  }
  [data-playing] .live-dot {
    animation: live 2s ease-in-out infinite;
  }
  @keyframes live {
    50% {
      opacity: 0.35;
    }
  }
  .verdict {
    position: absolute;
    top: 39%;
    right: 2%;
    display: flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.375rem 0.75rem;
    border: 1px solid var(--border);
    border-radius: 999px;
    background: var(--card);
    font-size: 0.75rem;
    white-space: nowrap;
    visibility: hidden;
    opacity: 0;
    transform: translateY(0.375rem);
    transition:
      opacity 0.3s ease-out,
      transform 0.3s ease-out;
  }
  .verdict.visible {
    visibility: visible;
    opacity: 1;
    transform: none;
  }
  .log {
    display: none;
  }
  /* The south of the Pacific is empty. On smaller screens, the list below is close enough. */
  @media (min-width: 64rem) {
    .log {
      position: absolute;
      bottom: 1.25rem;
      left: 1.25rem;
      display: flex;
      flex-direction: column-reverse;
      gap: 1px;
      width: 19.5rem;
      height: 11.25rem;
      overflow: hidden;
      border: 1px solid var(--border);
      border-radius: 0.75rem;
      padding: 0.625rem 1rem;
      background: color-mix(in oklch, var(--card) 88%, transparent);
      font-family: var(--font-mono);
      font-size: 0.75rem;
      mask-image: linear-gradient(transparent, black 30%);
    }
  }
  li {
    display: flex;
    flex-shrink: 0;
    align-items: center;
    gap: 0.625rem;
    height: 1.5rem;
    color: var(--muted-foreground);
    white-space: nowrap;
  }
  li span {
    flex: 1;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  li b {
    font-weight: 600;
    color: var(--map-passed);
  }
  li[data-action='blocked'] b {
    color: var(--danger);
  }
  li[data-action='flagged'] b {
    color: var(--warning);
  }
  li:not([data-action='passed']) span {
    color: var(--foreground);
  }
  [data-playing] li:first-child {
    animation: arrive 0.3s ease-out;
  }
  @keyframes arrive {
    from {
      opacity: 0;
      transform: translateY(0.75rem);
    }
  }
  @media (max-width: 39.999rem) {
    .verdict {
      top: 0.5rem;
    }
  }
</style>
