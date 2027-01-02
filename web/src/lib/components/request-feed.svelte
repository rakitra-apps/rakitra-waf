<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Requests while they happen: a map of some, and a list of all that were kept. -->
<script lang="ts">
  import { onMount, type Snippet } from 'svelte';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Pause from '@lucide/svelte/icons/pause';
  import Play from '@lucide/svelte/icons/play';
  import Volume2 from '@lucide/svelte/icons/volume-2';
  import VolumeX from '@lucide/svelte/icons/volume-x';
  import type { Alarm } from '$lib/alarm.svelte';
  import DangerBanner from '$lib/components/danger-banner.svelte';
  import LiveMap from '$lib/components/live-map.svelte';
  import LiveSettings from '$lib/components/live-settings.svelte';
  import Badge from '$lib/components/ui/badge.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Title from '$lib/components/ui/title.svelte';
  import { badge } from '$lib/badges';
  import { formatClock, formatExact, formatNumber } from '$lib/format';
  import { kindOf } from '$lib/live-traffic';
  import { router } from '$lib/router.svelte';
  import { session } from '$lib/session.svelte';
  import { sound } from '$lib/sound.svelte';
  import { countryName } from '$lib/statistics';
  import type { Request, Watch } from '$lib/watch.svelte';
  import { n, t } from '$lib/i18n';

  type Props = {
    watch: Watch;
    alarm: Alarm;
    /** Opens everything that is known about an event. */
    onevent?: (id: string) => void;
    /** Next to the title. */
    action?: Snippet;
  };
  let { watch, alarm, onevent, action }: Props = $props();

  let held = $state.raw<Request[]>();
  let open = $state<number>();
  let settings = $state(false);
  let list = $state<HTMLElement>();
  const rows = $derived(held ?? watch.requests);
  const unknown = $derived(watch.requests.some((request) => !request.country));

  onMount(sound.check);

  const toggle = () => (held = held ? undefined : watch.requests);

  function view(number: number) {
    open = number;
    // It can be far down in the list.
    requestAnimationFrame(() =>
      list?.querySelector(`[data-number="${number}"]`)?.scrollIntoView?.({ block: 'nearest' }),
    );
  }

  const where = (request: Request) => (request.country ? countryName(request.country) : t('Unknown'));
  const facts = (request: Request): [string, string][] => [
    [t('Time'), formatExact(request.time)],
    [t('Application'), request.app],
    [t('Request'), `${request.method} ${request.path}`],
    ...(request.client ? [[t('IP'), request.client] as [string, string]] : []),
    [t('Country'), where(request)],
    [t('Browser'), `${request.browser}, ${request.system}`],
    [t('Answer'), request.status ? `HTTP ${request.status}` : t('The visitor left before the answer.')],
    ...(request.milliseconds == null
      ? []
      : [[t('Duration'), t('{value} ms', { value: formatNumber(request.milliseconds) })] as [string, string]]),
  ];
</script>

<Title text={t('Live traffic')}>
  <Button variant="outline" onclick={() => (settings = true)}>
    {#if sound.settings.on}
      <Volume2 class="size-4" aria-hidden="true" />
    {:else}
      <VolumeX class="size-4" aria-hidden="true" />
    {/if}
    {t('Sound and alarm')}
  </Button>
  {@render action?.()}
</Title>

<div class="space-y-4">
  <DangerBanner {alarm} onview={view} />
  {#if sound.settings.on && sound.waiting}
    <Notice kind="info">
      <div class="flex flex-wrap items-center gap-3">
        <p class="flex-1">{t('Your browser keeps this page silent until you click.')}</p>
        <Button variant="outline" onclick={sound.allow}>{t('Turn on sound')}</Button>
      </div>
    </Notice>
  {/if}
  <LiveMap {watch} />
  {#if unknown}
    <p class="text-xs/4 text-muted-foreground">
      {t('Requests without a known country start at the left edge of the map.')}
      {#if session.can('access:read')}
        <a href="/protection/access" class="link" onclick={router.follow}>{t('Install a location database')}</a>
      {/if}
    </p>
  {/if}
  <Card class="min-w-0">
    <div class="flex flex-wrap items-center gap-2">
      <h2 class="mr-auto text-section-title font-semibold">{t('Latest requests')}</h2>
      <Button variant="ghost" class="px-3" onclick={toggle}>
        {#if held}
          <Play class="size-4" aria-hidden="true" /> {t('Continue the list')}
        {:else}
          <Pause class="size-4" aria-hidden="true" /> {t('Pause the list')}
        {/if}
      </Button>
    </div>
    <ul
      bind:this={list}
      class="mt-3 max-h-96 divide-y overflow-y-auto border-y"
      aria-label={t('Latest requests')}
    >
      {#each rows as request (request.number)}
        {const shown = $derived(open === request.number)}
        <li data-number={request.number}>
          <button
            type="button"
            class="flex w-full flex-wrap items-center gap-x-4 gap-y-1 px-2 py-2.5 text-left hover:bg-background"
            aria-expanded={shown}
            onclick={() => (open = shown ? undefined : request.number)}
          >
            <time
              class="text-xs/4 text-muted-foreground tabular-nums"
              datetime={new Date(request.time).toISOString()}>{formatClock(request.time)}</time
            >
            <Badge name={request.action === 'passed' ? 'ok' : badge(request.action)} />
            <span class="min-w-0 flex-1 basis-48 truncate font-mono text-xs/4" title={request.path}>
              {request.method} {request.path}
            </span>
            {#if request.action !== 'passed'}
              <span class={['text-xs/4', request.attack && 'font-semibold text-danger']}>{kindOf(request)}</span>
            {/if}
            <span class="text-xs/4 text-muted-foreground">
              {request.client ? `${where(request)} · ${request.client}` : where(request)}
            </span>
            <ChevronDown class={['size-4 text-muted-foreground', shown && 'rotate-180']} aria-hidden="true" />
          </button>
          {#if shown}
            <div class="space-y-3 bg-background px-4 py-3">
              <dl class="grid gap-x-6 gap-y-2 sm:grid-cols-2">
                {#each facts(request) as [name, value] (name)}
                  <div class="min-w-0">
                    <dt class="text-xs/4 text-muted-foreground">{name}</dt>
                    <dd class="wrap-anywhere">{value}</dd>
                  </div>
                {/each}
              </dl>
              {#if request.action !== 'passed'}
                <div>
                  <p class="font-semibold">
                    {request.action === 'blocked' ? t('Why it was blocked') : t('What was found')}
                  </p>
                  <ul class="list-disc pl-5">
                    {#each request.rules as rule (rule.id)}
                      <li class="wrap-anywhere">{rule.name ?? rule.id}</li>
                    {:else}
                      <li>{kindOf(request)}</li>
                    {/each}
                  </ul>
                  {#if request.score}
                    <p class="text-muted-foreground">
                      {t('Score {score}, blocked from {threshold}', { score: request.score, threshold: request.threshold })}
                    </p>
                  {/if}
                </div>
                {#if request.event && onevent}
                  {const id = $derived(request.event)}
                  <Button variant="outline" onclick={() => onevent(id)}>{t('Show the event')}</Button>
                {/if}
              {/if}
            </div>
          {/if}
        </li>
      {:else}
        <li class="px-2 py-6 text-center text-muted-foreground">{t('Waiting for the next request.')}</li>
      {/each}
    </ul>
    {#if watch.uncounted}
      <p class="mt-2 text-xs/4 text-muted-foreground">
        {n(watch.uncounted, 'There was 1 more request than the list can show.', 'There were {count} more requests than the list can show.')}
      </p>
    {/if}
  </Card>
</div>

{#if settings}<LiveSettings {alarm} onclose={() => (settings = false)} />{/if}
