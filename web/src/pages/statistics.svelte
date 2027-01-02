<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- W28 -->
<script lang="ts">
  import { api, ask } from '$lib/api/client';
  import LineChart from '$lib/components/line-chart.svelte';
  import Ranking from '$lib/components/ranking.svelte';
  import TrafficCharts from '$lib/components/traffic-charts.svelte';
  import TrafficTotals from '$lib/components/traffic-totals.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Check from '$lib/components/ui/check.svelte';
  import Choice from '$lib/components/ui/choice.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Load from '$lib/components/ui/load.svelte';
  import Title from '$lib/components/ui/title.svelte';
  import { download, formatNumber } from '$lib/format';
  import { Live } from '$lib/live.svelte';
  import { Resource } from '$lib/resource.svelte';
  import { session } from '$lib/session.svelte';
  import { router } from '$lib/router.svelte';
  import { categoryNames, countryName, eventsPath, periods, toCsv } from '$lib/statistics';
  import { t } from '$lib/i18n';
  import { said } from '$lib/server-text';

  const custom = 'custom';
  const choices = [...periods, { value: custom, label: t('Custom') }];

  let period = $state('24');
  let from = $state('');
  let to = $state('');
  let app = $state('');
  let realtime = $state(false);
  const live = new Live();

  const requests = session.can('config:write')
    ? new Resource(() => ask(api.GET('/api/v1/traffic/settings')))
    : undefined;
  const apps = new Resource(() => ask(api.GET('/api/v1/apps')));
  const statistics = new Resource(() => {
    const range =
      period === custom
        ? { since: Date.parse(from), until: to ? Date.parse(to) : undefined }
        : { hours: Number(period) };
    return ask(
      api.GET('/api/v1/statistics', { params: { query: { app: app || undefined, ...range } } }),
    );
  });

  const refresh = () => {
    // Without a start there is nothing to ask for yet.
    if (period !== custom || from) void statistics.refresh();
  };

  $effect(() => {
    const timer = setInterval(refresh, realtime ? 10_000 : 60_000);
    return () => clearInterval(timer);
  });
  $effect(() => {
    if (!realtime) return;
    live.open(app);
    return () => live.close();
  });

  const hours = $derived.by(() => {
    if (period !== custom) return Number(period);
    // Events are searched until now.
    return Math.ceil((Date.now() - (statistics.data?.since ?? Date.now())) / 3_600_000);
  });
  const events = (filter: Parameters<typeof eventsPath>[0]) => eventsPath({ app, hours, ...filter });
  const newest = $derived(live.pulses.at(-1));
</script>

<Title text={t('Statistics')} about={t('How much traffic there is, who attacks, and how fast requests are handled.')}>
  <Button
    variant="outline"
    disabled={!statistics.data}
    onclick={() =>
      statistics.data &&
      download('rakitra-waf-statistics.csv', toCsv(statistics.data), 'text/csv;charset=utf-8')}
  >
    {t('Download CSV')}
  </Button>
  <Button
    variant="outline"
    disabled={!statistics.data}
    onclick={() =>
      download('rakitra-waf-statistics.json', JSON.stringify(statistics.data, null, 2))}
  >
    {t('Download JSON')}
  </Button>
</Title>
<div class="mb-4 flex flex-wrap items-end gap-3">
  <Choice label={t('Time range')} options={choices} bind:value={period} onchange={refresh} />
  {#if period === custom}
    <Field label={t('From')} type="datetime-local" bind:value={from} onchange={refresh} />
    <Field
      label={t('To')}
      type="datetime-local"
      bind:value={to}
      onchange={refresh}
    />
  {/if}
  <Field label={t('Application')}>
    {#snippet control(id)}
      <select {id} class="field" bind:value={app} onchange={refresh}>
        <option value="">{t('All')}</option>
        {#each apps.data ?? [] as item (item.name)}<option>{item.name}</option>{/each}
      </select>
    {/snippet}
  </Field>
  <div class="flex min-h-10 items-center"><Check label={t('Real-time')} bind:checked={realtime} /></div>
</div>
<div class="space-y-4">
  {#if requests?.data && !requests.data.enabled}
    <p class="text-muted-foreground">
      {t('You can also watch each request while it happens.')}
      <a href="/settings/data" class="link" onclick={router.follow}>{t('Turn on live traffic')}</a>
    </p>
  {/if}
  {#if realtime}
    <Card>
      <div class="mb-4 flex flex-wrap items-baseline gap-x-4 gap-y-1">
        <h2 class="text-section-title font-semibold">{t('Right now')}</h2>
        {#if live.connected && newest}
          <p>
            <span class="text-success" aria-hidden="true">●</span>
            {t('{requests} requests/s · {blocked} blocked · {flagged} flagged', {
              requests: formatNumber(newest.requests),
              blocked: formatNumber(newest.blocked),
              flagged: formatNumber(newest.flagged),
            })}
          </p>
        {:else}
          <p role="status" class="text-muted-foreground">{t('Connecting…')}</p>
        {/if}
      </div>
      <LineChart
        title={t('Requests per second, last minute')}
        points={live.pulses.map((pulse) => ({ time: pulse.time, value: pulse.requests }))}
        step={1000}
        series={1}
      />
    </Card>
  {/if}
  <Load resource={statistics}>
    {#snippet children(data)}
      <TrafficTotals {data} />
      <TrafficCharts {data} errors />
      <div class="grid gap-4 lg:grid-cols-2">
        <Ranking
          title={t('Kinds of attacks')}
          items={data.categories.map((item) => ({
            key: item.name,
            name: categoryNames[item.name] ?? item.name,
            count: item.events,
            path: events({ category: item.name }),
          }))}
        />
        <Ranking
          title={t('Where attacks come from')}
          items={data.countries.map((item) => ({
            key: item.name,
            name: countryName(item.name),
            note: item.name,
            count: item.events,
            path: events({ country: item.name }),
          }))}
        />
        <Ranking
          title={t('Most active attackers')}
          code
          items={data.clients.map((item) => ({
            key: item.ip,
            name: item.ip,
            note: [item.country, item.asn && `AS${item.asn}`].filter(Boolean).join(' '),
            count: item.events,
            path: events({ client: item.ip }),
          }))}
        />
        <Ranking
          title={t('Most attacked pages')}
          code
          items={data.paths.map((item) => ({
            key: `${item.app} ${item.path}`,
            name: item.path,
            note: item.app,
            count: item.events,
          }))}
        />
      </div>
      <div class="pt-2">
        <h2 class="text-section-title font-semibold">{t('Rules that matched most')}</h2>
        <p class="text-muted-foreground">
          {t('A rule with many reported mistakes may need an exception, or should only record.')}
        </p>
      </div>
      <table class="table">
        <thead>
          <tr><th>{t('Rule')}</th><th>{t('Events')}</th><th>{t('Blocked')}</th><th>{t('Reported mistakes')}</th></tr>
        </thead>
        <tbody>
          {#each data.rules as rule (rule.id)}
            <tr>
              <td>
                <a href={events({ rule: rule.id })} class="link font-mono" onclick={router.follow}>
                  {rule.id}
                </a>
                {#if rule.name}<br />{said(rule.name)}{/if}
              </td>
              <td data-label={t('Events')}>{formatNumber(rule.events)}</td>
              <td data-label={t('Blocked')}>{formatNumber(rule.blocked)}</td>
              <td data-label={t('Reported mistakes')}>{formatNumber(rule.mistakes)}</td>
            </tr>
          {:else}
            <tr><td colspan="4" class="text-muted-foreground">{t('Nothing in this period.')}</td></tr>
          {/each}
        </tbody>
      </table>
    {/snippet}
  </Load>
</div>
