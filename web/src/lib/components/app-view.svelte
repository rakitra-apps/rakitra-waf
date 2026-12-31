<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { untrack } from 'svelte';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import ExternalLink from '@lucide/svelte/icons/external-link';
  import Flag from '@lucide/svelte/icons/flag';
  import Route from '@lucide/svelte/icons/route';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import { certificateText, healthy, noExtras, rate, type Settings } from '$lib/apps';
  import { badge } from '$lib/badges';
  import AppBlock from '$lib/components/app-block.svelte';
  import AppApi from '$lib/components/app-api.svelte';
  import AppBot from '$lib/components/app-bot.svelte';
  import AppGate from '$lib/components/app-gate.svelte';
  import AppIcon from '$lib/components/app-icon.svelte';
  import AppNav from '$lib/components/app-nav.svelte';
  import AppRoute from '$lib/components/app-route.svelte';
  import AppLimits from '$lib/components/app-limits.svelte';
  import AppCheck from '$lib/components/app-check.svelte';
  import AppDetection from '$lib/components/app-detection.svelte';
  import AppMode from '$lib/components/app-mode.svelte';
  import DnsDialog from '$lib/components/dns-dialog.svelte';
  import AppNew from '$lib/components/app-new.svelte';
  import AppProxy from '$lib/components/app-proxy.svelte';
  import AppTls from '$lib/components/app-tls.svelte';
  import Review, { type Send } from '$lib/components/review.svelte';
  import Badge from '$lib/components/ui/badge.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Check from '$lib/components/ui/check.svelte';
  import Confirm from '$lib/components/ui/confirm.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Load from '$lib/components/ui/load.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Section from '$lib/components/ui/section.svelte';
  import { DnsLinker, madeFor, trust } from '$lib/dns-link.svelte';
  import { formatNumber, formatTime } from '$lib/format';
  import { Resource } from '$lib/resource.svelte';
  import { router } from '$lib/router.svelte';
  import { session } from '$lib/session.svelte';
  import { eventsPath } from '$lib/statistics';
  import { t } from '$lib/i18n';
  import Say from '$lib/components/say.svelte';
  import { said } from '$lib/server-text';

  let { name, tab }: { name: string; tab: string } = $props();
  const base = $derived(`/apps/${encodeURIComponent(name)}`);
  const params = $derived({ path: { name } });
  const mayRead = $derived(session.can('config:read'));
  const mayWrite = $derived(session.can('config:write'));

  const apps = new Resource(() => ask(api.GET('/api/v1/apps')));
  const app = $derived(apps.data?.find((item) => item.name === name));
  $effect(() => {
    const timer = setInterval(apps.refresh, 10_000);
    return () => clearInterval(timer);
  });
  const readiness = new Resource(() => ask(api.GET('/api/v1/readiness')));
  const advice = $derived(readiness.data?.filter((item) => item.app === name) ?? []);

  let detail = $state.raw<Schemas['AppDetail']>();
  /** Kept while someone looks at other tabs. */
  let draft = $state<Settings>();
  let extras = $state(noExtras());
  /** Fields that keep their own text start again when this changes. */
  let round = $state(0);
  let note = $state('');
  let plan = $state.raw<Schemas['Plan']>();
  let busy = $state(false);
  let error = $state('');
  let done = $state('');
  let copying = $state(false);
  let removing = $state(false);
  /** Domains that came, and records of those that went. */
  let dns = $state.raw<{ domains: string[]; known?: DnsLinker; old?: Schemas['DnsPlan'] }>();
  /** Where domains lead that were added and are not saved yet. */
  let linker = $state.raw(new DnsLinker());
  const added = $derived(
    (draft?.domains ?? []).filter((one) => !detail?.settings.domains?.includes(one)).join(' '),
  );
  $effect(() => {
    const list = added ? added.split(' ') : [];
    untrack(() => void linker.check(list));
  });
  /** Records that were made for this application. */
  let made = $state.raw<Schemas['DnsPlan']>();
  let forget = $state(true);
  const changed = $derived(
    draft !== undefined &&
      (extras.logo !== null ||
        Object.values(extras.secrets).some(Boolean) ||
        JSON.stringify(draft) !== JSON.stringify(detail?.settings)),
  );

  async function load() {
    if (!mayRead) return;
    try {
      detail = await ask(api.GET('/api/v1/apps/{name}', { params }));
      reset();
    } catch (problem) {
      error = message(problem);
    }
  }
  void load();

  function reset() {
    draft = structuredClone(detail?.settings) as Settings;
    extras = noExtras();
    note = error = '';
    round += 1;
  }

  const send: Send = (step) => {
    const settings = $state.snapshot(draft) as Settings;
    settings.client_ip = trust(settings.client_ip, linker.proxy);
    const more = { profile: null, ...$state.snapshot(extras) };
    const body = { settings, ...more, revision: detail?.revision ?? null, note, ...step };
    return ask(api.POST('/api/v1/apps/{name}', { params, body }));
  };

  const impact = () =>
    ask(
      api.POST('/api/v1/replay', {
        body: {
          app: name,
          // A new certificate is not on the server yet, and does not matter here.
          settings: { ...($state.snapshot(draft) as Settings), tls: detail?.settings.tls ?? null },
          rule: null,
          yaml: null,
          since_hours: 24,
          limit: null,
          enforce: false,
          id: null,
        },
      }),
    );

  async function preview(event: SubmitEvent) {
    event.preventDefault();
    busy = true;
    error = done = '';
    try {
      plan = await send({ dry_run: true, accept_loosening: false });
    } catch (problem) {
      error = message(problem);
    } finally {
      busy = false;
    }
  }

  async function finish(text: string) {
    done = text;
    const before = detail?.settings.domains ?? [];
    // The choices for new domains. Loading the settings again starts with others.
    const known = linker;
    linker = new DnsLinker();
    // The key is not needed any longer, also when the settings cannot be loaded again.
    extras = noExtras();
    await Promise.all([apps.refresh(), readiness.refresh(), load()]);
    const after = detail?.settings.domains ?? [];
    const come = DnsLinker.possible() ? after.filter((one) => !before.includes(one)) : [];
    const old = await madeFor(before.filter((one) => !after.includes(one)));
    if (!known.links) {
      // It was saved before the answer came.
      if (come.length || old) dns = { domains: come, old };
      return;
    }
    const makes = come.length > 0 && known.chosen.length > 0;
    if (makes) void known.make();
    if (makes || old) dns = { domains: come, known, old };
  }

  async function askRemoval() {
    removing = true;
    made = await madeFor(app?.domains ?? []);
  }

  async function remove() {
    const domains = app?.domains ?? [];
    const body = { dry_run: false, accept_loosening: false };
    await ask(api.POST('/api/v1/apps/{name}/remove', { params, body }));
    if (made && forget) {
      try {
        await ask(api.POST('/api/v1/dns/unlink', { body: { domains, dry_run: false } }));
      } catch (problem) {
        // The application is gone, so this page has nothing else to show.
        removing = false;
        error = t('The application is deleted, but its DNS records are still there: {reason}', { reason: message(problem) });
        return;
      }
    }
    router.go('/apps');
  }
</script>

{#snippet fact(label: string, value: string, bad = false)}
  <div class="min-w-0 px-5 py-4">
    <dt class="text-muted-foreground">{label}</dt>
    <dd class={['mt-0.5 text-section-title font-semibold tabular-nums', bad && 'text-danger']}>
      {value}
    </dd>
  </div>
{/snippet}

<a href="/apps" class="link" onclick={router.follow}>{t('All applications')}</a>
<div class="mt-3 mb-6 flex flex-wrap items-center gap-4">
  <AppIcon {name} />
  <div class="min-w-0 flex-1 basis-64">
    <div class="flex flex-wrap items-center gap-3">
      <h1 class="text-page-title font-semibold wrap-anywhere">{name}</h1>
      {#if app}<Badge name={healthy(app) === 0 ? 'offline' : badge(app.mode)} />{/if}
    </div>
    <ul class="flex flex-wrap gap-x-4">
      {#each app?.domains ?? [] as domain (domain)}
        <li class="wrap-anywhere">
          {#if domain.includes('*')}
            <span class="text-muted-foreground">{domain}</span>
          {:else}
            <a
              href="{app?.certificate ? 'https' : 'http'}://{domain}"
              target="_blank"
              rel="noreferrer"
              class="inline-flex items-center gap-1 text-muted-foreground hover:text-brand hover:underline"
            >
              {domain}<ExternalLink class="size-3.5" aria-hidden="true" />
              <span class="sr-only">{t('(opens in a new tab)')}</span>
            </a>
          {/if}
        </li>
      {/each}
    </ul>
  </div>
  {#if mayWrite && detail}
    <div class="flex gap-2">
      {#if DnsLinker.possible()}
        <Button variant="outline" onclick={() => (dns = { domains: app?.domains ?? [] })}>{t('DNS')}</Button>
      {/if}
      <Button variant="outline" onclick={() => (copying = true)}>{t('Duplicate')}</Button>
      <Button variant="outline" class="text-danger" onclick={askRemoval}>{t('Delete')}</Button>
    </div>
  {/if}
</div>
<div class="grid items-start gap-6 max-xl:grid-cols-1 xl:grid-cols-[12rem_minmax(0,1fr)]">
<AppNav {base} {tab} all={mayRead} />
<div class="min-w-0">
{#if done}<Notice kind="success" class="mb-4">{done}</Notice>{/if}
{#if error && !(changed && tab)}<Notice kind="danger" class="mb-4">{error}</Notice>{/if}

{#if !tab}
  <Load resource={apps}>
    {#snippet children()}
      {#if !app}
        <p>{t('This application does not exist.')}</p>
      {:else}
        <div class="space-y-4">
          <Card class="p-0">
            <dl class="grid grid-cols-2 lg:grid-cols-4 lg:divide-x">
              {@render fact(t('Requests now'), `${formatNumber(rate(app.requests_per_second))}/s`)}
              {@render fact(t('Blocked, 24 hours'), formatNumber(app.blocked))}
              {@render fact(
                t('Servers online'),
                t('{app} of {count}', { app: healthy(app), count: app.upstreams.length }),
                healthy(app) < app.upstreams.length,
              )}
              {@render fact(t('Certificate'), certificateText(app), !!app.certificate?.error)}
            </dl>
          </Card>
          {#each app.upstreams.filter((item) => !item.healthy) as item (item.address)}
            <Notice kind="danger">
              <Say text={t('<code>{address}</code> does not respond. Check that your application is running and that this server can reach it.')} values={{ address: item.address }} />
            </Notice>
          {/each}
          {#key `${app.mode} ${app.paused_until}`}<AppMode {app} ondone={finish} />{/key}
          {#if mayWrite}<AppCheck {name} />{/if}
          <div class="grid items-start gap-4 lg:grid-cols-2">
            <Section icon={Route} title={t('The way of a request')}>
              <AppRoute
                domains={app.domains}
                upstreams={app.upstreams.map((item) => item.address)}
                https={!!app.certificate}
                mode={app.mode}
                behind={!!detail?.settings.client_ip?.trusted_proxies?.length}
              />
            </Section>
            <Section
              icon={CircleCheck}
              title={t('Ready to block?')}
              about={t('Rules that only record, and whether they are safe to block with.')}
            >
              {#if readiness.error}
                <p class="text-danger">{readiness.error}</p>
              {:else if app.mode === 'off'}
                <p class="text-muted-foreground">{t('Protection is off, so nothing is being observed.')}</p>
              {:else if advice.length === 0}
                <p class="text-muted-foreground">{t('No rules are in record-only mode.')}</p>
              {:else}
                <ul class="space-y-3">
                  {#each advice as item (item.rule)}
                    <li>
                      <div class="flex flex-wrap items-center gap-x-2">
                        <span class="font-semibold">{item.name}</span>
                        <Badge name={badge(item.state)} />
                      </div>
                      <p class="text-muted-foreground">
                        {said(item.why)}
                      </p>
                    </li>
                  {/each}
                </ul>
              {/if}
            </Section>
          </div>
          {#if session.can('events:read')}
            <Section icon={Flag} title={t('Latest events')} about={t('Requests that a rule matched.')}>
              {#snippet action()}
                <a href={eventsPath({ app: name })} class="link" onclick={router.follow}>{t('View all')}</a>
              {/snippet}
              {#await ask(api.POST( '/api/v1/events/search', { body: { app: name, rule: null, category: null, client: null, incident: null, country: null, action: null, since_hours: null, after: null, limit: 10 } }, ))}
                <p role="status" class="text-muted-foreground">{t('Loading…')}</p>
              {:then events}
                {#if events.length === 0}
                  <p class="text-muted-foreground">
                    {t('Nothing yet. Use "Test now" above to send a harmless sample attack.')}
                  </p>
                {/if}
                <ul class="divide-y">
                  {#each events as event (event.id)}
                    <li class="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5 first:pt-0 last:pb-0">
                      <Badge name={badge(event.action)} />
                      <span class="min-w-0 flex-1 basis-40 truncate font-mono text-xs/4" title={event.path}
                        >{event.method} {event.path}</span
                      >
                      <span class="text-xs/4 text-muted-foreground">{formatTime(event.time)}</span>
                    </li>
                  {/each}
                </ul>
              {:catch problem}
                <p class="text-danger">{message(problem)}</p>
              {/await}
            </Section>
          {/if}
        </div>
      {/if}
    {/snippet}
  </Load>
{:else if draft && detail && mayRead}
  <form onsubmit={preview}>
    <fieldset disabled={!mayWrite} class="min-w-0 space-y-4">
      {#key round}
        {#if tab === 'proxy'}
          <AppProxy bind:settings={draft} {app} {linker} />
        {:else if tab === 'tls'}
          <AppTls bind:settings={draft} bind:extras {app} />
        {:else if tab === 'detection'}
          <AppDetection bind:settings={draft} rules={detail.rules} />
        {:else if tab === 'limits'}
          <AppLimits bind:settings={draft} {name} />
        {:else if tab === 'bot'}
          <AppBot bind:settings={draft} bind:extras />
        {:else if tab === 'access'}
          <AppGate bind:settings={draft} bind:extras />
        {:else if tab === 'api'}
          <AppApi bind:settings={draft} />
        {:else if tab === 'blocking'}
          <AppBlock bind:settings={draft} bind:extras />
        {:else}
          <p>{t('This section does not exist.')}</p>
        {/if}
      {/key}
    </fieldset>
    {#if !mayWrite}
      <p class="mt-4 text-muted-foreground">{t('Changing settings requires the Admin role.')}</p>
    {:else if changed}
      <Card class="sticky bottom-3 mt-4 space-y-3 border-brand p-4 shadow-lg">
        <p>
          <strong>{t('You have changes that are not applied yet.')}</strong>
          <span class="text-muted-foreground">{t('You can look at other sections first. They are kept.')}</span>
        </p>
        {#if error}
          <Notice kind="danger"><p class="whitespace-pre-wrap">{error}</p></Notice>
        {/if}
        <div class="flex flex-wrap items-end gap-3">
          <Field
            label={t('Change note')}
            placeholder={t('Optional. Why you change this, for the history.')}
            class="min-w-40 flex-1"
            bind:value={note}
          />
          <Button variant="outline" onclick={reset}>{t('Discard')}</Button>
          <Button type="submit" disabled={busy}>{t('Review changes')}</Button>
        </div>
      </Card>
    {/if}
  </form>
{/if}
</div>
</div>

{#if plan}
  <Review
    title={t('Edit application {name}', { name })}
    {plan}
    {send}
    impact={session.can('replay') ? impact : undefined}
    onclose={() => (plan = undefined)}
    ondone={finish}
  />
{/if}
{#if dns}
  <DnsDialog
    app={name}
    domains={dns.domains}
    known={dns.known}
    old={dns.old}
    trusted={detail?.settings.client_ip?.trusted_proxies ?? []}
    onclose={() => (dns = undefined)}
  />
{/if}
{#if copying && detail}
  <AppNew base={detail.settings as Settings} onclose={() => (copying = false)} />
{/if}
{#if removing}
  <Confirm
    title={t('Delete application {name}', { name })}
    action={t('Delete')}
    {name}
    onclose={() => (removing = false)}
    onconfirm={remove}
  >
    <p>
      {t('Visitors to {value} are refused immediately. Rules that apply only to this application are deleted too. You can still restore everything from Settings, Configuration.', { value: app?.domains.join(', ') })}
    </p>
    {#if made}
      <Check
        label={t('Also remove its DNS records')}
        hint={t('Only those that Rakitra WAF made: {records}', { records: made.changes.map((one) => `${one.kind} ${one.name}`).join(', ') })}
        bind:checked={forget}
      />
    {/if}
  </Confirm>
{/if}
