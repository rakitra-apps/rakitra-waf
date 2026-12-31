<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- The records of one domain. -->
<script lang="ts">
  import Cloud from '@lucide/svelte/icons/cloud';
  import Download from '@lucide/svelte/icons/download';
  import FileText from '@lucide/svelte/icons/file-text';
  import Lock from '@lucide/svelte/icons/lock';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Plus from '@lucide/svelte/icons/plus';
  import Search from '@lucide/svelte/icons/search';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import Upload from '@lucide/svelte/icons/upload';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import DnsImport from '$lib/components/dns-import.svelte';
  import DnsRecord from '$lib/components/dns-record.svelte';
  import DnsReview, { type SendDns } from '$lib/components/dns-review.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Empty from '$lib/components/ui/empty.svelte';
  import Load from '$lib/components/ui/load.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import { formatTtl, splitName } from '$lib/dns';
  import { formatNumber } from '$lib/format';
  import { Resource } from '$lib/resource.svelte';
  import { n, t } from '$lib/i18n';
  import { said } from '$lib/server-text';

  type Item = Schemas['DnsRecord'];
  type Props = {
    zone: Schemas['DnsZone'];
    provider: Schemas['DnsProviderKind'];
    mayWrite: boolean;
  };
  let { zone, provider, mayWrite }: Props = $props();
  const types = $derived(provider.types);
  const params = $derived({ path: { zone: zone.name } });
  let search = $state('');
  let kind = $state('');
  let proxied = $state('');
  let page = $state(1);
  let chosen = $state<string[]>([]);
  let editing = $state.raw<{ record?: Item }>();
  let importing = $state(false);
  let review = $state.raw<{ title: string; plan: Schemas['DnsPlan']; send: SendDns }>();
  let done = $state('');
  let error = $state('');

  const found = new Resource(() =>
    ask(
      api.POST('/api/v1/dns/zones/{zone}/search', {
        params,
        body: {
          search: search.trim() || null,
          kind: kind || null,
          proxied: proxied ? proxied === 'yes' : null,
          page,
        },
      }),
    ),
  );
  const records = $derived(found.data?.records ?? []);
  const selected = $derived(records.filter((record) => record.id && chosen.includes(record.id)));
  const proxiable = (record: Item) =>
    types.find((type) => type.name === record.kind)?.proxiable ?? false;
  const switchable = $derived(selected.filter(proxiable));

  /** Only some providers have a proxy. */
  const hasProxy = $derived(provider.proxy);
  const filtered = $derived(Boolean(search.trim() || kind || proxied));
  const ids = $derived(records.flatMap((record) => (record.locked ? [] : (record.id ?? []))));
  const all = $derived(ids.length > 0 && ids.every((id) => chosen.includes(id)));
  let typing: ReturnType<typeof setTimeout> | undefined;
  $effect(() => () => clearTimeout(typing));

  /** Not at every letter: the provider only answers so many questions. */
  function type() {
    clearTimeout(typing);
    typing = setTimeout(look, 400);
  }

  function clear() {
    search = kind = proxied = '';
    look();
  }

  function look(event?: Event, next = 1) {
    event?.preventDefault();
    clearTimeout(typing);
    page = next;
    chosen = [];
    void found.refresh();
  }

  async function preview(title: string, send: SendDns) {
    review = { title, plan: await send({ dry_run: true, accept_warnings: false }), send };
  }

  const change = (title: string, wanted: Partial<Schemas['DnsChange']>) =>
    preview(title, (step) =>
      ask(api.POST('/api/v1/dns/zones/{zone}/records', { params, body: { ...wanted, ...step } })),
    );

  async function attempt(work: () => Promise<void>) {
    error = done = '';
    try {
      await work();
    } catch (problem) {
      error = message(problem);
    }
  }

  const remove = (list: Item[]) =>
    attempt(() => change(t('Remove these records?'), { remove: list }));

  const setProxy = (on: boolean) =>
    attempt(() =>
      change(on ? t('Turn the proxy on') : t('Turn the proxy off'), {
        change: switchable.map((before) => ({ before, after: { ...before, proxied: on } })),
      }),
    );

  async function finish(text: string) {
    done = text;
    chosen = [];
    editing = undefined;
    importing = false;
    await found.refresh();
  }

  /** What `text()` of the server says for kinds with parts. */
  const value = (record: Item) =>
    record.content ||
    Object.entries(record.data ?? {})
      .map(([key, part]) => `${key}=${part}`)
      .join('; ');
</script>

{#snippet proxy(record: Item)}
  {#if proxiable(record)}
    <span
      class="inline-flex items-center gap-1 rounded-full border px-2 text-xs/5 whitespace-nowrap {record.proxied ? 'border-brand text-brand' : 'text-muted-foreground'}"
    >
      {#if record.proxied}<Cloud class="size-3.5" aria-hidden="true" />{/if}
      {record.proxied ? t('Proxied') : t('DNS only')}
    </span>
  {/if}
{/snippet}

{#if done}<Notice kind="success" class="mb-4"><p class="wrap-anywhere">{done}</p></Notice>{/if}
{#if error}<Notice kind="danger" class="mb-4">{error}</Notice>{/if}
{#if zone.status !== 'active' && zone.status !== 'unknown'}
  <Notice kind="warning" class="mb-4">
    <strong>{t('{zone} does not use this provider yet.', { zone: zone.name })}</strong>
    {#if zone.name_servers.length}
      {t('Set these name servers at the company where you bought the domain: {servers}', { servers: zone.name_servers.join(', ') })}
    {/if}
  </Notice>
{/if}
<form class="mb-4 flex flex-wrap items-center gap-2" onsubmit={look}>
  <div class="relative min-w-0 flex-1 basis-56">
    <Search
      class="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
      aria-hidden="true"
    />
    <input
      type="search"
      class="field pl-9"
      aria-label={t('Search records')}
      placeholder={t('Search name, value, or comment')}
      oninput={type}
      bind:value={search}
    />
  </div>
  <select class="field w-auto" aria-label={t('Type')} bind:value={kind} onchange={() => look()}>
    <option value="">{t('All types')}</option>
    {#each types as type (type.name)}<option value={type.name}>{type.name}</option>{/each}
  </select>
  {#if hasProxy}
    <select class="field w-auto" aria-label="Proxy" bind:value={proxied} onchange={() => look()}>
      <option value="">{t('With and without proxy')}</option>
      <option value="yes">{t('Proxied')}</option>
      <option value="no">{t('DNS only')}</option>
    </select>
  {/if}
  {#if mayWrite}
    <Button onclick={() => (editing = {})}><Plus class="size-4" aria-hidden="true" />{t('Add a record')}</Button>
  {/if}
</form>
<Load resource={found}>
  {#snippet children(data)}
    <div class="rounded-card border bg-card">
      <div class="flex flex-wrap items-center gap-2 border-b px-4 py-2 sm:px-5">
        <p class="min-w-0 flex-1 font-semibold" role="status">
          {n(data.total, '1 record', '{count} records')}
        </p>
        {#if mayWrite}
          <Button variant="ghost" class="px-3" onclick={() => (importing = true)}>
            <Upload class="size-4" aria-hidden="true" />{t('Import')}
          </Button>
        {/if}
        <a
          href="/api/v1/dns/zones/{encodeURIComponent(zone.name)}/export"
          download="{zone.name}.txt"
          class="inline-flex min-h-10 items-center gap-2 rounded-control px-3 font-semibold hover:bg-border/50"
        >
          <Download class="size-4" aria-hidden="true" />{t('Export')}
        </a>
      </div>
      {#if data.records.length === 0}
        {#if filtered}
          <Empty icon={Search} title={t('No records match')} about={t('Try another word, or show every record again.')}>
            <Button variant="outline" onclick={clear}>{t('Show all records')}</Button>
          </Empty>
        {:else}
          <Empty
            icon={FileText}
            title={t('No records yet')}
            about={t('Add the first one, or import a zone file from your earlier provider.')}
          />
        {/if}
      {:else}
        <div class="flex items-center gap-4 border-b px-4 py-2 text-xs/5 text-muted-foreground sm:px-5">
          {#if mayWrite}
            <label class="flex items-center gap-3">
              <input type="checkbox" checked={all} onchange={() => (chosen = all ? [] : ids)} />
              <span class="lg:sr-only">{t('Select all on this page')}</span>
            </label>
          {/if}
          <span class="w-16 shrink-0 max-lg:hidden">{t('Type')}</span>
          <span class="flex-2 basis-0 max-lg:hidden">{t('Name')}</span>
          <span class="flex-3 basis-0 max-lg:hidden">{t('Leads to')}</span>
          {#if hasProxy}<span class="w-24 shrink-0 max-lg:hidden">Proxy</span>{/if}
          <span class="w-20 shrink-0 max-lg:hidden">TTL</span>
          {#if mayWrite}<span class="w-20 shrink-0 max-lg:hidden"></span>{/if}
        </div>
        <ul class="divide-y" aria-label={t('Records of {zone}', { zone: zone.name })}>
          {#each data.records as record (record.id)}
            {const title = $derived(`${record.kind} ${record.name}`)}
            {const [first, rest] = $derived(splitName(record.name, zone.name))}
            <li class="flex items-start gap-4 px-4 py-3 last:rounded-b-card hover:bg-background sm:px-5 lg:items-center">
              {#if mayWrite}
                <input
                  type="checkbox"
                  class="max-lg:mt-1"
                  aria-label={t('Select {entry}', { entry: title })}
                  disabled={!!record.locked}
                  value={record.id}
                  bind:group={chosen}
                />
              {/if}
              <div class="min-w-0 flex-1 space-y-1 lg:flex lg:items-center lg:gap-4 lg:space-y-0">
                <p class="shrink-0 lg:w-16">
                  <span class="rounded-md bg-border/60 px-2 font-mono text-xs/5">{record.kind}</span>
                </p>
                <div class="min-w-0 lg:flex-2 lg:basis-0">
                  <p class="wrap-anywhere"><strong>{first}</strong><span class="text-muted-foreground">{rest}</span></p>
                  {#if record.comment || record.tags?.length}
                    <p class="text-xs/5 wrap-anywhere text-muted-foreground">
                      {[record.comment, ...(record.tags ?? [])].filter(Boolean).join(' · ')}
                    </p>
                  {/if}
                  {#if record.locked}
                    <p class="flex gap-1.5 text-xs/5 text-muted-foreground">
                      <Lock class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />{said(record.locked)}
                    </p>
                  {/if}
                </div>
                <p class="line-clamp-3 min-w-0 font-mono text-xs/5 wrap-anywhere lg:flex-3 lg:basis-0" title={value(record)}>
                  {#if record.priority != null}<span class="text-muted-foreground">{record.priority}</span>{/if}
                  {value(record)}
                </p>
                {#if hasProxy}<p class="shrink-0 empty:hidden lg:w-24 lg:empty:block">{@render proxy(record)}</p>{/if}
                <p class="shrink-0 text-xs/5 text-muted-foreground lg:w-20">
                  <span class="lg:sr-only">TTL</span>
                  {formatTtl(record.ttl ?? 1)}
                </p>
              </div>
              {#if mayWrite}
                <div class="flex shrink-0 justify-end lg:w-20">
                  {#if !record.locked}
                  {#if types.some((type) => type.name === record.kind)}
                    <Button
                      variant="ghost"
                      class="px-2.5"
                      aria-label={t('Change {entry}', { entry: title })}
                      title={t('Change')}
                      onclick={() => (editing = { record })}><Pencil class="size-4" aria-hidden="true" /></Button
                    >
                  {/if}
                  <Button
                    variant="ghost"
                    class="px-2.5 hover:text-danger"
                    aria-label={t('Remove {entry}', { entry: title })}
                    title={t('Remove')}
                    onclick={() => remove([record])}><Trash2 class="size-4" aria-hidden="true" /></Button
                  >
                  {/if}
                </div>
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
    </div>
    {#if data.pages > 1}
      <div class="mt-4 flex items-center justify-center gap-3">
        <Button variant="outline" disabled={page <= 1} onclick={() => look(undefined, page - 1)}>{t('Previous')}</Button>
        <span>{t('Page {page} of {pages}', { page: data.page, pages: data.pages })}</span>
        <Button variant="outline" disabled={page >= data.pages} onclick={() => look(undefined, page + 1)}>{t('Next')}</Button>
      </div>
    {/if}
  {/snippet}
</Load>
{#if selected.length}
  <div
    class="sticky bottom-4 z-10 mt-4 flex flex-wrap items-center gap-2 rounded-card border border-brand bg-card p-3 shadow-lg"
    role="group"
    aria-label={t('Selected records')}
  >
    <span class="mr-auto px-2 font-semibold">{t('{count} selected', { count: formatNumber(selected.length) })}</span>
    {#if switchable.length}
      <Button variant="outline" onclick={() => setProxy(true)}>{t('Turn the proxy on')}</Button>
      <Button variant="outline" onclick={() => setProxy(false)}>{t('Turn the proxy off')}</Button>
    {/if}
    <Button variant="outline" class="text-danger" onclick={() => remove(selected)}>{t('Remove selected')}</Button>
    <Button variant="ghost" onclick={() => (chosen = [])}>{t('Cancel')}</Button>
  </div>
{/if}

{#if editing}
  {const before = $derived(editing.record)}
  <DnsRecord
    zone={zone.name}
    {provider}
    record={before}
    onclose={() => (editing = undefined)}
    onsubmit={(after) =>
      before
        ? change(t('Change the record'), { change: [{ before, after }] })
        : change(t('Add a record'), { add: [after] })}
  />
{/if}
{#if importing}
  <DnsImport
    proxy={provider.proxy}
    onclose={() => (importing = false)}
    onsubmit={(file) =>
      preview(t('Import records'), (step) =>
        ask(api.POST('/api/v1/dns/zones/{zone}/import', { params, body: { ...file, ...step } })),
      )}
  />
{/if}
{#if review}
  <DnsReview {...review} onclose={() => (review = undefined)} ondone={finish} />
{/if}
