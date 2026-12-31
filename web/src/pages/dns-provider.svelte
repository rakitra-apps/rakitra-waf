<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- The accounts at DNS providers that this server may use. -->
<script lang="ts">
  import Plus from '@lucide/svelte/icons/plus';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import DnsConnect from '$lib/components/dns-connect.svelte';
  import DnsLogo from '$lib/components/dns-logo.svelte';
  import DnsUnknownAddress from '$lib/components/dns-unknown-address.svelte';
  import Review, { type Send } from '$lib/components/review.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Load from '$lib/components/ui/load.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import State from '$lib/components/ui/state.svelte';
  import Title from '$lib/components/ui/title.svelte';
  import { Resource } from '$lib/resource.svelte';
  import { t } from '$lib/i18n';
  import { said } from '$lib/server-text';

  const SHOWN = 8;
  const dns = new Resource(() => ask(api.GET('/api/v1/dns')));
  const zones = new Resource(() => ask(api.GET('/api/v1/dns/zones')));
  /** The form is open, for a new account or for new credentials of this one. Without a kind,
      someone has to choose the provider first. */
  let form = $state.raw<{ kind?: string; replace?: string }>();
  const kindOf = (kind?: string) => dns.data?.kinds.find((one) => one.kind === kind);
  let busy = $state('');
  let error = $state('');
  let done = $state('');
  let networks = $state.raw<Schemas['DnsNetworks']>();
  let review = $state.raw<{ title: string; plan: Schemas['Plan']; send: Send }>();
  const untrusted = $derived([
    ...(networks?.apps ?? []),
    ...(networks?.panel ? [t('this panel')] : []),
  ]);
  const domains = (provider: string) =>
    (zones.data?.zones ?? []).filter((zone) => zone.provider === provider).map((zone) => zone.name);

  async function attempt(what: string, work: () => Promise<void>) {
    busy = what;
    error = done = '';
    try {
      await work();
    } catch (problem) {
      error = message(problem);
    } finally {
      busy = '';
    }
  }

  async function open(title: string, send: Send) {
    review = { title, plan: await send({ dry_run: true, accept_loosening: false }), send };
  }

  const save = (title: string, change: Partial<Schemas['DnsSettingsChange']>) =>
    open(title, (step) => ask(api.POST('/api/v1/dns', { body: { ...change, ...step } })));

  const test = (provider: string) =>
    attempt(`test ${provider}`, async () => {
      done = said((await ask(api.POST('/api/v1/dns/test', { body: { provider } }))).message);
    });

  /** Cloudflare may not answer, and that is no problem here. */
  const look = async () => {
    networks = await ask(api.GET('/api/v1/dns/networks')).catch(() => undefined);
  };
  $effect(() => {
    if (dns.data?.providers.some((one) => one.kind === 'cloudflare')) void look();
  });

  const trust = () =>
    attempt('trust', () =>
      open(t('Trust these addresses'), (step) =>
        ask(api.POST('/api/v1/dns/networks', { body: { apps: [], panel: false, ...step } })),
      ),
    );

  async function saved(text: string) {
    done = text;
    form = undefined;
    await Promise.all([dns.refresh(), zones.refresh()]);
  }
</script>

<Title
  text={t('DNS provider')}
  about={t('Connect the company that manages your domains. This server can then make and change DNS records for you.')}
>
  {#if dns.data?.providers.length && !form}
    <Button onclick={() => (form = {})}>
      <Plus class="size-4" aria-hidden="true" />{t('Connect another account')}
    </Button>
  {/if}
</Title>
{#if done}<Notice kind="success" class="mb-4"><p class="wrap-anywhere">{done}</p></Notice>{/if}
{#if error}<Notice kind="danger" class="mb-4"><p class="wrap-anywhere">{error}</p></Notice>{/if}
<Load resource={dns}>
  {#snippet children(setup)}
    {const wanted = $derived(form ?? (setup.providers.length ? undefined : {}))}
    {#if setup.providers.length && !setup.addresses.length}<DnsUnknownAddress />{/if}
    {#if untrusted.length}
      <Notice kind="warning" class="mb-4">
        <div class="flex flex-wrap items-center gap-x-4 gap-y-2">
          <p class="min-w-0 flex-1 basis-60">
            <strong>{t('Cloudflare has new addresses.')}</strong>
            {t('They are not trusted yet by: {names}. Until then, visitors who come through them all seem to have the same address.', { names: untrusted.join(', ') })}
          </p>
          <Button variant="outline" disabled={Boolean(busy)} onclick={trust}>{t('Trust these addresses')}</Button>
        </div>
      </Notice>
    {/if}
    {#if setup.providers.length}
      <ul class="space-y-4" aria-label={t('Connected accounts')}>
        {#each setup.providers as provider (provider.name)}
          {const names = $derived(domains(provider.name))}
          <li class="rounded-card border bg-card p-5">
            <div class="flex flex-wrap items-center gap-4">
              <DnsLogo kind={provider.kind} />
              <div class="min-w-0 flex-1 basis-48">
                <h2 class="text-base/6 font-semibold wrap-anywhere">{provider.name}</h2>
                <p class="flex flex-wrap items-center gap-x-3 text-muted-foreground">
                  {kindOf(provider.kind)?.title ?? provider.kind}
                  {#if provider.error}
                    <State kind="danger" text={t('Does not work')} />
                  {:else}
                    <State kind="success" text={t('Connected')} />
                  {/if}
                </p>
              </div>
              <div class="flex flex-wrap gap-2">
                <Button variant="outline" disabled={Boolean(busy)} onclick={() => test(provider.name)}>
                  {busy === `test ${provider.name}` ? t('Testing…') : t('Test connection')}
                </Button>
                <Button variant="outline" onclick={() => (form = { kind: provider.kind, replace: provider.name })}>{t('Replace the credentials')}</Button>
                <Button
                  variant="outline"
                  class="text-danger"
                  disabled={Boolean(busy)}
                  aria-label={t('Remove {entry}', { entry: provider.name })}
                  onclick={() =>
                    attempt('remove', () =>
                      save(t('Forget this provider? Its records stay.'), { remove: provider.name }),
                    )}>{t('Remove')}</Button
                >
              </div>
            </div>
            {#if provider.error}<p class="mt-4 text-danger wrap-anywhere">{said(provider.error)}</p>{/if}
            {#if names.length}
              <div class="mt-4 flex flex-wrap items-center gap-2 border-t pt-4">
                <span class="text-muted-foreground">{t('Domains')}</span>
                {#each names.slice(0, SHOWN) as name (name)}
                  <span class="max-w-full truncate rounded-md bg-border/60 px-2 font-mono text-xs/6">{name}</span>
                {/each}
                {#if names.length > SHOWN}
                  <span class="text-muted-foreground">{t('and {count} more', { count: names.length - SHOWN })}</span>
                {/if}
              </div>
            {/if}
          </li>
        {/each}
      </ul>
    {/if}
    {#if wanted}
      {const kind = $derived(kindOf(wanted.kind))}
      {#key wanted}
        <div class={setup.providers.length ? 'mt-4' : ''}>
          {#if kind}
          <DnsConnect
            {kind}
            taken={setup.providers.map((one) => one.name)}
            replace={wanted.replace}
            oncancel={() => (form = wanted.replace ? undefined : {})}
            onsubmit={(provider) => {
              error = done = '';
              return save(t('Connect {name}', { name: kind.title }), { provider });
            }}
          />
          {:else}
            <Card>
              <div class="flex flex-wrap items-start gap-4">
                <div class="min-w-0 flex-1 basis-60">
                  <h2 class="text-base/6 font-semibold">{t('Where are your domains managed?')}</h2>
                  <p class="text-muted-foreground">{t('Choose the company whose name servers your domains use.')}</p>
                </div>
                {#if setup.providers.length}
                  <Button variant="outline" onclick={() => (form = undefined)}>{t('Cancel')}</Button>
                {/if}
              </div>
              <ul class="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {#each setup.kinds as one (one.kind)}
                  <li>
                    <button
                      type="button"
                      class="flex w-full items-center gap-3 rounded-card border bg-card p-3 text-left font-semibold transition-colors hover:border-brand hover:bg-background"
                      onclick={() => (form = { kind: one.kind })}
                    >
                      <DnsLogo kind={one.kind} />
                      <span class="min-w-0 wrap-anywhere">{one.title}</span>
                    </button>
                  </li>
                {/each}
              </ul>
            </Card>
          {/if}
        </div>
      {/key}
    {/if}
  {/snippet}
</Load>

{#if review}
  <Review {...review} onclose={() => (review = undefined)} ondone={saved} />
{/if}
