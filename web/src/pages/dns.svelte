<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- The records of the domains at the DNS providers. -->
<script lang="ts">
  import Globe from '@lucide/svelte/icons/globe';
  import Settings2 from '@lucide/svelte/icons/settings-2';
  import { api, ask } from '$lib/api/client';
  import DnsLogo from '$lib/components/dns-logo.svelte';
  import DnsRecords from '$lib/components/dns-records.svelte';
  import DnsUnknownAddress from '$lib/components/dns-unknown-address.svelte';
  import DnsZone from '$lib/components/dns-zone.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Empty from '$lib/components/ui/empty.svelte';
  import LinkButton from '$lib/components/ui/link-button.svelte';
  import Load from '$lib/components/ui/load.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import State from '$lib/components/ui/state.svelte';
  import Title from '$lib/components/ui/title.svelte';
  import { Resource } from '$lib/resource.svelte';
  import { session } from '$lib/session.svelte';
  import { t } from '$lib/i18n';
  import { said } from '$lib/server-text';

  const dns = new Resource(() => ask(api.GET('/api/v1/dns')));
  const zones = new Resource(() => ask(api.GET('/api/v1/dns/zones')));
  let chosen = $state('');
  let settings = $state(false);
  const zone = $derived(
    zones.data?.zones.find((one) => one.name === chosen) ?? zones.data?.zones[0],
  );
  const kind = $derived(dns.data?.kinds.find((one) => one.kind === zone?.kind));
  const maySetUp = $derived(session.can('config:write'));
  const mayWrite = $derived(session.can('dns:write'));
</script>

<Title
  text={t('DNS records')}
  about={t('See and change where your domains lead. A change goes to your DNS provider as soon as you confirm it.')}
/>
<Load resource={dns}>
  {#snippet children(setup)}
    {#if setup.providers.length === 0}
      <Card>
        <Empty
          icon={Globe}
          title={t('Manage your DNS from here')}
          about={maySetUp
            ? t('Connect your DNS provider to see all your records in one place. New applications then get their records automatically.')
            : t('No DNS provider is connected yet. Ask an admin to connect one.')}
        >
          {#if maySetUp}
            <LinkButton href="/dns/provider" variant="primary">{t('Connect a provider')}</LinkButton>
          {/if}
        </Empty>
      </Card>
    {:else}
      {#if maySetUp && !setup.addresses.length}<DnsUnknownAddress />{/if}
      <Load resource={zones}>
        {#snippet children(found)}
          {#each found.problems as problem (problem)}
            <Notice kind="danger" class="mb-4">{said(problem)}</Notice>
          {/each}
          {#if zone}
            <Card class="mb-4 flex flex-wrap items-center gap-4">
              <DnsLogo kind={zone.kind} />
              <div class="min-w-0 flex-1 basis-56">
                {#if found.zones.length > 1}
                  <select
                    class="field w-auto max-w-full font-semibold"
                    aria-label={t('Domain')}
                    bind:value={() => zone.name, (name) => (chosen = name)}
                  >
                    {#each found.zones as one (`${one.provider} ${one.name}`)}<option value={one.name}>{one.name}</option>{/each}
                  </select>
                {:else}
                  <h2 class="text-base/6 font-semibold wrap-anywhere">{zone.name}</h2>
                {/if}
                <p class="mt-1 flex flex-wrap items-center gap-x-3 text-muted-foreground">
                  {#if zone.status === 'unknown'}
                    <State kind="muted" text={t('Use not known')} />
                  {:else if zone.status !== 'active'}
                    <State kind="warning" text={t('Not in use yet')} />
                  {:else if zone.paused}
                    <State kind="warning" text={t('Proxy paused')} />
                  {:else}
                    <State kind="success" text={t('Active')} />
                  {/if}
                  <span class="wrap-anywhere">{[kind?.title, zone.provider === zone.kind ? '' : zone.provider].filter(Boolean).join(' · ')}</span>
                </p>
              </div>
              <Button variant="outline" onclick={() => (settings = true)}>
                <Settings2 class="size-4" aria-hidden="true" />{t('Domain settings')}
              </Button>
            </Card>
            {#key zone.name}
              {#if kind}<DnsRecords {zone} provider={kind} {mayWrite} />{/if}
            {/key}
          {:else if !found.problems.length}
            <Card>
              <Empty
                icon={Globe}
                title={t('No domains found')}
                about={t('The connection works, but it does not reach any domain. Give it access to your domains at the provider, or use other credentials.')}
              >
                {#if maySetUp}
                  <LinkButton href="/dns/provider">{t('Open provider settings')}</LinkButton>
                {/if}
              </Empty>
            </Card>
          {/if}
        {/snippet}
      </Load>
    {/if}
  {/snippet}
</Load>

{#if settings && zone}
  <DnsZone zone={zone.name} title={kind?.title ?? zone.provider} {mayWrite} onclose={() => (settings = false)} />
{/if}
