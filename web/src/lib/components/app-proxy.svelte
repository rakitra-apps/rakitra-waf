<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- W07 -->
<script lang="ts">
  import Cable from '@lucide/svelte/icons/cable';
  import Cloud from '@lucide/svelte/icons/cloud';
  import Globe from '@lucide/svelte/icons/globe';
  import HeartPulse from '@lucide/svelte/icons/heart-pulse';
  import Server from '@lucide/svelte/icons/server';
  import type { Schemas } from '$lib/api/client';
  import { cleanDomain, type Settings } from '$lib/apps';
  import DnsLinks from '$lib/components/dns-links.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Choice from '$lib/components/ui/choice.svelte';
  import Amount from '$lib/components/ui/amount.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Section from '$lib/components/ui/section.svelte';
  import Switch from '$lib/components/ui/switch.svelte';
  import Tags from '$lib/components/ui/tags.svelte';
  import UpstreamTest from '$lib/components/upstream-test.svelte';
  import type { DnsLinker } from '$lib/dns-link.svelte';
  import { t } from '$lib/i18n';

  type Props = {
    settings: Settings;
    app?: Schemas['App'];
    /** Where the domains lead that were added and are not saved yet. */
    linker: DnsLinker;
  };
  let { settings = $bindable(), app, linker }: Props = $props();
  /** The server reports addresses without `http://`, and with a port. */
  const health = (address: string) => {
    const host = address.replace(/^https?:\/\//, '');
    const found = app?.upstreams.find((item) => item.address === host || item.address.startsWith(`${host}:`));
    return found?.healthy;
  };
  const add = () => settings.upstreams.push({ address: '', weight: 1, backup: false });
  const balancing: Record<string, string> = {
    round_robin: t('Each server gets its turn. A server with a higher weight gets more requests.'),
    least_connections: t('The next request goes to the server that is the least busy.'),
    ip_hash: t('A visitor always returns to the same server. For applications that keep sessions in memory.'),
  };
  const optional = (text: string) => text.trim() || null;
</script>

<Section
  icon={Globe}
  title={t('Domains')}
  about={t('The names visitors use. Requests for any other name are refused.')}
>
  <Tags label={t('Domain')} required clean={cleanDomain} bind:value={settings.domains} />
  {#if linker.links || linker.error || linker.busy}
    <div class="space-y-3 border-t pt-4">
      <div>
        <h3 class="font-semibold">{t('Where your new domains lead')}</h3>
        <p class="text-muted-foreground">{t('Records are only changed after you save.')}</p>
      </div>
      <DnsLinks {linker} />
    </div>
  {/if}
</Section>
<Section
  icon={Server}
  title={t('Your application')}
  about={t('Where good requests are sent. With more than one server, the work is divided between them.')}
>
  {#snippet action()}
    <Button variant="outline" onclick={add}>{t('+ Server')}</Button>
  {/snippet}
  <ul class="space-y-3">
    {#each settings.upstreams as upstream, index (index)}
      <li class="space-y-3 rounded-control border p-4">
        <div class="flex flex-wrap items-center gap-2">
          <input
            class="field min-w-0 flex-1 basis-52 font-mono text-xs/5"
            aria-label={t('Application address {value}', { value: index + 1 })}
            placeholder="10.0.0.11:3000"
            autocapitalize="off"
            spellcheck="false"
            required
            bind:value={upstream.address}
          />
          <UpstreamTest {settings} address={upstream.address} label={t('Test address {value}', { value: index + 1 })} />
          <Button
            variant="ghost"
            aria-label={t('Remove address {value}', { value: index + 1 })}
            disabled={settings.upstreams.length === 1}
            onclick={() => settings.upstreams.splice(index, 1)}>{t('Remove')}</Button
          >
        </div>
        <div class="flex flex-wrap items-center gap-x-6 gap-y-3">
          {#if health(upstream.address) === true}
            <span class="text-success">{t('✓ Online')}</span>
          {:else if health(upstream.address) === false}
            <span class="text-danger">{t('✕ Does not respond')}</span>
          {/if}
          {#if settings.upstreams.length > 1}
            <label class="flex items-center gap-2">
              {t('Weight')}
              <input
                type="number"
                min="1"
                max="1000"
                class="field w-20"
                required
                bind:value={upstream.weight}
              />
            </label>
            <label class="flex items-center gap-2">
              {t('Used')}
              <select class="field w-auto" bind:value={upstream.backup}>
                <option value={false}>{t('Always')}</option>
                <option value={true}>{t('Only when the others are down')}</option>
              </select>
            </label>
          {/if}
        </div>
      </li>
    {/each}
  </ul>
  {#if settings.upstreams.length > 1}
    <div>
      <p class="mb-1 font-semibold" aria-hidden="true">{t('How to divide the work')}</p>
      <div class="flex">
        <Choice
          label={t('How to divide the work')}
          options={[
            { value: 'round_robin', label: t('In turns') },
            { value: 'least_connections', label: t('Least busy') },
            { value: 'ip_hash', label: t('Same server') },
          ]}
          bind:value={
            () => settings.balance,
            (value) => (settings.balance = value as Settings['balance'])
          }
        />
      </div>
      <p class="mt-1 text-muted-foreground">{balancing[settings.balance]}</p>
    </div>
  {/if}
</Section>
<Section
  icon={HeartPulse}
  title={t('Health check')}
  about={t('Visits your application regularly. A server that stops responding gets no visitors until it is back.')}
>
  {#snippet action()}
    <Switch
      bare
      label={t('Check servers regularly')}
      checked={settings.health_check !== null}
      onchange={(on) =>
        (settings.health_check = on
          ? { path: '/', interval_seconds: 10, timeout_seconds: 2, failures: 3 }
          : null)}
    />
  {/snippet}
  {#if settings.health_check}
    <div class="grid gap-4 sm:grid-cols-2">
      <Field
        label={t('Page to visit')}
        hint={t('A light page that always works, for example /health.')}
        required
        bind:value={settings.health_check.path}
      />
      <Field
        label={t('Take a server out after')}
        hint={t('Failed checks in a row.')}
        type="number"
        min="1"
        required
        bind:value={settings.health_check.failures}
      />
      <Amount label={t('Check every')} kind="time" bind:value={settings.health_check.interval_seconds} />
      <Amount
        label={t('Wait for an answer')}
        kind="time"
        bind:value={settings.health_check.timeout_seconds}
      />
    </div>
  {/if}
</Section>
<Section
  icon={Cloud}
  title={t('CDN or proxy in front')}
  about={t('Fill this in if visitors come through Cloudflare, a load balancer, or another proxy. Otherwise all of them seem to have the address of that proxy, and limits and blocks hit everyone at once.')}
>
  <Tags
    label={t('Trusted proxies')}
    hint={t('IP addresses or ranges of the CDN or proxy. Leave empty when visitors connect directly.')}
    placeholder="10.0.0.0/8"
    bind:value={settings.client_ip.trusted_proxies}
  />
  {#if settings.client_ip.trusted_proxies.length}
    <Field
      label={t("Header with the visitor's address")}
      hint={t('Most proxies use x-forwarded-for. Cloudflare also sends cf-connecting-ip.')}
      required
      class="max-w-md"
      bind:value={settings.client_ip.header}
    />
  {/if}
</Section>
<Section
  icon={Cable}
  title={t('Connection to your application')}
  about={t('The defaults suit most applications.')}
>
  <Switch
    label={t('Allow WebSocket')}
    hint={t('For live updates, such as chat and notifications.')}
    bind:checked={settings.websocket}
  />
  <Switch
    label={t('Use HTTP/2')}
    hint={t('Needed for gRPC. Leave it off for ordinary websites.')}
    bind:checked={settings.upstream_http2}
  />
  <div class="grid gap-4 sm:grid-cols-2">
    <Amount
      label={t('Longest wait for a connection')}
      kind="time"
      bind:value={settings.timeouts.connect_seconds}
    />
    <Amount
      label={t('Longest silence during an answer')}
      hint={t('Make this longer for slow reports or exports.')}
      kind="time"
      bind:value={settings.timeouts.read_seconds}
    />
  </div>
  <details class="rounded-control border p-4">
    <summary class="cursor-pointer font-semibold">
      {t('Only when the application itself uses HTTPS (https:// in its address)')}
    </summary>
    <div class="mt-4 space-y-5">
      <Switch
        label={t('Verify its certificate')}
        hint={t('Without this, someone on the network between the servers can pretend to be your application.')}
        bind:checked={settings.upstream_tls.verify}
      />
      <div class="grid gap-4 sm:grid-cols-2">
        <Field
          label={t('Name in its certificate')}
          hint={t('If it differs from the address.')}
          bind:value={
            () => settings.upstream_tls.server_name ?? '',
            (text) => (settings.upstream_tls.server_name = optional(text))
          }
        />
        <Field
          label={t('Your own certificate authority')}
          hint={t('Path to a PEM file on this server.')}
          bind:value={
            () => settings.upstream_tls.ca ?? '',
            (text) => (settings.upstream_tls.ca = optional(text))
          }
        />
      </div>
    </div>
  </details>
</Section>
