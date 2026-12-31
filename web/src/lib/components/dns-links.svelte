<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Where domains lead, with a choice for each that does not lead here. -->
<script lang="ts">
  import Cloud from '@lucide/svelte/icons/cloud';
  import House from '@lucide/svelte/icons/house';
  import { type Schemas } from '$lib/api/client';
  import type { DnsLinker } from '$lib/dns-link.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Check from '$lib/components/ui/check.svelte';
  import Option from '$lib/components/ui/option.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import { t } from '$lib/i18n';
  import { said } from '$lib/server-text';
  import { session } from '$lib/session.svelte';

  let { linker }: { linker: DnsLinker } = $props();
  const mayWrite = $derived(session.can('dns:write'));
  const links = $derived(linker.links?.domains ?? []);
  const has = (state: string) => links.some((link) => link.state === state);
  const looks: Record<string, [string, string, string]> = {
    here: ['✓', 'text-success', t('Leads to this server already. Nothing to do.')],
    add: ['+', 'text-brand', t('Has no DNS record yet.')],
    elsewhere: ['⚠', 'text-warning', t('Leads somewhere else now.')],
    manual: ['⚠', 'text-warning', t('Make these records where you manage this domain:')],
    unknown: ['?', 'text-muted-foreground', t('Cannot be determined.')],
    done: ['✓', 'text-success', t('Leads to this server now.')],
    failed: ['✕', 'text-danger', t('The records were not made.')],
  };
  const choose = (domain: string, on: boolean) => {
    const others = linker.replace.filter((one) => one !== domain);
    linker.replace = on ? [...others, domain] : others;
  };
</script>

{#snippet records(list: Schemas['DnsRecord'][], sign: string, look: string)}
  {#each list as one, index (index)}
    <li class="{look} wrap-anywhere">
      {sign} {one.kind} {one.name} {one.content}{one.proxied && !linker.vpn ? ` (${t('Proxied')})` : ''}
    </li>
  {/each}
{/snippet}

{#if linker.busy}<p role="status" class="text-muted-foreground">{t('Asking the DNS provider…')}</p>{/if}
{#if linker.error}
  <Notice kind="warning">
    <p class="wrap-anywhere">{said(linker.error)}</p>
    {#if linker.tried}
      <Button variant="outline" class="mt-2" disabled={linker.busy} onclick={() => linker.make()}>{t('Try again')}</Button>
    {/if}
  </Notice>
{/if}
{#if links.length}
  <ul class="divide-y rounded-control border">
    {#each links as link (link.domain)}
      {const [symbol, look, says] = $derived(looks[link.state] ?? ['', '', link.state])}
      <li class="space-y-2 p-4">
        <p class="wrap-anywhere">
          <span class={look} aria-hidden="true">{symbol}</span>
          <strong>{link.domain}</strong>
          {says}
        </p>
        {#if link.state !== 'here' && link.before.length + link.after.length}
          {const replaced = $derived(link.state === 'done' || linker.replace.includes(link.domain))}
          {const shown = $derived(link.state !== 'elsewhere' || replaced)}
          <ul class="font-mono text-xs/5">
            {@render records(link.before, replaced ? '-' : ' ', replaced ? 'text-danger' : '')}
            {#if shown}
              {@render records(
                link.after.map((one) => ({ ...one, proxied: link.state === 'done' ? one.proxied : link.proxiable && linker.proxied })),
                '+',
                'text-success',
              )}
            {/if}
          </ul>
        {/if}
        {#if link.note}<p class="text-muted-foreground wrap-anywhere">{said(link.note)}</p>{/if}
        {#if link.state === 'elsewhere' && !linker.tried && mayWrite}
          <fieldset class="flex flex-wrap gap-x-5 gap-y-1">
            <legend class="sr-only">{t('What to do with {domain}', { domain: link.domain })}</legend>
            <label class="flex items-center gap-2">
              <input
                type="radio"
                name="dns-{link.domain}"
                checked={!linker.replace.includes(link.domain)}
                onchange={() => choose(link.domain, false)}
              />
              {t('Leave it as it is')}
            </label>
            <label class="flex items-center gap-2">
              <input
                type="radio"
                name="dns-{link.domain}"
                checked={linker.replace.includes(link.domain)}
                onchange={() => choose(link.domain, true)}
              />
              {t('Replace it, so that visitors come here')}
            </label>
          </fieldset>
        {/if}
      </li>
    {/each}
  </ul>
  {#if !linker.tried && mayWrite}
    {#if has('add')}
      <Check label={t('Make the missing records at my DNS provider')} bind:checked={linker.add} />
    {/if}
    {#if linker.proxiable}
      <fieldset>
        <legend class="mb-2 font-semibold">{t('How do visitors come here?')}</legend>
        <div class="grid gap-3 sm:grid-cols-2">
          <Option
            icon={Cloud}
            name="dns-proxy"
            title={t('Through the proxy of your DNS provider')}
            text={t('It hides the address of this server. Its addresses are trusted automatically, so you still see the real visitors.')}
            checked={linker.proxied}
            onselect={() => (linker.proxied = true)}
          />
          <Option
            icon={House}
            name="dns-proxy"
            title={t('Straight to this server')}
            text={t('The record is DNS only, so everyone can see the address of this server.')}
            checked={!linker.proxied}
            onselect={() => (linker.proxied = false)}
          />
        </div>
      </fieldset>
    {/if}
  {/if}
  {#if linker.tried && has('failed') && !linker.error}
    <Button variant="outline" disabled={linker.busy} onclick={() => linker.make()}>{t('Try again')}</Button>
  {/if}
{/if}
