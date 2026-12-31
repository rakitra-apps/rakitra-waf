<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- After a change of domains: makes new ones lead here, and removes records of old ones. -->
<script lang="ts">
  import { untrack } from 'svelte';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import DnsLinks from '$lib/components/dns-links.svelte';
  import Review, { type Send } from '$lib/components/review.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Dialog from '$lib/components/ui/dialog.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Switch from '$lib/components/ui/switch.svelte';
  import { DnsLinker, trust } from '$lib/dns-link.svelte';
  import { t } from '$lib/i18n';
  import { session } from '$lib/session.svelte';

  type Props = {
    /** The application that the domains belong to. */
    app?: string;
    domains: string[];
    /** Where they lead, when someone chose that before. */
    known?: DnsLinker;
    /** Records that Rakitra WAF made for domains that are not used any more. */
    old?: Schemas['DnsPlan'];
    /** For a panel that may be in a VPN. */
    panel?: boolean;
    /** The proxies that are trusted now. */
    trusted?: string[];
    onclose: () => void;
  };
  let { app, domains, known, old, panel = false, trusted = [], onclose }: Props = $props();
  const linker = untrack(() => known) ?? new DnsLinker();
  let gone = $state(false);
  let error = $state('');
  let plan = $state.raw<Schemas['Plan']>();
  let done = $state('');
  untrack(() => {
    if (!known) void linker.check(domains);
  });
  const distrusted = $derived.by(() => {
    const now = { header: '', trusted_proxies: trusted };
    return trust(now, linker.proxy).trusted_proxies.length > trusted.length;
  });

  const send: Send = (step) =>
    ask(api.POST('/api/v1/dns/networks', { body: { apps: app ? [app] : [], panel, ...step } }));

  async function review() {
    error = '';
    try {
      plan = await send({ dry_run: true, accept_loosening: false });
    } catch (problem) {
      error = message(problem);
    }
  }

  async function forget() {
    error = '';
    try {
      const names = [...new Set(old?.changes.map((one) => one.name))];
      await ask(api.POST('/api/v1/dns/unlink', { body: { domains: names, dry_run: false } }));
      gone = true;
    } catch (problem) {
      error = message(problem);
    }
  }
</script>

<Dialog title={t('DNS records')} {onclose}>
  <div class="space-y-4">
    {#if panel && !linker.tried}
      <Switch
        label={t('Only in the VPN')}
        hint={t('The domain leads to the address of the panel in the VPN.')}
        checked={linker.vpn}
        onchange={(on) => {
          linker.vpn = on;
          void linker.check(domains);
        }}
      />
    {/if}
    <DnsLinks {linker} />
    {#if done}<Notice kind="success">{done}</Notice>{/if}
    {#if distrusted && !linker.vpn && !done}
      <Notice kind="warning">
        <p>{t('Visitors come through Cloudflare, but its addresses are not trusted yet. Without that, all visitors seem to have the same address.')}</p>
        {#if (app || panel) && session.can('config:write')}
          <Button variant="outline" class="mt-2" onclick={review}>{t('Trust these addresses')}</Button>
        {/if}
        {#if error}<p class="mt-2 text-danger">{error}</p>{/if}
      </Notice>
    {/if}
    {#if old}
      <div class="space-y-2 border-t pt-4">
        <p class="font-semibold">{t('Records that are not needed any more')}</p>
        <ul class="font-mono text-xs/5">
          {#each old.changes as one, index (index)}
            <li class="wrap-anywhere">{gone ? '✓' : '-'} {one.kind} {one.name} {one.before}</li>
          {/each}
        </ul>
        {#if error}<Notice kind="danger">{error}</Notice>{/if}
        {#if gone}
          <p role="status" class="text-success">{t('Removed.')}</p>
        {:else}
          <Button variant="outline" onclick={forget}>{t('Remove these records')}</Button>
        {/if}
      </div>
    {/if}
    <div class="flex justify-end gap-2">
      <Button variant="outline" onclick={onclose}>{t('Close')}</Button>
      {#if !linker.tried && linker.chosen.length}
        <Button disabled={linker.busy} onclick={() => linker.make()}>{t('Make the records')}</Button>
      {/if}
    </div>
  </div>
</Dialog>

{#if plan}
  <Review
    title={t('Trust these addresses')}
    {plan}
    {send}
    onclose={() => (plan = undefined)}
    ondone={(text) => {
      done = text;
    }}
  />
{/if}
