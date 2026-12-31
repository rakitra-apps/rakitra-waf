<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Opens and closes the panel inside of a VPN, without TLS. -->
<script lang="ts">
  import { untrack } from 'svelte';
  import Network from '@lucide/svelte/icons/network';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import Review, { type Send } from '$lib/components/review.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Section from '$lib/components/ui/section.svelte';
  import Switch from '$lib/components/ui/switch.svelte';
  import { t } from '$lib/i18n';

  type Props = { vpn: Schemas['VpnAccess']; refresh: () => Promise<void> };
  let { vpn, refresh }: Props = $props();
  const likely = $derived(vpn.interfaces.filter((one) => !one.outgoing));
  let enabled = $state(untrack(() => Boolean(vpn.open)));
  let address = $state(untrack(() => vpn.open?.address ?? likely[0]?.address ?? ''));
  let allow = $state(untrack(() => vpn.open?.allow.join(', ') ?? ''));
  let plan = $state.raw<Schemas['Plan']>();
  let error = $state('');
  let done = $state('');

  const send: Send = (step) =>
    ask(
      api.POST('/api/v1/remote-access/vpn', {
        body: {
          enabled,
          address: enabled ? address : '',
          allow: enabled ? allow.split(/[\s,]+/).filter(Boolean) : [],
          ...step,
        },
      }),
    );

  async function save(event: SubmitEvent) {
    event.preventDefault();
    error = done = '';
    try {
      plan = await send({ dry_run: true, accept_loosening: false });
    } catch (problem) {
      error = message(problem);
    }
  }

  async function saved(text: string) {
    done = text;
    await refresh();
  }
</script>

<form onsubmit={save}>
  <Section
    icon={Network}
    title={t('Open in the VPN')}
    about={t('By IP, without a domain or a certificate. The VPN encrypts the connection, so it never opens outside of it.')}
  >
    {#snippet action()}
      <Switch label={t('Open in the VPN')} bare bind:checked={enabled} />
    {/snippet}
    {#if done}<Notice kind="success">{done}</Notice>{/if}
    {#if vpn.open?.error}
      <Notice kind="warning">
        {t('Waiting for {address}. Is the VPN on this server turned on? {reason}', { address: vpn.open.address, reason: vpn.open.error })}
      </Notice>
    {:else if vpn.open}
      <p>{t('Open at {address}', { address: vpn.open.url })}</p>
    {/if}
    {#if enabled}
      <Field
        label={t('Address of this server in the VPN')}
        hint={likely.length
          ? t('Found on this server: {list}. Choose the one of the VPN, not of an ordinary network.', {
              list: likely.map((one) => `${one.address} (${one.name})`).join(', '),
            })
          : t('For example 10.8.0.1. No VPN address was found on this server.')}
        required
        bind:value={address}
      />
      <Field
        label={t('Devices in the VPN that may connect')}
        hint={t('Single devices such as 10.8.0.2, or the whole VPN such as 10.8.0.0/24.')}
        required
        bind:value={allow}
      />
    {/if}
    {#if error}<Notice kind="danger"><p class="whitespace-pre-wrap">{error}</p></Notice>{/if}
    <div class="flex justify-end"><Button type="submit">{t('Review and save')}</Button></div>
  </Section>
</form>

{#if plan}
  <Review
    title={t('Open in the VPN')}
    {plan}
    {send}
    consent={{
      title: t('More people can reach this panel:'),
      accept: t('I want this'),
    }}
    onclose={() => (plan = undefined)}
    ondone={saved}
  />
{/if}
