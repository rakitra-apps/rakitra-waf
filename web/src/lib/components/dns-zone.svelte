<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Settings of a whole domain: DNSSEC and CNAME flattening. -->
<script lang="ts">
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import CopyButton from '$lib/components/copy-button.svelte';
  import DnsReview, { type SendDns } from '$lib/components/dns-review.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Dialog from '$lib/components/ui/dialog.svelte';
  import Load from '$lib/components/ui/load.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import { Resource } from '$lib/resource.svelte';
  import { t } from '$lib/i18n';
  import { said } from '$lib/server-text';

  type Props = { zone: string; title: string; mayWrite: boolean; onclose: () => void };
  let { zone, title, mayWrite, onclose }: Props = $props();
  const params = $derived({ path: { zone } });
  const found = new Resource(() => ask(api.GET('/api/v1/dns/zones/{zone}', { params })));
  let error = $state('');
  let done = $state('');
  let review = $state.raw<{ plan: Schemas['DnsPlan']; send: SendDns }>();

  const states: Record<string, string> = {
    active: t('On'),
    pending: t('Waiting for the DS record'),
    disabled: t('Off'),
    'pending-disabled': t('Being turned off'),
    error: t('Failed'),
  };
  const isOn = (status: string) => status === 'active' || status === 'pending';

  async function open(change: Partial<Schemas['DnsZoneChange']>) {
    error = done = '';
    const send: SendDns = (step) =>
      ask(api.POST('/api/v1/dns/zones/{zone}', { params, body: { ...change, ...step } }));
    try {
      review = { plan: await send({ dry_run: true, accept_warnings: false }), send };
    } catch (problem) {
      error = message(problem);
    }
  }
</script>

<Dialog title={t('Settings of {zone}', { zone })} {onclose} drawer>
  <div class="space-y-5">
    {#if done}<Notice kind="success"><p class="wrap-anywhere">{done}</p></Notice>{/if}
    {#if error}<Notice kind="danger">{error}</Notice>{/if}
    <Load resource={found}>
      {#snippet children(detail)}
        <div>
          <h3 class="font-semibold">{t('Name servers')}</h3>
          <p class="font-mono text-xs/5 wrap-anywhere">{detail.zone.name_servers.join(', ') || t('Not known')}</p>
        </div>
        {#if detail.dnssec}
          {const dnssec = $derived(detail.dnssec)}
          <div class="mt-5 space-y-2">
            <div class="flex flex-wrap items-center gap-3">
              <div class="min-w-0 flex-1">
                <h3 class="font-semibold">DNSSEC: {states[dnssec.status] ?? dnssec.status}</h3>
                <p class="text-muted-foreground">
                  {t('Signs the answers, so that nobody can forge where your domain leads.')}
                </p>
              </div>
              {#if mayWrite}
                <Button variant="outline" onclick={() => open({ dnssec: !isOn(dnssec.status) })}>
                  {isOn(dnssec.status) ? t('Turn off') : t('Turn on')}
                </Button>
              {/if}
            </div>
            {#if dnssec.ds}
              <p>{t('Add this DS record at the company where you bought the domain:')}</p>
              <p class="rounded-control border bg-background p-3 font-mono text-xs/5 wrap-anywhere">{dnssec.ds}</p>
              <CopyButton text={dnssec.ds} label={t('Copy the DS record')} />
            {/if}
          </div>
        {:else if !detail.problems.length}
          <p class="mt-5 text-muted-foreground">
            {t('DNSSEC can only be changed at {name} itself.', { name: title })}
          </p>
        {/if}
        {#if detail.flatten_all != null}
          {const on = $derived(detail.flatten_all)}
          <div class="mt-5 flex flex-wrap items-center gap-3">
            <div class="min-w-0 flex-1">
              <h3 class="font-semibold">{t('Flatten every CNAME')}: {on ? t('On') : t('Off')}</h3>
              <p class="text-muted-foreground">
                {t('{name} answers with the IP instead of the other name.', { name: title })}
                {t('Only on paid plans')}
              </p>
            </div>
            {#if mayWrite}
              <Button variant="outline" onclick={() => open({ flatten_all: !on })}>
                {on ? t('Turn off') : t('Turn on')}
              </Button>
            {/if}
          </div>
        {/if}
        {#each detail.problems as problem (problem)}
          <Notice kind="warning" class="mt-5">{said(problem)}</Notice>
        {/each}
      {/snippet}
    </Load>
  </div>
</Dialog>

{#if review}
  <DnsReview
    title={t('Settings of {zone}', { zone })}
    {...review}
    onclose={() => (review = undefined)}
    ondone={async (text) => {
      done = text;
      await found.refresh();
    }}
  />
{/if}
