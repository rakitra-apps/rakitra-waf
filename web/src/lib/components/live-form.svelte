<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { untrack } from 'svelte';
  import Radio from '@lucide/svelte/icons/radio';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import Review, { type Send } from '$lib/components/review.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Count from '$lib/components/ui/count.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Section from '$lib/components/ui/section.svelte';
  import Switch from '$lib/components/ui/switch.svelte';
  import { session } from '$lib/session.svelte';
  import { t } from '$lib/i18n';

  type Props = { settings: Schemas['LiveSettings']; refresh: () => Promise<void> };
  let { settings, refresh }: Props = $props();
  const start = untrack(() => settings);
  let enabled = $state(start.enabled);
  let sharing = $state(start.sharing);
  let links = $state(start.max_links);
  let plan = $state.raw<Schemas['Plan']>();
  let error = $state('');
  let done = $state('');

  const send: Send = (step) => {
    const settings = { enabled, sharing: enabled && sharing, max_links: Number(links) };
    return ask(api.POST('/api/v1/traffic/settings', { body: { settings, ...step } }));
  };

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
    // The menu changes with it.
    await session.load();
  }
</script>

<form onsubmit={save} class="space-y-4">
  {#if done}<Notice kind="success">{done}</Notice>{/if}
  <Section
    icon={Radio}
    title={t('Live traffic')}
    about={t('Adds a page to the menu that shows each request while it happens, with the IP address of the visitor. The last requests are only kept in memory, and are gone when you turn this off.')}
  >
    {#snippet action()}<Switch label={t('Live traffic')} bare bind:checked={enabled} />{/snippet}
    {#if enabled}
      <Switch
        label={t('Allow links for people without an account')}
        hint={t('Only admins can make a link. Each needs a code from their authenticator app, works on one device, and ends after 7 days at most.')}
        bind:checked={sharing}
      />
      {#if sharing}
        <Count
          label={t('Links at the same time')}
          unit={t('links')}
          max={50}
          hint={t('Expired links count too, until you withdraw them.')}
          bind:value={links}
        />
      {/if}
    {/if}
  </Section>
  {#if error}<Notice kind="danger"><p class="whitespace-pre-wrap">{error}</p></Notice>{/if}
  <div class="flex justify-end"><Button type="submit">{t('Review and save')}</Button></div>
</form>

{#if plan}
  <Review title={t('Live traffic')} {plan} {send} onclose={() => (plan = undefined)} ondone={saved} />
{/if}
