<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Only in the menu while an admin has turned it on. -->
<script lang="ts">
  import { untrack } from 'svelte';
  import Share2 from '@lucide/svelte/icons/share-2';
  import { Alarm } from '$lib/alarm.svelte';
  import { api, ask } from '$lib/api/client';
  import EventDetail from '$lib/components/event-detail.svelte';
  import RequestFeed from '$lib/components/request-feed.svelte';
  import ShareLinks from '$lib/components/share-links.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Title from '$lib/components/ui/title.svelte';
  import { Resource } from '$lib/resource.svelte';
  import { router } from '$lib/router.svelte';
  import { session } from '$lib/session.svelte';
  import { sound } from '$lib/sound.svelte';
  import { Watch } from '$lib/watch.svelte';
  import { t } from '$lib/i18n';

  const alarm = new Alarm();
  const watch = new Watch(
    (after) => ask(api.GET('/api/v1/traffic', { params: { query: { after } } })),
    (requests) => {
      sound.requests(requests);
      alarm.see(requests);
    },
  );
  const apps = new Resource(() => ask(api.GET('/api/v1/apps')));
  let opened = $state<string>();
  let sharing = $state(false);

  let visible = $state(!document.hidden);
  // Someone who wants an alarm also wants it while they look at something else.
  const listening = $derived(visible || alarm.standard.on);
  $effect(() => {
    if (!listening) return;
    untrack(() => watch.start());
    return () => watch.stop();
  });
</script>

<svelte:document onvisibilitychange={() => (visible = !document.hidden)} />

{#if watch.enabled}
  <RequestFeed {watch} {alarm} onevent={(id) => (opened = id)}>
    {#snippet action()}
      {#if session.can('traffic:share')}
        <Button variant="outline" onclick={() => (sharing = true)}>
          <Share2 class="size-4" aria-hidden="true" />
          {t('Share')}
        </Button>
      {/if}
    {/snippet}
  </RequestFeed>
{:else}
  <Title text={t('Live traffic')} />
  {#if watch.enabled === false}
    <Notice kind="info">
      <p>{t('Live traffic is turned off.')}</p>
      {#if session.can('config:write')}
        <a href="/settings/data" class="link" onclick={router.follow}>{t('Open the settings')}</a>
      {/if}
    </Notice>
  {:else if watch.error}
    <Notice kind="danger">{watch.error}</Notice>
  {:else}
    <p role="status" class="text-muted-foreground">{t('Loading…')}</p>
  {/if}
{/if}

{#if opened}<EventDetail id={opened} onclose={() => (opened = undefined)} />{/if}
{#if sharing}<ShareLinks apps={apps.data ?? []} onclose={() => (sharing = false)} />{/if}
