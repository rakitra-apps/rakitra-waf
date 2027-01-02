<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- For someone with a link, who has no account. The secret is behind the # of the address, which
     browsers do not send, so that it is in no log. -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Alarm } from '$lib/alarm.svelte';
  import { api, ask, message, Refused, type Schemas } from '$lib/api/client';
  import Brand from '$lib/components/brand.svelte';
  import LanguageChoice from '$lib/components/language-choice.svelte';
  import RequestFeed from '$lib/components/request-feed.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import { formatAway } from '$lib/format';
  import { sound } from '$lib/sound.svelte';
  import { Watch } from '$lib/watch.svelte';
  import { t } from '$lib/i18n';

  const token = location.hash.slice(1);
  let shared = $state.raw<Omit<Schemas['SharedTraffic'], 'traffic'>>();
  let gone = $state('');
  let error = $state('');
  let code = $state('');
  let busy = $state(false);

  const alarm = new Alarm();
  const watch = new Watch(
    async (after) => {
      try {
        const body = { token, after };
        const { traffic, ...rest } = await ask(api.POST('/api/v1/share/traffic', { body }));
        shared = rest;
        return traffic ?? undefined;
      } catch (problem) {
        // It does not come back, unlike a server that starts again.
        if (!(problem instanceof Refused) || problem.status !== 404) throw problem;
        gone = message(problem);
        return undefined;
      }
    },
    (requests) => {
      sound.requests(requests);
      alarm.see(requests);
    },
  );

  onMount(() => {
    // Another link in the same tab does not load the page again.
    const reload = () => location.reload();
    const back = () => {
      if (!document.hidden) watch.start();
      else if (!alarm.standard.on) watch.stop();
    };
    addEventListener('hashchange', reload);
    document.addEventListener('visibilitychange', back);
    watch.start();
    return () => {
      removeEventListener('hashchange', reload);
      document.removeEventListener('visibilitychange', back);
      watch.stop();
    };
  });

  async function send(request: () => Promise<unknown>) {
    busy = true;
    error = '';
    try {
      await request();
      watch.start();
    } catch (problem) {
      error = message(problem);
    } finally {
      busy = false;
      code = '';
    }
  }
  const claim = () => send(() => ask(api.POST('/api/v1/share/claim', { body: { token } })));
  function renew(event: SubmitEvent) {
    event.preventDefault();
    void send(() => ask(api.POST('/api/v1/share/renew', { body: { token, code } })));
  }
</script>

<svelte:head>
  <title>{t('Live traffic')} · Rakitra WAF</title>
  <meta name="robots" content="noindex" />
</svelte:head>

<div class="mx-auto flex min-h-dvh max-w-6xl flex-col gap-6 p-4 sm:p-6">
  <header class="flex flex-wrap items-center justify-between gap-4">
    <Brand />
    {#if shared?.state === 'active' && shared.expires && !gone}
      <p class="text-muted-foreground">
        {t('Stops working {expires}', { expires: formatAway(shared.expires) })}
      </p>
    {/if}
  </header>
  <main class="flex-1">
    {#if gone}
      {@render card(t('This link does not work'), t('It was withdrawn, or it is not complete. Ask the person who sent it for a new one.'))}
    {:else if shared?.state === 'new'}
      <Card class="mx-auto max-w-lg space-y-4">
        <h1 class="text-section-title font-semibold">{t('Watch the live traffic')}</h1>
        <p>
          {t('This link works on one device only. After you continue, it can only be used in this browser.')}
        </p>
        {#if error}<Notice kind="danger">{error}</Notice>{/if}
        <Button onclick={claim} disabled={busy}>{t('Use it on this device')}</Button>
      </Card>
    {:else if shared?.state === 'other'}
      {@render card(t('This link is used on another device'), t('Ask the person who sent it to release that device, or to send you a link of your own.'))}
    {:else if shared?.state === 'expired'}
      <Card class="mx-auto max-w-lg">
        <form onsubmit={renew} class="space-y-4">
          <h1 class="text-section-title font-semibold">{t('This link has expired')}</h1>
          <p>
            {t('The admin who made it can renew it with a code from their authenticator app. It then works as long as before.')}
          </p>
          <Field
            label={t('6-digit code')}
            inputmode="numeric"
            autocomplete="one-time-code"
            required
            bind:value={code}
          />
          {#if error}<Notice kind="danger">{error}</Notice>{/if}
          <Button type="submit" disabled={busy}>{t('Renew')}</Button>
        </form>
      </Card>
    {:else if shared}
      <RequestFeed {watch} {alarm} />
    {:else if watch.error}
      <Notice kind="danger">{watch.error}</Notice>
    {:else}
      <p role="status" class="text-muted-foreground">{t('Loading…')}</p>
    {/if}
  </main>
  <footer class="text-muted-foreground"><LanguageChoice /></footer>
</div>

{#snippet card(title: string, text: string)}
  <Card class="mx-auto max-w-lg space-y-2">
    <h1 class="text-section-title font-semibold">{title}</h1>
    <p>{text}</p>
  </Card>
{/snippet}
