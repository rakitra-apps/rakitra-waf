<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import Shell from '$lib/components/shell.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import { router } from '$lib/router.svelte';
  import { session } from '$lib/session.svelte';
  import { t } from '$lib/i18n';

  // Someone with a link has no account.
  const shared = router.path === '/live';
  onMount(() => {
    if (!shared) void session.load();
  });
  // Invitations also lead to /setup, when there already are other accounts.
  const settingUp = $derived(session.state === 'setup' || router.path === '/setup');
</script>

{#if shared}
  {#await import('./pages/live.svelte')}
    <p role="status" class="p-8 text-muted-foreground">{t('Loading…')}</p>
  {:then { default: Page }}
    <Page />
  {:catch}
    <p role="alert" class="p-8">{t('The page failed to load. Reload your browser.')}</p>
  {/await}
{:else if session.state === 'loading'}
  <p role="status" class="p-8 text-muted-foreground">{t('Loading…')}</p>
{:else if session.state === 'failed'}
  <main class="mx-auto max-w-md space-y-4 p-8">
    <h1 class="text-section-title font-semibold">{t('The panel could not be opened')}</h1>
    <p role="alert">{session.error}</p>
    <Button variant="outline" onclick={session.load}>{t('Try again')}</Button>
  </main>
{:else if session.state === 'ready' && !settingUp}
  <Shell />
{:else}
  {#await settingUp ? import('./pages/setup.svelte') : import('./pages/login.svelte')}
    <p role="status" class="p-8 text-muted-foreground">{t('Loading…')}</p>
  {:then { default: Page }}
    <Page />
  {:catch}
    <p role="alert" class="p-8">{t('The page failed to load. Reload your browser.')}</p>
  {/await}
{/if}
