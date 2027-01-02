<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import Brand from '$lib/components/brand.svelte';
  import { t } from '$lib/i18n';
  import { layout } from '$lib/layout.svelte';
  import { findPage, navigation } from '$lib/navigation';
  import { router } from '$lib/router.svelte';
  import { session } from '$lib/session.svelte';
  import { cn } from '$lib/utils';

  type Props = {
    onnavigate?: () => void;
    /** Only the icons. */
    narrow?: boolean;
  };
  let { onnavigate, narrow = false }: Props = $props();
  /** Someone may not be able to open the first page of a menu, or any of them. */
  const sections = $derived(
    navigation.flatMap((section) => {
      if (section.optional && !session.me?.[section.optional]) return [];
      const first = section.pages.find((page) => !page.scope || session.can(page.scope));
      return first ? [{ section, path: first.path }] : [];
    }),
  );
  const current = $derived(findPage(router.path).section);
</script>

<div class="flex h-full flex-col">
  {#if narrow}
    <img src="/favicon-32.png" alt="Rakitra WAF" width="32" height="32" class="mx-auto my-4 size-8" />
  {:else}
    <Brand class="px-3 py-4" />
  {/if}
  <nav aria-label={t('Main menu')} class="min-h-0 flex-1 overflow-y-auto">
    <ul class="space-y-1">
      {#each sections as { section, path } (section.label)}
        <li>
          <a
            href={path}
            aria-current={current === section ? 'page' : undefined}
            title={narrow ? section.label : undefined}
            onclick={(event) => {
              router.follow(event);
              onnavigate?.();
            }}
            class={cn(
              'flex min-h-10 items-center gap-3 rounded-control px-3 hover:bg-border/50',
              narrow && 'justify-center px-0',
              current === section && 'bg-background font-semibold text-brand',
            )}
          >
            <section.icon size={18} class="shrink-0" aria-hidden="true" />
            <span class={narrow ? 'sr-only' : 'truncate'}>{section.label}</span>
          </a>
        </li>
      {/each}
    </ul>
  </nav>
  {#if layout.version}
    <p
      class={cn(
        'shrink-0 py-3 text-xs/5 text-muted-foreground',
        narrow ? 'text-center text-[10px]/3 wrap-anywhere' : 'px-3',
      )}
    >
      {#if narrow}
        <span class="sr-only">{t('Version {version}', { version: layout.version })}</span>
        <span aria-hidden="true">{layout.version}</span>
      {:else}
        {t('Version {version}', { version: layout.version })}
      {/if}
    </p>
  {/if}
</div>
