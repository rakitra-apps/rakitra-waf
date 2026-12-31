<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- What to say, and what to do, when there is nothing to show yet. -->
<script lang="ts">
  import type { Component, Snippet } from 'svelte';

  type Props = {
    icon: Component<{ class?: string }>;
    title: string;
    about?: string;
    /** What to do about it. */
    children?: Snippet;
  };
  let { icon: Icon, title, about, children }: Props = $props();
</script>

<div class="flex flex-col items-center px-5 py-12 text-center">
  <span class="mb-4 grid size-12 place-items-center rounded-card bg-brand/10 text-brand">
    <Icon class="size-6" />
  </span>
  <h2 class="text-base/6 font-semibold">{title}</h2>
  {#if about}<p class="mt-1 max-w-prose text-muted-foreground">{about}</p>{/if}
  {#if children}<div class="mt-5 flex flex-wrap justify-center gap-2">{@render children()}</div>{/if}
</div>
