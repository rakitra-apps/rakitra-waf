<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Leads to another page of the panel, and looks like a button. -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import { router } from '$lib/router.svelte';
  import { cn } from '$lib/utils';

  type Props = { href: string; variant?: 'primary' | 'outline'; children: Snippet };
  let { href, variant = 'outline', children }: Props = $props();
</script>

<a
  {href}
  onclick={router.follow}
  class={cn(
    'inline-flex min-h-10 shrink-0 items-center justify-center gap-2 rounded-control px-4 font-semibold whitespace-nowrap',
    variant === 'primary'
      ? 'bg-primary text-primary-foreground hover:bg-primary/90'
      : 'border bg-card hover:bg-background',
  )}>{@render children()}</a
>
