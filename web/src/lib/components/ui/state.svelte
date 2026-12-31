<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- How something is, in a word or two. The dot only repeats the color. -->
<script lang="ts">
  import { cn } from '$lib/utils';

  let { kind, text }: { kind: 'success' | 'warning' | 'danger' | 'muted'; text: string } = $props();
  const colors = {
    success: 'text-success',
    warning: 'text-warning',
    danger: 'text-danger',
    muted: 'text-muted-foreground',
  };
</script>

<span class={cn('inline-flex items-center gap-1.5 font-semibold', colors[kind])}>
  <span class="size-2 shrink-0 rounded-full bg-current" aria-hidden="true"></span>{text}
</span>
