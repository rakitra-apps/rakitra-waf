<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- The logo of a DNS provider. The files are part of the panel, which loads nothing from elsewhere. -->
<script lang="ts">
  import Globe from '@lucide/svelte/icons/globe';

  let { kind = '' }: { kind?: string } = $props();
  const logos = import.meta.glob<string>('../dns-logos/*.svg', {
    eager: true,
    query: '?url',
    import: 'default',
  });
  const logo = $derived(logos[`../dns-logos/${kind}.svg`]);
</script>

<!-- White in both themes, because some logos cannot be seen on a dark background. -->
<span class="grid size-11 shrink-0 place-items-center rounded-control border bg-white text-slate-600">
  {#if logo}
    <img src={logo} alt="" class="size-7 object-contain" />
  {:else}
    <Globe class="size-6" aria-hidden="true" />
  {/if}
</span>
