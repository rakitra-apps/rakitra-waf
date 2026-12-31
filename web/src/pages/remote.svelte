<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { api, ask } from '$lib/api/client';
  import RemoteForm from '$lib/components/remote-form.svelte';
  import VpnForm from '$lib/components/vpn-form.svelte';
  import Load from '$lib/components/ui/load.svelte';
  import Title from '$lib/components/ui/title.svelte';
  import { Resource } from '$lib/resource.svelte';
  import { t } from '$lib/i18n';

  const found = new Resource(async () => {
    const [remote, options, vpn] = await Promise.all([
      ask(api.GET('/api/v1/remote-access')),
      ask(api.GET('/api/v1/app-options')),
      ask(api.GET('/api/v1/remote-access/vpn')),
    ]);
    return { remote, options, vpn };
  });
</script>

<Title
  text={t('Remote access')}
  about={t('Open this panel, the command line, and the TUI from other computers. Without this, only the server itself can.')}
/>
<Load resource={found}>
  {#snippet children({ remote, options, vpn })}
    <div class="space-y-4">
      <RemoteForm {remote} {options} refresh={found.refresh} />
      <VpnForm {vpn} refresh={found.refresh} />
    </div>
  {/snippet}
</Load>
