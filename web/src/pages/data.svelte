<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- W35 -->
<script lang="ts">
  import { api, ask } from '$lib/api/client';
  import DataForm from '$lib/components/data-form.svelte';
  import LiveForm from '$lib/components/live-form.svelte';
  import Load from '$lib/components/ui/load.svelte';
  import Title from '$lib/components/ui/title.svelte';
  import { Resource } from '$lib/resource.svelte';
  import { t } from '$lib/i18n';

  const live = new Resource(() => ask(api.GET('/api/v1/traffic/settings')));
  const data = new Resource(() => ask(api.GET('/api/v1/data')));
</script>

<Title text={t('Data and privacy')} about={t('What this server remembers about visitors, how long, and what it hides. Nothing is sent to the makers of Rakitra WAF.')} />
<Load resource={data}>
  {#snippet children(overview)}
    <DataForm {overview} refresh={data.refresh} />
  {/snippet}
</Load>
<div class="mt-4">
  <Load resource={live}>
    {#snippet children(settings)}<LiveForm {settings} refresh={live.refresh} />{/snippet}
  </Load>
</div>
