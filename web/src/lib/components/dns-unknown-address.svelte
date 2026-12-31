<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Without its addresses, this server cannot make records that lead to itself. -->
<script lang="ts">
  import LinkButton from '$lib/components/ui/link-button.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import { t } from '$lib/i18n';
</script>

<Notice kind="warning" class="mb-4">
  <div class="flex flex-wrap items-center gap-x-4 gap-y-2">
    <p class="min-w-0 flex-1 basis-60">
      <strong>{t('One step left: the address of this server.')}</strong>
      {t('Without it, records for your applications cannot be made automatically.')}
    </p>
    <LinkButton href="/dns/addresses">{t('Set the address')}</LinkButton>
  </div>
</Notice>
