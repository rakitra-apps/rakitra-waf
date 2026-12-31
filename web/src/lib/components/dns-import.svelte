<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { message, type Schemas } from '$lib/api/client';
  import Button from '$lib/components/ui/button.svelte';
  import Dialog from '$lib/components/ui/dialog.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Switch from '$lib/components/ui/switch.svelte';
  import { t } from '$lib/i18n';

  type Props = {
    /** Whether the provider has one. */
    proxy: boolean;
    onsubmit: (file: Pick<Schemas['DnsImport'], 'file' | 'proxied'>) => Promise<void>;
    onclose: () => void;
  };
  let { proxy, onsubmit, onclose }: Props = $props();
  let files = $state<FileList>();
  let proxied = $state(false);
  let busy = $state(false);
  let error = $state('');

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    const file = files?.[0];
    if (!file) return;
    busy = true;
    error = '';
    try {
      await onsubmit({ file: await file.text(), proxied });
    } catch (problem) {
      error = message(problem);
    } finally {
      busy = false;
    }
  }
</script>

<Dialog title={t('Import records')} {onclose}>
  <form class="space-y-4" onsubmit={submit}>
    <Field label={t('Zone file')} hint={t('In the BIND format, at most 256 KB. Most providers can export it.')}>
      {#snippet control(id)}
        <input {id} type="file" class="field py-1.5" accept=".txt,.zone,.db,text/plain" required bind:files />
      {/snippet}
    </Field>
    {#if proxy}
      <Switch
        label={t('Through the proxy (Proxied)')}
        hint={t('For A, AAAA, and CNAME records.')}
        bind:checked={proxied}
      />
    {/if}
    {#if error}<Notice kind="danger">{error}</Notice>{/if}
    <div class="flex justify-end gap-2">
      <Button variant="outline" onclick={onclose}>{t('Cancel')}</Button>
      <Button type="submit" disabled={busy}>{t('Review')}</Button>
    </div>
  </form>
</Dialog>
