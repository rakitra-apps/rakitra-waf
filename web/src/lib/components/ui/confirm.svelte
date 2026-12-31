<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import { message } from '$lib/api/client';
  import Button from '$lib/components/ui/button.svelte';
  import Dialog from '$lib/components/ui/dialog.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import { t } from '$lib/i18n';

  type Props = {
    title: string;
    action: string;
    /** Name that has to be typed first, for changes that are hard to undo. */
    name?: string;
    /** Something else has to happen first. */
    disabled?: boolean;
    onclose: () => void;
    onconfirm: () => Promise<void>;
    children: Snippet;
  };
  let { title, action, name, disabled = false, onclose, onconfirm, children }: Props = $props();
  let typed = $state('');
  let busy = $state(false);
  let error = $state('');

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    busy = true;
    error = '';
    try {
      await onconfirm();
      onclose();
    } catch (problem) {
      error = message(problem);
    } finally {
      busy = false;
    }
  }
</script>

<Dialog {title} {onclose}>
  <form onsubmit={submit} class="space-y-4">
    {@render children()}
    {#if name}
      <Field label={t('Type "{name}" to continue', { name })} bind:value={typed} autocomplete="off" />
    {/if}
    {#if error}<Notice kind="danger">{error}</Notice>{/if}
    <div class="flex justify-end gap-2">
      <Button variant="outline" onclick={onclose}>{t('Cancel')}</Button>
      <Button type="submit" disabled={busy || disabled || (name !== undefined && typed.trim() !== name)}>
        {action}
      </Button>
    </div>
  </form>
</Dialog>
