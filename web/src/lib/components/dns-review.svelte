<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Shows what a change does at the DNS provider, before anything changes there. -->
<script module lang="ts">
  import type { Schemas } from '$lib/api/client';

  export type SendDns = (step: {
    dry_run: boolean;
    accept_warnings: boolean;
  }) => Promise<Schemas['DnsPlan']>;
</script>

<script lang="ts">
  import Confirm from '$lib/components/ui/confirm.svelte';
  import Check from '$lib/components/ui/check.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import { t } from '$lib/i18n';
  import { said } from '$lib/server-text';

  type Props = {
    title: string;
    /** The answer of `send` with `dry_run`. */
    plan: Schemas['DnsPlan'];
    send: SendDns;
    onclose: () => void;
    ondone: (text: string) => void | Promise<void>;
  };
  let { title, plan, send, onclose, ondone }: Props = $props();
  let accepted = $state(false);
  const needs = $derived(plan.warnings.length > 0);

  async function confirm() {
    const done = await send({ dry_run: false, accept_warnings: accepted });
    await ondone(done.note ? said(done.note) : t('Your DNS provider has the change.'));
  }
</script>

<Confirm {title} action={t('Apply')} disabled={!plan.changes.length || (needs && !accepted)} {onclose} onconfirm={confirm}>
  {#if plan.changes.length}
    <p class="text-muted-foreground">
      {t('This happens at your DNS provider at once. Going back to an earlier configuration does not undo it.')}
    </p>
    <ul class="max-h-72 space-y-2 overflow-y-auto rounded-control border bg-background p-3">
      {#each plan.changes as change, index (index)}
        <li class="font-mono text-xs/5 wrap-anywhere">
          <strong>{change.kind} {change.name}</strong>
          {#if change.before != null}<p class="text-danger">- {change.before}</p>{/if}
          {#if change.after != null}<p class="text-success">+ {change.after}</p>{/if}
        </li>
      {/each}
    </ul>
  {:else}
    <p>{plan.note ? said(plan.note) : t('Nothing changes.')}</p>
  {/if}
  {#if needs}
    <Notice kind="warning">
      <ul class="list-disc pl-5">
        {#each plan.warnings as line (line)}<li>{said(line)}</li>{/each}
      </ul>
      <div class="mt-2"><Check label={t('I want this')} bind:checked={accepted} /></div>
    </Notice>
  {/if}
</Confirm>
