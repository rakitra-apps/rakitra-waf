<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Stays until someone closes it, also when sounds are off. -->
<script lang="ts">
  import Siren from '@lucide/svelte/icons/siren';
  import type { Alarm } from '$lib/alarm.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import { formatClock, formatNumber } from '$lib/format';
  import { n, t } from '$lib/i18n';
  import { kindOf } from '$lib/live-traffic';

  type Props = { alarm: Alarm; onview: (number: number) => void };
  let { alarm, onview }: Props = $props();

  const reasons = {
    passed: t('It was not blocked, so it reached your application.'),
    score: t('The request looks very much like an attack.'),
    many: t('There were many attacks within a minute.'),
  };
</script>

<!-- The region is always there, because a screen reader only reads what changes in it. -->
<div role="alert">
  {#if alarm.warning}
    {const { request, reason, count } = $derived(alarm.warning)}
    <div class="flex flex-wrap items-start gap-x-4 gap-y-3 rounded-card border-2 border-danger bg-danger/10 p-4">
      <Siren class="size-6 shrink-0 text-danger" aria-hidden="true" />
      <div class="min-w-0 flex-1 basis-60">
        <p class="font-semibold text-danger">
          {t('Dangerous attack: {kind}', { kind: kindOf(request) })}
        </p>
        <p class="wrap-anywhere">
          {[request.app, request.client, formatClock(request.time)].filter(Boolean).join(' · ')}
        </p>
        <p class="text-muted-foreground">
          {reasons[reason]}
          {#if count > 1}
            {n(count, '1 since this warning appeared.', '{count} since this warning appeared.', { count: formatNumber(count) })}
          {/if}
        </p>
      </div>
      <div class="flex gap-2">
        <Button variant="outline" onclick={() => onview(request.number)}>{t('View')}</Button>
        <Button onclick={alarm.close}>{t('Close')}</Button>
      </div>
    </div>
  {/if}
</div>
