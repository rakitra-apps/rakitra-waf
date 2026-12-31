<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- One DNS record, new or present. Its fields depend on its type. -->
<script lang="ts">
  import { untrack } from 'svelte';
  import { message, type Schemas } from '$lib/api/client';
  import Button from '$lib/components/ui/button.svelte';
  import Dialog from '$lib/components/ui/dialog.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Switch from '$lib/components/ui/switch.svelte';
  import Tags from '$lib/components/ui/tags.svelte';
  import { formatTtl, recordKinds, ttlChoices } from '$lib/dns';
  import { t } from '$lib/i18n';
  import { said } from '$lib/server-text';

  type Record_ = Schemas['DnsRecord'];
  type Props = {
    zone: string;
    provider: Schemas['DnsProviderKind'];
    /** Absent for a new one. */
    record?: Record_;
    /** Shows the preview. */
    onsubmit: (record: Record_) => Promise<void>;
    onclose: () => void;
  };
  let { zone, provider, record, onsubmit, onclose }: Props = $props();
  const types = $derived(provider.types);
  const old = untrack(() => record);
  let kind = $state(old?.kind ?? 'A');
  let name = $state(old?.name ?? '');
  let content = $state(old?.content ?? '');
  let data = $state<Record<string, string>>(
    Object.fromEntries(Object.entries(old?.data ?? {}).map(([key, value]) => [key, String(value)])),
  );
  let priority = $state(String(old?.priority ?? 10));
  let proxied = $state(old?.proxied ?? true);
  let ttl = $state(untrack(() => old?.ttl ?? provider.ttl.usual));
  let comment = $state(old?.comment ?? '');
  let tags = $state([...(old?.tags ?? [])]);
  let flatten = $state(old?.flatten ?? false);
  let ip = $state(old?.ipv4_only ? '4' : old?.ipv6_only ? '6' : '');
  let busy = $state(false);
  let error = $state('');
  const type = $derived(types.find((one) => one.name === kind));
  const throughProxy = $derived(Boolean(type?.proxiable) && proxied);

  const known = $derived(recordKinds[kind]);
  const ttls = $derived(ttlChoices(provider.ttl, ttl));
  async function submit(event: SubmitEvent) {
    event.preventDefault();
    busy = true;
    error = '';
    const fields = type?.fields ?? [];
    try {
      await onsubmit({
        ...old,
        kind,
        name,
        content: fields.length ? '' : content,
        data: fields.length
          ? Object.fromEntries(fields.map((field) => [field.name, String(data[field.name] ?? '')]))
          : null,
        priority: type?.priority ? Number(priority) : null,
        ttl: throughProxy ? 1 : ttl,
        proxied: throughProxy,
        comment,
        tags: $state.snapshot(tags),
        flatten: kind === 'CNAME' && flatten,
        ipv4_only: throughProxy && ip === '4',
        ipv6_only: throughProxy && ip === '6',
      });
    } catch (problem) {
      error = message(problem);
    } finally {
      busy = false;
    }
  }
</script>

<Dialog title={old ? t('Change the record') : t('Add a record')} {onclose} drawer>
  <form class="space-y-4" onsubmit={submit}>
    <Field label={t('Type')} hint={known?.about}>
      {#snippet control(id)}
        <select {id} class="field" bind:value={kind}>
          {#each types as one (one.name)}<option value={one.name}>{one.name}</option>{/each}
        </select>
      {/snippet}
    </Field>
    <Field
      label={said(provider.name_label)}
      hint={t('For example shop, or @ for {zone} itself.', { zone })}
      required
      autocapitalize="off"
      spellcheck="false"
      bind:value={name}
    />
    {#each type?.fields ?? [] as field (field.name)}
      <Field
        label={field.name}
        hint={field.number ? t('A number from {min} to {max}', { min: field.min, max: field.max }) : undefined}
      >
        {#snippet control(id)}
          {#if field.choices.length}
            <select {id} class="field" required bind:value={data[field.name]}>
              {#each field.choices as choice (choice)}<option value={choice}>{choice}</option>{/each}
            </select>
          {:else}
            <input
              {id}
              class="field"
              inputmode={field.number ? 'decimal' : undefined}
              required={field.number}
              spellcheck="false"
              bind:value={data[field.name]}
            />
          {/if}
        {/snippet}
      </Field>
    {:else}
      <Field label={said(provider.value_label)} hint={known?.value} required spellcheck="false" placeholder={known?.example} bind:value={content} />
    {/each}
    {#if type?.priority}
      <Field
        label={t('Priority')}
        hint={t('The lowest number comes first.')}
        type="number"
        min="0"
        max={type.priority_max}
        required
        bind:value={priority}
      />
    {/if}
    {#if type?.proxiable}
      <Switch
        label={t('Through the proxy (Proxied)')}
        hint={t('Visitors go through {name}, which hides the address of the server. Off means DNS only.', { name: provider.title })}
        bind:checked={proxied}
      />
    {/if}
    {#if throughProxy}
      <Field label={t('The proxy answers with')}>
        {#snippet control(id)}
          <select {id} class="field" bind:value={ip}>
            <option value="">{t('IPv4 and IPv6')}</option>
            <option value="4">{t('Only IPv4')}</option>
            <option value="6">{t('Only IPv6')}</option>
          </select>
        {/snippet}
      </Field>
    {:else}
      <Field
        label="TTL"
        hint={[
          t('How long others may remember it.'),
          provider.sets ? t('It counts for all records of this name and type.') : '',
        ].join(' ')}
      >
        {#snippet control(id)}
          <select {id} class="field" bind:value={ttl}>
            {#each ttls as seconds (seconds)}<option value={seconds}>{formatTtl(seconds, 'long')}</option>{/each}
          </select>
        {/snippet}
      </Field>
    {/if}
    {#if provider.comment_label}
      <Field label={said(provider.comment_label)} hint={t('Only for you and your team.')} bind:value={comment} />
    {/if}
    {#if provider.tags || provider.flatten}
    <details>
      <summary class="cursor-pointer font-semibold">{t('Only on paid plans')}</summary>
      <div class="mt-3 space-y-4">
        <Tags label={t('Tags')} placeholder="team:web" bind:value={tags} />
        {#if kind === 'CNAME'}
          <Switch
            label={t('Flatten this CNAME')}
            hint={t('{name} answers with the IP instead of the other name.', { name: provider.title })}
            bind:checked={flatten}
          />
        {/if}
      </div>
    </details>
    {/if}
    {#if error}<Notice kind="danger">{error}</Notice>{/if}
    <div class="flex justify-end gap-2">
      <Button variant="outline" onclick={onclose}>{t('Cancel')}</Button>
      <Button type="submit" disabled={busy}>{t('Review and save')}</Button>
    </div>
  </form>
</Dialog>
