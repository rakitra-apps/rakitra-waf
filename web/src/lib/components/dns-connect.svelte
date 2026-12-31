<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Connects an account at a DNS provider, or gives a connected one new credentials. Every provider
     wants something else, so the form is made from what the server knows about it. -->
<script lang="ts">
  import { untrack } from 'svelte';
  import ExternalLink from '@lucide/svelte/icons/external-link';
  import Lock from '@lucide/svelte/icons/lock';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import DnsLogo from '$lib/components/dns-logo.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import { t } from '$lib/i18n';
  import { said } from '$lib/server-text';

  type Props = {
    kind: Schemas['DnsProviderKind'];
    /** Names of the accounts that are connected. */
    taken: string[];
    /** The account that gets new credentials. */
    replace?: string;
    /** Shows what is about to change. */
    onsubmit: (provider: Schemas['DnsProviderChange']) => Promise<void>;
    oncancel?: () => void;
  };
  let { kind, taken, replace, onsubmit, oncancel }: Props = $props();
  const free = () => {
    let name = kind.kind;
    for (let number = 2; taken.includes(name); number++) name = `${kind.kind}-${number}`;
    return name;
  };
  let name = $state(untrack(() => replace ?? free()));
  let credentials = $state<Record<string, string>>(
    untrack(() =>
      Object.fromEntries(kind.credentials.map((one) => [one.name, one.choices[0]?.value ?? ''])),
    ),
  );
  let busy = $state(false);
  let error = $state('');
  let works = $state('');
  /** Some have another page for each region. */
  const link = $derived(
    kind.credentials
      .flatMap((one) => one.choices.filter(({ value }) => value === credentials[one.name]))
      .find((choice) => choice.link)?.link ?? kind.link,
  );

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    const wanted = name.trim();
    error = works = '';
    if (!replace && taken.includes(wanted)) {
      error = t('This name is used already. Choose another one, or replace the credentials of that account.');
      return;
    }
    busy = true;
    const given = $state.snapshot(credentials);
    try {
      // What does not work is not worth saving.
      const answer = await ask(
        api.POST('/api/v1/dns/test', { body: { provider: wanted, kind: kind.kind, credentials: given } }),
      );
      works = said(answer.message);
      await onsubmit({ name: wanted, kind: kind.kind, credentials: given });
    } catch (problem) {
      error = message(problem);
    } finally {
      busy = false;
    }
  }
</script>

<Card>
  <div class="flex items-center gap-4">
    <DnsLogo kind={kind.kind} />
    <div class="min-w-0">
      <h2 class="text-base/6 font-semibold wrap-anywhere">
        {replace ? t('New credentials for {name}', { name: replace }) : t('Connect {name}', { name: kind.title })}
      </h2>
      <p class="text-muted-foreground">{t('It takes a few minutes. You need: {names}.', { names: kind.credentials.map((one) => one.label).join(', ') })}</p>
    </div>
  </div>
  <div class="mt-6 grid gap-8 lg:grid-cols-2">
    <section>
      <h3 class="mb-3 font-semibold">{t('1. Get access at {name}', { name: kind.title })}</h3>
      <ol class="space-y-3">
        {#each kind.steps as step, index (step)}
          <li class="flex gap-3">
            <span
              class="grid size-6 shrink-0 place-items-center rounded-full bg-brand/10 text-xs/5 font-semibold text-brand"
              aria-hidden="true">{index + 1}</span
            >
            <span class="min-w-0 pt-0.5 wrap-anywhere">{said(step)}</span>
          </li>
        {/each}
      </ol>
      <a
        class="mt-4 inline-flex min-h-10 items-center gap-2 rounded-control border bg-card px-4 font-semibold hover:bg-background"
        href={link}
        target="_blank"
        rel="noreferrer"
      >
        {t('Open {name}', { name: kind.title })}<ExternalLink class="size-4" aria-hidden="true" />
      </a>
    </section>
    <section>
      <h3 class="mb-3 font-semibold">{t('2. Enter it here')}</h3>
      <form class="space-y-4" onsubmit={submit}>
        {#if !replace}
          <Field
            label={t('Name of this account')}
            hint={t('Only for you, to tell accounts apart.')}
            required
            autocapitalize="off"
            spellcheck="false"
            bind:value={name}
          />
        {/if}
        {#each kind.credentials as one (one.name)}
          {#if one.choices.length}
            <Field label={one.label}>
              {#snippet control(id)}
                <select {id} class="field" bind:value={credentials[one.name]}>
                  {#each one.choices as choice (choice.value)}<option value={choice.value}>{said(choice.label)}</option>{/each}
                </select>
              {/snippet}
            </Field>
          {:else}
            <Field
              label={one.label}
              type={one.secret ? 'password' : 'text'}
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              required
              bind:value={credentials[one.name]}
            />
          {/if}
        {/each}
        <p class="flex gap-2 text-muted-foreground">
          <Lock class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          {t('This stays on this server and is never shown again.')}
        </p>
        {#if error}<Notice kind="danger"><p class="wrap-anywhere">{error}</p></Notice>{/if}
        {#if works}<Notice kind="success"><p class="wrap-anywhere">{works}</p></Notice>{/if}
        <div class="flex flex-wrap justify-end gap-2">
          {#if oncancel}<Button variant="outline" onclick={oncancel}>{t('Cancel')}</Button>{/if}
          <Button type="submit" disabled={busy}>{busy ? t('Testing…') : t('Test and continue')}</Button>
        </div>
      </form>
    </section>
  </div>
</Card>
