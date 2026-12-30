<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- W13 -->
<script lang="ts">
  import Ban from '@lucide/svelte/icons/ban';
  import Eye from '@lucide/svelte/icons/eye';
  import { tick, untrack } from 'svelte';
  import type { Extras, Settings } from '$lib/apps';
  import Button from '$lib/components/ui/button.svelte';
  import Choice from '$lib/components/ui/choice.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Section from '$lib/components/ui/section.svelte';
  import Switch from '$lib/components/ui/switch.svelte';
  import { session } from '$lib/session.svelte';
  import { cn } from '$lib/utils';
  import { t } from '$lib/i18n';

  type Props = { settings: Settings; extras: Extras };
  let { settings = $bindable(), extras = $bindable() }: Props = $props();
  const page = $derived(settings.block_page);
  const statuses = {
    403: '403 Forbidden',
    404: '404 Not Found',
    400: '400 Bad Request',
    406: '406 Not Acceptable',
    410: '410 Gone',
    429: '429 Too Many Requests',
  };
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{title}}</title>
</head>
<body>
{{logo}}
<h1>{{title}}</h1>
<p>{{message}}</p>
<p>ID: {{id}}</p>
{{contact}}
</body>
</html>
`;
  const json = '{"error": "request_rejected", "id": "{{id}}"}';
  const placeholders = t('{{id}} is required. Also available: {{title}}, {{message}}, {{logo}}, {{contact}}.');
  const onlyId = t('{{id}} is required.');

  const mayPreview = $derived(session.can('config:write'));
  let phone = $state(false);
  /** Each preview has a frame of its own, because the back button would go through them. */
  let frame = $state(0);
  $effect(() => {
    const preview = JSON.stringify({ settings: page, logo: extras.logo });
    if (!mayPreview) return;
    const delay = untrack(() => (frame ? 500 : 0));
    const timer = setTimeout(() => void show(preview), delay);
    return () => clearTimeout(timer);
  });

  /** The answer of a form can be shown in a frame with rules of its own for what it may do. */
  async function show(preview: string) {
    frame += 1;
    await tick();
    const form = document.createElement('form');
    form.method = 'post';
    form.action = '/api/v1/block-page-preview';
    form.target = `preview-${frame}`;
    form.hidden = true;
    const input = document.createElement('input');
    input.name = 'preview';
    input.value = preview;
    form.append(input);
    document.body.append(form);
    form.submit();
    form.remove();
  }

  function read(event: Event & { currentTarget: HTMLInputElement }) {
    const file = event.currentTarget.files?.[0];
    if (!file) {
      extras.logo = null;
      return;
    }
    const reader = new FileReader();
    reader.onload = () => (extras.logo = String(reader.result).split(',')[1] ?? null);
    reader.readAsDataURL(file);
  }

  const text = (key: 'title' | 'message' | 'contact') => ({
    get: () => page[key] ?? '',
    set: (value: string) => (settings.block_page[key] = value || null),
  });
  const title = text('title');
  const about = text('message');
  const contact = text('contact');
  let choice = $state(0);
</script>

<div class="grid items-start gap-4 lg:grid-cols-2">
  <Section
    icon={Ban}
    title={t('Block page')}
    about={t('What a visitor sees when a request is refused. Sometimes that is a real visitor, so tell them how to reach you.')}
  >
    <Field
      label={t('Title')}
      placeholder={t('Access denied')}
      maxlength={100}
      bind:value={title.get, title.set}
    />
    <Field label={t('Message')}>
      {#snippet control(id)}
        <textarea
          {id}
          class="field py-2"
          rows="3"
          maxlength="1000"
          placeholder={t('Your request was not processed.')}
          bind:value={about.get, about.set}
        ></textarea>
      {/snippet}
    </Field>
    <Field
      label={t('Contact')}
      hint={t('An email address, a link, or other text. Visitors can send the block ID there, and you look it up under Activity.')}
      maxlength={200}
      bind:value={contact.get, contact.set}
    />
    {#key choice}
      <Field
        label={t('Logo')}
        hint={extras.logo
          ? '✓ Loaded.'
          : page.logo
            ? t('In use: {value}', { value: page.logo.split('/').at(-1) })
            : t('PNG, JPEG, WebP, or SVG, up to 32 KB.')}
        type="file"
        accept=".png,.jpg,.jpeg,.webp,.svg"
        onchange={read}
      />
    {/key}
    {#if extras.logo || page.logo}
      <Button
        variant="outline"
        onclick={() => {
          extras.logo = null;
          settings.block_page.logo = null;
          choice += 1;
        }}>{t('Remove logo')}</Button
      >
    {/if}
    <Field
      label={t('HTTP status')}
      hint={t('403 is usual. 404 hides that the page exists. Requests that are only too large have their own status.')}
    >
      {#snippet control(id)}
        <select {id} class="field" bind:value={settings.block_page.status}>
          {#each Object.entries(statuses) as [value, label] (value)}
            <option value={Number(value)}>{label}</option>
          {/each}
        </select>
      {/snippet}
    </Field>
    <Switch
      label={t('Use custom HTML')}
      hint={t('Replaces the whole page with your own.')}
      checked={page.html !== null}
      onchange={(on) => (settings.block_page.html = on ? html : null)}
    />
    {#if page.html !== null}
      <Field label="HTML" hint={placeholders}>
        {#snippet control(id)}
          <textarea
            {id}
            class="field h-80 py-2 font-mono text-xs/5"
            spellcheck="false"
            required
            bind:value={settings.block_page.html}
          ></textarea>
        {/snippet}
      </Field>
    {/if}
    <Switch
      label={t('Use custom JSON')}
      hint={t('For apps and scripts that ask for JSON instead of a page.')}
      checked={page.json !== null}
      onchange={(on) => (settings.block_page.json = on ? json : null)}
    />
    {#if page.json !== null}
      <Field label="JSON" hint={onlyId}>
        {#snippet control(id)}
          <textarea
            {id}
            class="field py-2 font-mono text-xs/5"
            rows="4"
            spellcheck="false"
            required
            bind:value={settings.block_page.json}
          ></textarea>
        {/snippet}
      </Field>
    {/if}
  </Section>
  {#if mayPreview}
    <Section icon={Eye} title={t('Preview')}>
      {#snippet action()}
        <Choice
          label={t('Preview size')}
          options={[
            { value: 'desktop', label: t('Desktop') },
            { value: 'phone', label: t('Phone') },
          ]}
          bind:value={() => (phone ? 'phone' : 'desktop'), (value) => (phone = value === 'phone')}
        />
      {/snippet}
      {#key frame}
        <iframe
          name="preview-{frame}"
          title={t('Block page preview')}
          sandbox=""
          class={cn('h-[40rem] w-full rounded-control border bg-white', phone && 'mx-auto max-w-[22.5rem]')}
        ></iframe>
      {/key}
      <p class="text-muted-foreground">
        {t('The block ID is always shown, and the matching rule is never named. Scripts and images from other sites do not run in this preview.')}
      </p>
    </Section>
  {:else}
    <Notice kind="warning">{t('Preview requires the Admin role.')}</Notice>
  {/if}
</div>
