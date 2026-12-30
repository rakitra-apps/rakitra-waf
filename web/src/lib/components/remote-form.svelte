<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Opens and closes the panel for other computers. -->
<script lang="ts">
  import { untrack } from 'svelte';
  import FileKey from '@lucide/svelte/icons/folder-key';
  import Globe from '@lucide/svelte/icons/globe';
  import Lock from '@lucide/svelte/icons/lock';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import RestartNote from '$lib/components/restart-note.svelte';
  import Review, { type Send } from '$lib/components/review.svelte';
  import Say from '$lib/components/say.svelte';
  import Verdict from '$lib/components/verdict.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Option from '$lib/components/ui/option.svelte';
  import Section from '$lib/components/ui/section.svelte';
  import Switch from '$lib/components/ui/switch.svelte';
  import { t } from '$lib/i18n';
  import { said } from '$lib/server-text';

  type Props = {
    remote?: Schemas['RemoteAccess'] | null;
    options: Schemas['AppOptions'];
    refresh: () => Promise<void>;
  };
  let { remote, options, refresh }: Props = $props();
  const list = (text: string) => text.split(/[\s,]+/).filter(Boolean);
  // What is typed stays when the state is loaded again.
  let enabled = $state(untrack(() => Boolean(remote)));
  let names = $state(untrack(() => (remote?.urls ?? []).map((url) => new URL(url).hostname.replace(/^\[|\]$/g, '')).join(', ')));
  let allow = $state(untrack(() => (remote?.allow ?? []).join(', ')));
  let everyone = $state(untrack(() => remote?.allow.length === 0));
  let listen = $state(untrack(() => remote?.listen ?? ''));
  let acme = $state(untrack(() => remote?.acme ?? true));
  let email = $state('');
  let accept_terms = $state(false);
  let plan = $state.raw<Schemas['Plan']>();
  let error = $state('');
  let done = $state('');
  // Not when the panel is at the address of the proxy.
  let restart = $state(false);

  // Only the first time, for the whole server.
  const asks = $derived(acme && !options.acme);

  const send: Send = async (step) => {
    const body = {
      enabled,
      listen,
      names: enabled ? list(names) : [],
      allow: enabled && !everyone ? list(allow) : [],
      acme: enabled && acme,
      consent: enabled && asks ? { email, accept_terms } : null,
      ...step,
    };
    const result = await ask(api.POST('/api/v1/remote-access', { body }));
    restart = result.warnings.some((line) => line.endsWith('after a restart'));
    return result;
  };

  async function save(event: SubmitEvent) {
    event.preventDefault();
    error = done = '';
    try {
      plan = await send({ dry_run: true, accept_loosening: false });
    } catch (problem) {
      error = message(problem);
    }
  }

  async function saved(text: string) {
    done = text;
    await refresh();
  }

  const certificate = $derived.by(() => {
    if (!remote) return '';
    if (remote.own_certificate) {
      return remote.acme
        ? t("The certificate from Let's Encrypt is not there yet. Until then, browsers show a warning.")
        : t('The server made its own certificate, so browsers show a warning.');
    }
    return t('The certificate is valid for {days} more days.', { days: remote.days_left ?? 0 });
  });
</script>

<div class="space-y-4">
  {#if done}
    <Notice kind="success">{done}</Notice>
    {#if restart}<RestartNote />{/if}
  {/if}
  {#if remote?.error}
    <Verdict look="danger" title={t('There is a problem with the certificate')} text={said(remote.error)} />
  {:else if remote}
    <Verdict
      look={remote.own_certificate ? 'warning' : 'good'}
      title={t('Open at {address}', { address: remote.urls.join(', ') })}
      text={certificate}
    />
  {:else}
    <Verdict
      look="neutral"
      title={t('Closed for other computers')}
      text={t('This is the safest. Everybody who wants in has to sign in to the server first.')}
    />
  {/if}
  <form onsubmit={save}>
    <Section
      icon={Globe}
      title={t('Allow other computers')}
      about={t('Always encrypted, and always with a password and a code.')}
    >
      {#snippet action()}
        <Switch label={t('Allow other computers')} bare bind:checked={enabled} />
      {/snippet}
      {#if enabled}
        <Field
          label={t('Domains of this panel')}
          hint={t('For example waf.example.com. It has to point to this server, and must not be a domain of an application.')}
          required
          bind:value={names}
        />
        <Switch
          label={t('Anyone may open the sign-in page')}
          hint={t('Safer is to allow only the addresses of your office or VPN.')}
          bind:checked={everyone}
        />
        {#if !everyone}
          <Field
            label={t('Who may connect')}
            hint={t('IPs or networks, such as 203.0.113.7 or 203.0.113.0/24. Include your own.')}
            required
            bind:value={allow}
          />
        {/if}
        <Field
          label={t('IP and port to listen on')}
          hint={t('Leave it empty to use the HTTPS address of the proxy. Then no other port has to be open.')}
          bind:value={listen}
        />
        <fieldset>
          <legend class="mb-2 font-semibold">{t('Certificate')}</legend>
          <div class="grid gap-3 md:grid-cols-2">
            <Option
              icon={Lock}
              name="remote-certificate"
              title={options.acme ? t('Automatic (ACME)') : t("Automatic (Let's Encrypt)")}
              text={t('Free. Rakitra WAF requests the certificate and renews it for you.')}
              tag={options.http ? t('Recommended') : undefined}
              checked={acme}
              disabled={!options.http && !acme}
              onselect={() => (acme = true)}
            />
            <Option
              icon={FileKey}
              name="remote-certificate"
              title={t('From the configuration, or made by the server')}
              text={t('Uses the certificate file in the configuration. Without one, browsers show a warning.')}
              checked={!acme}
              onselect={() => (acme = false)}
            />
          </div>
        </fieldset>
        {#if asks}
          <Field
            label={t('Email')}
            hint={t("Optional. Let's Encrypt uses it to warn you about problems with the certificate.")}
            type="email"
            class="max-w-md"
            bind:value={email}
          />
          <label class="flex items-start gap-2">
            <input type="checkbox" class="mt-1" required bind:checked={accept_terms} />
            <span>
              <Say text={t("I accept <link>Let's Encrypt terms of service</link>")}>
                {#snippet link(text: string)}<a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer" class="link">{text}</a>{/snippet}
              </Say>
            </span>
          </label>
        {/if}
      {/if}
      {#if error}<Notice kind="danger"><p class="whitespace-pre-wrap">{error}</p></Notice>{/if}
      <div class="flex justify-end"><Button type="submit">{t('Review and save')}</Button></div>
    </Section>
  </form>
</div>

{#if plan}
  <Review
    title={t('Remote access')}
    {plan}
    {send}
    consent={{
      title: t('More people can reach this panel:'),
      accept: t('I want this'),
    }}
    onclose={() => (plan = undefined)}
    ondone={saved}
  />
{/if}
