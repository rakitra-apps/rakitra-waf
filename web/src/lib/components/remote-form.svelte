<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Opens and closes the panel for other computers. -->
<script lang="ts">
  import { untrack } from 'svelte';
  import FileKey from '@lucide/svelte/icons/folder-key';
  import Globe from '@lucide/svelte/icons/globe';
  import Lock from '@lucide/svelte/icons/lock';
  import Pin from '@lucide/svelte/icons/shield-check';
  import ServerIcon from '@lucide/svelte/icons/server';
  import Upload from '@lucide/svelte/icons/upload';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import DnsDialog from '$lib/components/dns-dialog.svelte';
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
  import Tags from '$lib/components/ui/tags.svelte';
  import { DnsLinker } from '$lib/dns-link.svelte';
  import { formatTime } from '$lib/format';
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
  let trusted_proxies = $state(untrack(() => [...(remote?.trusted_proxies ?? [])]));
  let client_ip_header = $state(untrack(() => remote?.client_ip_header || 'x-forwarded-for'));
  let listen = $state(untrack(() => remote?.listen ?? ''));
  let source = $state<Schemas['PanelCertificate']>(untrack(() => (remote ? 'keep' : 'acme')));
  let upload = $state({ certificate: '', key: '' });
  let certificate = $state(untrack(() => remote?.certificate ?? ''));
  let key = $state(untrack(() => remote?.key ?? ''));
  let email = $state('');
  let accept_terms = $state(false);
  let plan = $state.raw<Schemas['Plan']>();
  let error = $state('');
  let done = $state('');
  // Not when the panel is at the address of the proxy.
  let restart = $state(false);
  let dns = $state(false);
  const domains = $derived(
    (remote?.urls ?? [])
      .map((url) => new URL(url).hostname)
      .filter((name) => !/^[\d.]+$|^\[/.test(name)),
  );

  // Only the first time, for the whole server.
  const asks = $derived(source === 'acme' && !options.acme);

  const send: Send = async (step) => {
    const body = {
      enabled,
      listen,
      names: enabled ? list(names) : [],
      allow: enabled && !everyone ? list(allow) : [],
      trusted_proxies: enabled ? trusted_proxies : null,
      client_ip_header: enabled ? client_ip_header : null,
      acme: enabled && source === 'acme',
      source: enabled ? source : null,
      upload: enabled && source === 'upload' ? upload : null,
      certificate: enabled && source === 'files' ? certificate : null,
      key: enabled && source === 'files' ? key : null,
      consent: enabled && asks ? { email, accept_terms } : null,
      ...step,
    };
    const result = await ask(api.POST('/api/v1/remote-access', { body }));
    restart = result.warnings.some((line) => line.endsWith('after a restart'));
    return result;
  };

  async function read(event: Event & { currentTarget: HTMLInputElement }, part: 'certificate' | 'key') {
    const file = event.currentTarget.files?.[0];
    upload[part] = file ? await file.text() : '';
  }

  const validity = $derived.by(() => {
    if (!remote) return '';
    if (remote.own_certificate) {
      return remote.acme
        ? t("The certificate from Let's Encrypt is not there yet. Until then, browsers show a warning.")
        : t('The server made its own certificate, so browsers show a warning.');
    }
    return t('The certificate is valid for {days} more days.', { days: remote.days_left ?? 0 });
  });

  const sources = $derived([
    ...(remote
      ? [
          {
            value: 'keep' as const,
            icon: Pin,
            title: t('Keep the present certificate'),
            text: validity,
            possible: true,
          },
        ]
      : []),
    {
      value: 'acme' as const,
      icon: Lock,
      title: options.acme ? t('Automatic (ACME)') : t("Automatic (Let's Encrypt)"),
      text: t('Free. Rakitra WAF requests the certificate and renews it for you.'),
      possible: options.http,
    },
    {
      value: 'upload' as const,
      icon: Upload,
      title: t('Upload a certificate'),
      text: t('You already have a certificate and its private key. You also replace it before it expires.'),
      possible: true,
    },
    {
      value: 'files' as const,
      icon: FileKey,
      title: t('Files on the server'),
      text: t('Another program, such as certbot, keeps the files up to date.'),
      possible: true,
    },
    {
      value: 'own' as const,
      icon: ServerIcon,
      title: t('Made by the server'),
      text: t('Browsers show a warning, unless a CDN is in front that accepts it.'),
      possible: true,
    },
  ]);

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
    const before = domains;
    await refresh();
    dns = DnsLinker.possible() && domains.some((name) => !before.includes(name));
  }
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
      text={validity}
    />
  {:else}
    <Verdict
      look="neutral"
      title={t('Closed for other computers')}
      text={t('This is the safest. Everybody who wants in has to sign in to the server first.')}
    />
  {/if}
  {#if remote?.acme_error}
    <Notice kind="warning">
      <p class="wrap-anywhere">{t("The last attempt to get a certificate from Let's Encrypt failed: {reason}", { reason: said(remote.acme_error) })}</p>
      {#if remote.acme_retry}<p>{t('Next try: {time}', { time: formatTime(remote.acme_retry) })}</p>{/if}
    </Notice>
  {/if}
  {#if remote?.level === 'danger'}
    <Notice kind="danger">
      {t('Danger: everyone on the internet can open the sign-in page and try passwords. Allow only your office or VPN.')}
    </Notice>
  {:else if remote?.level === 'warning'}
    <Notice kind="warning">
      {t('Public addresses may connect. Everybody who shares such an address, for example a whole office, can open the sign-in page.')}
    </Notice>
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
        {#if everyone}
          <Notice kind="danger">
            {t('Danger: everyone on the internet can open the sign-in page and try passwords. Allow only your office or VPN.')}
          </Notice>
        {:else}
          <Field
            label={t('Who may connect')}
            hint={t('IPs or networks, such as 203.0.113.7 or 203.0.113.0/24. Include your own.')}
            required
            bind:value={allow}
          />
        {/if}
        <Tags
          label={t('Trusted proxies')}
          hint={t('IP addresses or ranges of the CDN or proxy. Leave empty when visitors connect directly.')}
          placeholder="10.0.0.0/8"
          bind:value={trusted_proxies}
        />
        {#if trusted_proxies.length}
          <Field
            label={t("Header with the visitor's address")}
            hint={t('Most proxies use x-forwarded-for. Cloudflare also sends cf-connecting-ip.')}
            required
            class="max-w-md"
            bind:value={client_ip_header}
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
            {#each sources as { value, icon, title, text, possible } (value)}
              <Option
                {icon}
                name="remote-certificate"
                {title}
                {text}
                tag={value === 'acme' && possible ? t('Recommended') : undefined}
                checked={source === value}
                disabled={!possible && source !== value}
                onselect={() => (source = value)}
              />
            {/each}
          </div>
        </fieldset>
        {#if source === 'upload'}
          <div class="grid gap-4 md:grid-cols-2">
            <Field
              label={t('Certificate')}
              hint={t('PEM file: the certificate, followed by its intermediates.')}
              type="file"
              accept=".pem,.crt,.cer"
              required
              onchange={(event) => read(event, 'certificate')}
            />
            <Field
              label={t('Private key')}
              hint={t('PEM file without a password. Stored on the server and never shown again.')}
              type="file"
              accept=".pem,.key"
              required
              onchange={(event) => read(event, 'key')}
            />
          </div>
        {:else if source === 'files'}
          <div class="grid gap-4 md:grid-cols-2">
            <Field label={t('Certificate file')} required bind:value={certificate} />
            <Field label={t('Key file')} required bind:value={key} />
          </div>
        {/if}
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
      <div class="flex justify-end gap-2">
        {#if domains.length && DnsLinker.possible()}
          <Button variant="outline" onclick={() => (dns = true)}>{t('DNS records')}</Button>
        {/if}
        <Button type="submit">{t('Review and save')}</Button>
      </div>
    </Section>
  </form>
</div>

{#if dns}
  <DnsDialog {domains} panel trusted={remote?.trusted_proxies ?? []} onclose={() => (dns = false)} />
{/if}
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
