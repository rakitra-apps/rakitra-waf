<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Where the certificate of an application comes from (W05, W08). -->
<script lang="ts">
  import FileKey from '@lucide/svelte/icons/folder-key';
  import Lock from '@lucide/svelte/icons/lock';
  import LockOpen from '@lucide/svelte/icons/lock-open';
  import Upload from '@lucide/svelte/icons/upload';
  import type { Schemas } from '$lib/api/client';
  import type { Extras, Settings } from '$lib/apps';
  import Field from '$lib/components/ui/field.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Option from '$lib/components/ui/option.svelte';
  import { t } from '$lib/i18n';
  import Say from '$lib/components/say.svelte';

  type Props = {
    tls: Settings['tls'];
    extras: Extras;
    options: Schemas['AppOptions'];
    /** Also offers files that already are on the server. */
    files?: boolean;
  };
  let { tls = $bindable(), extras = $bindable(), options, files = false }: Props = $props();
  type Source = 'acme' | 'upload' | 'files' | 'none';
  const source: Source = $derived(
    !tls ? 'none' : extras.certificate ? 'upload' : tls.acme ? 'acme' : 'files',
  );
  const sources = $derived([
    {
      value: 'acme' as const,
      icon: Lock,
      title: options.acme ? t('Automatic (ACME)') : t("Automatic (Let's Encrypt)"),
      text: t('Free. Rakitra WAF requests the certificate and renews it for you.'),
      possible: options.https && options.http,
    },
    {
      value: 'upload' as const,
      icon: Upload,
      title: t('Upload a certificate'),
      text: t('You already have a certificate and its private key. You also replace it before it expires.'),
      possible: options.https,
    },
    ...(files
      ? [
          {
            value: 'files' as const,
            icon: FileKey,
            title: t('Files on the server'),
            text: t('Another program, such as certbot, keeps the files up to date.'),
            possible: options.https,
          },
        ]
      : []),
    {
      value: 'none' as const,
      icon: LockOpen,
      title: t('No HTTPS'),
      text: t('Only for tests, or when a CDN in front already takes care of HTTPS.'),
      possible: true,
    },
  ]);

  function choose(next: Source) {
    extras = {
      ...extras,
      acme: next === 'acme' && !options.acme ? { email: '', accept_terms: false } : null,
      certificate: next === 'upload' ? { certificate: '', key: '' } : null,
    };
    if (next === 'none') {
      tls = null;
      return;
    }
    const file = next === 'files' ? '' : null;
    const { min_version, redirect, hsts } = tls ?? {
      min_version: '1.2' as const,
      redirect: true,
      hsts: false,
    };
    tls = { acme: next === 'acme', certificate: file, key: file, min_version, redirect, hsts };
  }

  async function read(event: Event & { currentTarget: HTMLInputElement }, part: 'certificate' | 'key') {
    const file = event.currentTarget.files?.[0];
    const text = file ? await file.text() : '';
    if (extras.certificate) extras.certificate[part] = text;
  }
</script>

<fieldset>
  <legend class="sr-only">{t('Certificate')}</legend>
  <div class="grid gap-3">
    {#each sources as { value, icon, title, text, possible } (value)}
      <Option
        {icon}
        name="source"
        {title}
        {text}
        tag={value === 'acme' && possible ? t('Recommended') : undefined}
        checked={source === value}
        disabled={!possible && source !== value}
        onselect={() => choose(value)}
      />
    {/each}
  </div>
</fieldset>
{#if !options.https}
  <Notice kind="warning">
    <Say text={t('The proxy does not accept HTTPS yet, so only “No HTTPS” can be chosen. To change that, set <code>proxy.listen_tls</code>, for example to 0.0.0.0:443, in Settings, Configuration. Then restart the rakitra-waf service. You can add HTTPS to this application later.')} />
  </Notice>
{:else if !options.http}
  <p class="text-muted-foreground">
    <Say text={t('Automatic certificates need a proxy that also accepts HTTP, through <code>proxy.listen</code>, or a connected DNS provider.')} />
  </p>
{/if}
{#if source === 'none'}
  <Notice kind="warning">
    {t('Without HTTPS, anyone on the network can read and change what visitors send, including passwords.')}
  </Notice>
{:else if source === 'acme'}
  <p class="max-w-prose text-muted-foreground">
    {t('The certificate is issued as soon as the domain points to this server and port 80 can be reached from the internet. Until then, HTTPS does not work yet.')}
  </p>
  {#if extras.acme}
    <Card class="space-y-4">
    <Field
      label={t('Email')}
      hint={t("Optional. Let's Encrypt uses it to warn you about problems with the certificate.")}
      type="email"
      class="max-w-md"
      bind:value={extras.acme.email}
    />
    <label class="flex items-start gap-2">
      <input type="checkbox" class="mt-1" required bind:checked={extras.acme.accept_terms} />
      <span>
        <Say text={t("I accept <link>Let's Encrypt terms of service</link>")}>
          {#snippet link(text: string)}<a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer" class="link">{text}</a>{/snippet}
        </Say>
      </span>
    </label>
    </Card>
  {/if}
{:else if source === 'upload' && extras.certificate}
  <div class="grid gap-4 md:grid-cols-2">
    <Field
      label={t('Certificate')}
      hint={extras.certificate.certificate
        ? '✓ Loaded.'
        : t('PEM file: the certificate, followed by its intermediates.')}
      type="file"
      accept=".pem,.crt,.cer"
      required={!extras.certificate.certificate}
      onchange={(event) => read(event, 'certificate')}
    />
    <Field
      label={t('Private key')}
      hint={extras.certificate.key
        ? '✓ Loaded.'
        : t('PEM file without a password. Stored on the server and never shown again.')}
      type="file"
      accept=".pem,.key"
      required={!extras.certificate.key}
      onchange={(event) => read(event, 'key')}
    />
  </div>
{:else if tls}
  <p class="text-muted-foreground">
    {t('Paths to PEM files on the server. They are read again when the configuration is applied or reloaded.')}
  </p>
  <div class="grid gap-4 md:grid-cols-2">
    <Field label={t('Certificate file')} required bind:value={tls.certificate} />
    <Field label={t('Key file')} required bind:value={tls.key} />
  </div>
{/if}
