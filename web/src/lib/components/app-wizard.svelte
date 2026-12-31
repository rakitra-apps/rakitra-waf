<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- W05 -->
<script lang="ts">
  import Eye from '@lucide/svelte/icons/eye';
  import Globe from '@lucide/svelte/icons/globe';
  import House from '@lucide/svelte/icons/house';
  import Cloud from '@lucide/svelte/icons/cloud';
  import Shield from '@lucide/svelte/icons/shield';
  import { tick, untrack } from 'svelte';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import { cleanDomain, noExtras, suggestName, type Settings } from '$lib/apps';
  import AppCheck from '$lib/components/app-check.svelte';
  import DnsLinks from '$lib/components/dns-links.svelte';
  import AppRoute from '$lib/components/app-route.svelte';
  import Review, { type Send } from '$lib/components/review.svelte';
  import Technology from '$lib/components/technology.svelte';
  import TlsSource from '$lib/components/tls-source.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Option from '$lib/components/ui/option.svelte';
  import Section from '$lib/components/ui/section.svelte';
  import Switch from '$lib/components/ui/switch.svelte';
  import Tags from '$lib/components/ui/tags.svelte';
  import UpstreamTest from '$lib/components/upstream-test.svelte';
  import { DnsLinker, trust } from '$lib/dns-link.svelte';
  import { router } from '$lib/router.svelte';
  import { n, t } from '$lib/i18n';
  import Say from '$lib/components/say.svelte';

  let { options }: { options: Schemas['AppOptions'] } = $props();
  const steps = [
    {
      label: t('Address'),
      title: t('Where is your application?'),
      text: t('Rakitra WAF stands between your visitors and your application. It needs to know both sides.'),
    },
    {
      label: t('Built with'),
      title: t('What is it built with? (optional)'),
      text: t('Rakitra WAF protects every website and API, in any language or framework. If you tell what yours is built with, it also watches the files and pages that attackers look for there.'),
    },
    {
      label: 'HTTPS',
      title: t('How should the connection be secured?'),
      text: t('HTTPS needs a certificate. Rakitra WAF can get one for you and renew it.'),
    },
    {
      label: t('Protection'),
      title: t('What should happen to attacks?'),
      text: t('You can change this at any moment, and it takes effect right away.'),
    },
    { label: t('Go live'), title: t('Send your visitors through Rakitra WAF'), text: '' },
  ];
  let step = $state(0);
  let heading = $state<HTMLElement>();
  let name = $state('');
  /** Follows the domain until someone writes a name. */
  let named = $state(false);
  let domains = $state<string[]>([]);
  let upstreams = $state([{ address: '' }]);
  let http2 = $state(false);
  let behind = $state(false);
  let proxies = $state<string[]>([]);
  /** Empty when it is not known. */
  let technology = $state('');
  /** What the application said when it was tested. */
  let answers = $state.raw<{ address: string; technology?: string | null }[]>([]);
  let tls = $state<Settings['tls']>(null);
  let extras = $state(noExtras());
  let mode = $state<'block' | 'detect'>('block');
  let plan = $state.raw<Schemas['Plan']>();
  let busy = $state(false);
  let error = $state('');
  let done = $state('');
  const linker = new DnsLinker();
  $effect(() => {
    const list = [...domains];
    // Not after it was added, when the result is shown.
    untrack(() => void linker.check(list));
  });
  const chosen = $derived(options.technologies.find((item) => item.id === technology));
  const profile = $derived(chosen?.profile ?? 'general');
  /** Only from addresses that are still there. */
  const current = $derived(
    answers.filter(({ address }) => upstreams.some((item) => item.address.trim() === address)),
  );
  const asked = $derived(current.length > 0);
  const guess = $derived(current.find((item) => item.technology)?.technology);
  const kind = $derived(options.profiles.find((item) => item.id === profile));
  const now = $derived(steps[step]);

  /** The DNS provider knows what is in front of its domains, so nobody has to tell it again. */
  const asks = $derived(linker.unsure);

  const settings: Schemas['AppConfig'] = $derived({
    name: name.trim(),
    domains,
    upstreams: upstreams.map(({ address }) => ({
      address: address.trim(),
      weight: 1,
      backup: false,
    })),
    upstream_http2: http2,
    client_ip: trust(
      { header: 'x-forwarded-for', trusted_proxies: asks && behind ? proxies : [] },
      linker.proxy,
    ),
    tls,
    mode,
  });

  const send: Send = (choice) => {
    const body = { settings, profile, ...extras, revision: null, note: '', ...choice };
    return ask(api.POST('/api/v1/apps', { body: $state.snapshot(body) as Schemas['AppChange'] }));
  };

  function heard(address: string, answer: Schemas['UpstreamAnswer']) {
    const others = answers.filter((item) => item.address !== address);
    answers = answer.status ? [...others, { address, technology: answer.technology }] : others;
  }

  /** Keyboards and screen readers start at the new question. */
  async function show(next: number) {
    step = next;
    error = '';
    await tick();
    heading?.focus();
  }

  async function next(event: SubmitEvent) {
    event.preventDefault();
    error = '';
    if (step < 3) {
      await show(step + 1);
      return;
    }
    busy = true;
    try {
      plan = await send({ dry_run: true, accept_loosening: false });
    } catch (problem) {
      error = message(problem);
    } finally {
      busy = false;
    }
  }

  async function finish(text: string) {
    done = text;
    // The key is not needed any longer.
    extras = noExtras();
    await show(4);
    // The application stays, whatever becomes of the records.
    await linker.make();
  }
</script>

<ol class="mb-6 grid grid-cols-5 gap-2">
  {#each steps as { label }, index (label)}
    <li aria-current={index === step ? 'step' : undefined}>
      <span
        class={[
          'block h-1.5 rounded-full transition-colors duration-300',
          index <= step ? 'bg-primary' : 'bg-border',
        ]}
      ></span>
      <span
        class={[
          'mt-2 block text-xs/4 sm:text-sm/5',
          index === step ? 'font-semibold' : 'text-muted-foreground max-sm:sr-only',
        ]}
      >
        {index + 1}. {label}{#if index < step}<span class="sr-only">{t(', done')}</span>{/if}
      </span>
    </li>
  {/each}
</ol>

<div class="grid items-start gap-6 max-lg:grid-cols-1 lg:grid-cols-[minmax(0,1fr)_18rem]">
  <div class="min-w-0">
    <h2 bind:this={heading} tabindex="-1" class="text-section-title font-semibold outline-none">
      {now?.title}
    </h2>
    {#if now?.text}<p class="mt-1 max-w-prose text-muted-foreground">{now.text}</p>{/if}

    {#if step === 4}
      <div class="mt-5 space-y-4">
        <Notice kind="success">{t('{name} is added. {done}', { name: settings.name, done })}</Notice>
        <Section
          icon={Globe}
          title={t('Point your domain to this server')}
          about={linker.links ? undefined : t('Do this where you manage your DNS, usually at the company where you bought the domain. Until then, visitors still go straight to your application.')}
        >
          <DnsLinks {linker} />
          {#if !linker.links}
          <dl class="grid gap-x-6 gap-y-1 rounded-control bg-background p-4 sm:grid-cols-[auto_1fr]">
            <dt class="text-muted-foreground">{t('Record type')}</dt>
            <dd><Say text={t('<b>A</b>, and <b>AAAA</b> if this server has an IPv6 address')} /></dd>
            <dt class="text-muted-foreground">{t('Name')}</dt>
            <dd class="font-semibold wrap-anywhere">{domains.join(', ')}</dd>
            <dt class="text-muted-foreground">{t('Value')}</dt>
            <dd>{t('The public IP address of this server')}</dd>
          </dl>
          {/if}
          <p class="text-muted-foreground">
            {t('A change can take a few minutes up to a day to reach everyone.')}
            {#if tls?.acme}{t('The certificate is requested once the domain points here.')}{/if}
          </p>
        </Section>
        <AppCheck name={settings.name} />
        <div class="flex justify-end">
          <Button onclick={() => router.go(`/apps/${settings.name}`)}>{t('Open application')}</Button>
        </div>
      </div>
    {:else}
      <form onsubmit={next} class="mt-5 space-y-4">
        {#if step === 0}
          <Card class="space-y-6">
            <Tags
              label={t('Domain')}
              hint={t('What visitors type in their browser. Press Enter to add more, for example with and without www.')}
              required
              placeholder="shop.example.com"
              clean={cleanDomain}
              bind:value={
                () => domains,
                (list) => {
                  domains = list;
                  if (!named) name = suggestName(list[0] ?? '');
                }
              }
            />
            <fieldset class="space-y-2">
              <legend class="font-semibold">{t('Address of your application')}</legend>
              <p class="max-w-prose text-muted-foreground">
                <Say text={t('Where the application really runs, as seen from this server. On this same server it is often <code>127.0.0.1</code> and a port, for example <code>127.0.0.1:3000</code>.')} />
              </p>
              {#each upstreams as upstream, index (index)}
                <div class="flex flex-wrap items-center gap-2">
                  <input
                    class="field min-w-0 flex-1 basis-60 font-mono text-xs/5"
                    aria-label={t('Application address {value}', { value: index + 1 })}
                    placeholder="127.0.0.1:3000"
                    autocapitalize="off"
                    spellcheck="false"
                    required
                    bind:value={upstream.address}
                  />
                  <UpstreamTest
                    {settings}
                    address={upstream.address}
                    label={t('Test address {value}', { value: index + 1 })}
                    onanswer={heard}
                  />
                  {#if upstreams.length > 1}
                    <Button
                      variant="ghost"
                      aria-label={t('Remove address {value}', { value: index + 1 })}
                      onclick={() => upstreams.splice(index, 1)}>{t('Remove')}</Button
                    >
                  {/if}
                </div>
              {/each}
              <button type="button" class="link text-left" onclick={() => upstreams.push({ address: '' })}>
                {t('Runs on more than one server? Add another address')}
              </button>
            </fieldset>
            <Field
              label={t('Name in this panel')}
              hint={t('Only you see it. Lowercase letters, numbers, and hyphens. It cannot be changed later.')}
              required
              maxlength={63}
              pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?"
              autocomplete="off"
              autocapitalize="off"
              placeholder="shop"
              class="max-w-sm"
              oninput={() => (named = true)}
              bind:value={name}
            />
          </Card>
          {#if linker.links || linker.error || linker.busy}
            <Section
              icon={Globe}
              title={t('Where your domains lead')}
              about={t('Records are only changed after the application is added.')}
            >
              <DnsLinks {linker} />
              {#if linker.proxy && !linker.proxiable}
                <p class="text-muted-foreground">
                  {t('Visitors come through Cloudflare. Its addresses are trusted automatically, so you still see the real visitors.')}
                </p>
              {/if}
            </Section>
          {/if}
          {#if asks}
          <fieldset>
            <legend class="mb-2 font-semibold">{t('Do visitors come through a CDN or another proxy first?')}</legend>
            <div class="grid gap-3 sm:grid-cols-2">
              <Option
                icon={House}
                name="proxy"
                title={t('No, directly')}
                text={t('Choose this if you do not know what a CDN is.')}
                checked={!behind}
                onselect={() => (behind = false)}
              />
              <Option
                icon={Cloud}
                name="proxy"
                title={t('Yes, through a CDN or proxy')}
                text={t('For example Cloudflare, or a load balancer.')}
                checked={behind}
                onselect={() => (behind = true)}
              />
            </div>
          </fieldset>
          {#if behind}
            <Card>
              <Tags
                label={t('Addresses of the CDN or proxy')}
                hint={t('IP addresses or ranges. Your provider publishes them. Only these may tell Rakitra WAF who the real visitor is, because anyone else could lie about it.')}
                required
                placeholder="10.0.0.0/8"
                bind:value={proxies}
              />
            </Card>
          {/if}
          {/if}
          <details class="rounded-card border bg-card p-4">
            <summary class="cursor-pointer font-semibold">{t('What can I protect, and what not?')}</summary>
            <p class="mt-3">
              <Say text={t('<b>Works:</b> anything that visitors reach over HTTP or HTTPS, in any language or framework. That includes websites, online shops, admin panels, REST and GraphQL APIs, WebSocket, and gRPC.')} />
            </p>
            <p class="mt-2">
              <Say text={t('<b>Does not work:</b> databases, email, SSH, FTP, game servers, and other services that do not speak HTTP.')} />
            </p>
            <div class="mt-4 border-t pt-4">
              <Switch
                label={t('Talk to the application over HTTP/2')}
                hint={t('Needed for gRPC. Leave it off for ordinary websites.')}
                bind:checked={http2}
              />
            </div>
          </details>
        {:else if step === 1}
          <Technology {options} bind:value={technology} {guess}>
            {#if !guess}
              <div class="flex flex-wrap items-center gap-x-3 gap-y-2 border-t pt-4">
                <p class="text-muted-foreground">
                  {asked
                    ? t('Your application answered, but does not show what it is built with.')
                    : t('Not sure? Your application may show it.')}
                </p>
                <UpstreamTest
                  {settings}
                  address={upstreams[0]?.address ?? ''}
                  label={t('Find out')}
                  text={t('Find out')}
                  onanswer={heard}
                />
              </div>
            {/if}
          </Technology>
        {:else if step === 2}
          <div class="space-y-4"><TlsSource bind:tls bind:extras {options} /></div>
        {:else}
          <fieldset>
            <legend class="sr-only">{t('Protection')}</legend>
            <div class="grid gap-3">
              <Option
                icon={Shield}
                name="mode"
                title={t('Block attacks now')}
                tag={t('Recommended')}
                text={t('Requests with a clear attack, such as SQL injection or XSS, never reach your application. The visitor sees a block page.')}
                checked={mode === 'block'}
                onselect={() => (mode = 'block')}
              />
              <Option
                icon={Eye}
                name="mode"
                title={t('Only record at first')}
                text={t('Nothing is blocked, but you see what would have been. Good for a busy site, to make sure that no real visitor is stopped by mistake.')}
                checked={mode === 'detect'}
                onselect={() => (mode = 'detect')}
              />
            </div>
          </fieldset>
          <p class="max-w-prose text-muted-foreground">
            {profile === 'general'
              ? n(kind?.rules.length ?? 0, '1 extra rule will only record at first, whatever you choose here.', '{count} extra rules will only record at first, whatever you choose here.')
              : n(kind?.rules.length ?? 0, '1 extra rule for {title} will only record at first, whatever you choose here.', '{count} extra rules for {title} will only record at first, whatever you choose here.', { title: kind?.title })}
            {t('The “Ready to block?” page tells you when it is safe to block.')}
          </p>
        {/if}
        {#if error}
          <Notice kind="danger"><p class="whitespace-pre-wrap">{error}</p></Notice>
        {/if}
        <div class="flex justify-between gap-2 border-t pt-4">
          {#if step === 0}
            <Button variant="ghost" onclick={() => router.go('/apps')}>{t('Cancel')}</Button>
          {:else}
            <Button variant="outline" onclick={() => show(step - 1)}>{t('Back')}</Button>
          {/if}
          <Button type="submit" disabled={busy}>{step === 3 ? t('Review and add') : t('Continue')}</Button>
        </div>
      </form>
    {/if}
  </div>

  <aside class="lg:sticky lg:top-4" aria-label={t('Summary')}>
    <Card>
      <h2 class="mb-4 font-semibold">{t('How it will work')}</h2>
      <AppRoute
        {domains}
        upstreams={upstreams.map((item) => item.address)}
        https={tls !== null}
        {mode}
        behind={(asks && behind) || !!linker.proxy}
      />
      {#if step > 0}
        <dl class="mt-5 space-y-2 border-t pt-4">
          <div class="flex justify-between gap-3">
            <dt class="text-muted-foreground">{t('Name')}</dt>
            <dd class="wrap-anywhere">{settings.name}</dd>
          </div>
          <div class="flex justify-between gap-3">
            <dt class="text-muted-foreground">{t('Built with')}</dt>
            <dd>{chosen?.title ?? t('Not chosen')}</dd>
          </div>
        </dl>
      {/if}
    </Card>
  </aside>
</div>
{#if plan}
  <Review
    title={t('Add application {name}', { name: settings.name })}
    {plan}
    {send}
    onclose={() => (plan = undefined)}
    ondone={finish}
  />
{/if}
