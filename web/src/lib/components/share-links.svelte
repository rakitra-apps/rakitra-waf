<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Links with which someone without an account can watch the live traffic. -->
<script lang="ts">
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import { badge } from '$lib/badges';
  import Once from '$lib/components/once.svelte';
  import Badge from '$lib/components/ui/badge.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Choice from '$lib/components/ui/choice.svelte';
  import Confirm from '$lib/components/ui/confirm.svelte';
  import Dialog from '$lib/components/ui/dialog.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Load from '$lib/components/ui/load.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import { formatAway, formatExact } from '$lib/format';
  import { Resource } from '$lib/resource.svelte';
  import { router } from '$lib/router.svelte';
  import { t } from '$lib/i18n';

  type Share = Schemas['Share'];
  type Props = { apps: { name: string }[]; onclose: () => void };
  let { apps, onclose }: Props = $props();

  const shares = new Resource(() => ask(api.GET('/api/v1/shares')));
  let reach = $state('all');
  let some = $state<string[]>([]);
  let hours = $state('24');
  let addresses = $state<Schemas['ShareAddresses']>('masked');
  let code = $state('');
  let busy = $state(false);
  let error = $state('');
  let created = $state('');
  let asking = $state.raw<{ share: Share; what: 'release' | 'revoke' }>();

  const periods = [
    { value: '1', label: t('1 hour') },
    { value: '24', label: t('1 day') },
    { value: '72', label: t('3 days') },
    { value: '168', label: t('7 days') },
  ];
  const visitors: Record<Schemas['ShareAddresses'], { label: string; text: string }> = {
    hidden: { label: t('Hide'), text: t('No IP addresses are shown.') },
    masked: { label: t('Shorten'), text: t('Only the network is shown, for example 203.0.113.x.') },
    full: { label: t('Show'), text: t('Full IP addresses are shown.') },
  };
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);

  async function add(event: SubmitEvent) {
    event.preventDefault();
    busy = true;
    error = '';
    try {
      const body = { apps: reach === 'some' ? some : [], addresses, hours: Number(hours), code };
      const made = await ask(api.POST('/api/v1/shares', { body }));
      // From this computer, the address of the panel is of no use to others.
      created = ((local && made.urls[0]) || location.origin) + made.path;
      await shares.refresh();
    } catch (problem) {
      error = message(problem);
    } finally {
      busy = false;
      code = '';
    }
  }

  async function confirmed() {
    if (!asking) return;
    const params = { path: { id: asking.share.id } };
    if (asking.what === 'release') await ask(api.POST('/api/v1/shares/{id}/release', { params }));
    else await ask(api.POST('/api/v1/shares/{id}/revoke', { params }));
    await shares.refresh();
  }

  function leave(event: MouseEvent & { currentTarget: HTMLAnchorElement }) {
    onclose();
    router.follow(event);
  }
</script>

<Dialog title={t('Share live traffic')} {onclose} drawer>
  <Load resource={shares}>
    {#snippet children({ settings, urls, shares: list })}
      {#if !settings.sharing}
        <Notice kind="info">
          <p>{t('Links are turned off.')}</p>
          <a href="/settings/data" class="link" onclick={leave}>{t('Open the settings')}</a>
        </Notice>
      {:else}
        <div class="space-y-6">
          {#if !urls.length}
            <Notice kind="warning">
              <p>{t('The panel can only be opened on this server, so a link does not work for others yet.')}</p>
              <a href="/server/remote" class="link" onclick={leave}>{t('Open it for others')}</a>
            </Notice>
          {/if}
          <section>
            <h3 class="font-semibold">
              {t('Links: {count} of {most}', { count: list.length, most: settings.max_links })}
            </h3>
            <ul class="mt-2 space-y-3">
              {#each list as share (share.id)}{@render row(share)}{:else}
                <li class="text-muted-foreground">{t('There is no link yet.')}</li>
              {/each}
            </ul>
          </section>
          {#if list.length >= settings.max_links}
            <p class="border-t pt-6 text-muted-foreground">
              {t('Withdraw a link before you make another one, or allow more in the settings.')}
              <a href="/settings/data" class="link" onclick={leave}>{t('Open the settings')}</a>
            </p>
          {:else}
            <form onsubmit={add} class="space-y-6 border-t pt-6">
              <h3 class="font-semibold">{t('New link')}</h3>
              {@render options()}
              <Field
                label={t('Code from your authenticator app')}
                hint={t('You need a code again to renew the link after it expired.')}
                inputmode="numeric"
                autocomplete="one-time-code"
                required
                bind:value={code}
              />
              {#if error}<Notice kind="danger">{error}</Notice>{/if}
              <div class="flex justify-end">
                <Button type="submit" disabled={busy || (reach === 'some' && !some.length)}>
                  {t('Create link')}
                </Button>
              </div>
            </form>
          {/if}
        </div>
      {/if}
    {/snippet}
  </Load>
</Dialog>

{#snippet options()}
  <div class="space-y-2">
    <p class="font-semibold" aria-hidden="true">{t('For which applications?')}</p>
    <div class="w-fit">
      <Choice
        label={t('For which applications?')}
        options={[
          { value: 'all', label: t('All of them') },
          { value: 'some', label: t('Only some') },
        ]}
        bind:value={reach}
      />
    </div>
    {#if reach === 'some'}
      <div class="flex flex-wrap gap-x-5 gap-y-2">
        {#each apps as app (app.name)}
          <label class="flex items-center gap-2">
            <input type="checkbox" value={app.name} bind:group={some} />
            {app.name}
          </label>
        {/each}
      </div>
    {/if}
  </div>
  <div class="space-y-2">
    <p class="font-semibold" aria-hidden="true">{t('How long should it work?')}</p>
    <div class="w-fit">
      <Choice label={t('How long should it work?')} options={periods} bind:value={hours} />
    </div>
  </div>
  <div class="space-y-2">
    <p class="font-semibold" aria-hidden="true">{t('IP addresses of visitors')}</p>
    <div class="w-fit">
      <Choice
        label={t('IP addresses of visitors')}
        options={Object.entries(visitors).map(([value, { label }]) => ({ value, label }))}
        bind:value={() => addresses, (value) => (addresses = value as Schemas['ShareAddresses'])}
      />
    </div>
    {#if addresses === 'full'}
      <Notice kind="warning">
        {t('IP addresses are personal data. Whoever has the link sees those of all visitors.')}
      </Notice>
    {:else}
      <p class="text-muted-foreground">{visitors[addresses].text}</p>
    {/if}
  </div>
{/snippet}

{#snippet row(share: Share)}
  <li class="space-y-2 rounded-card border p-4">
    <p class="flex flex-wrap items-center gap-x-3 gap-y-1">
      <Badge name={badge(share.state)} />
      <span title={formatExact(share.expires)}>
        {share.state === 'expired'
          ? t('Waits for a code to work again')
          : t('Stops working {expires}', { expires: formatAway(share.expires) })}
      </span>
    </p>
    <p class="text-muted-foreground wrap-anywhere">
      {share.apps.length ? t('Only {apps}', { apps: share.apps.join(', ') }) : t('All applications')}
      · {t('made by {person}, {date}', { person: share.creator, date: formatExact(share.created) })}
    </p>
    <p class="text-muted-foreground">{visitors[share.addresses].text}</p>
    <p class="wrap-anywhere">
      {#if share.device}
        {t('Used on {device}, {address}, last seen {seen}', {
          device: share.device.name,
          address: share.device.address,
          seen: formatAway(share.device.seen),
        })}
      {:else}
        {t('Not used on any device yet')}
      {/if}
    </p>
    <div class="flex flex-wrap gap-2">
      {#if share.device}
        <Button variant="outline" onclick={() => (asking = { share, what: 'release' })}>
          {t('Release the device')}
        </Button>
      {/if}
      <Button variant="outline" onclick={() => (asking = { share, what: 'revoke' })}>
        {t('Withdraw')}
      </Button>
    </div>
  </li>
{/snippet}

{#if created}
  <Once
    title={t('Your new link')}
    secret={created}
    about={t('It is shown only once. It works on the first device that uses it, so do not use it yourself.')}
    onclose={() => (created = '')}
  />
{/if}
{#if asking}
  {const release = $derived(asking.what === 'release')}
  <Confirm
    title={release ? t('Release the device?') : t('Withdraw this link?')}
    action={release ? t('Release the device') : t('Withdraw')}
    onclose={() => (asking = undefined)}
    onconfirm={confirmed}
  >
    <p>
      {release
        ? t('The present device stops working right away. The next one that uses the link takes its place.')
        : t('Whoever uses it stops seeing the traffic right away. This cannot be undone.')}
    </p>
  </Confirm>
{/if}
