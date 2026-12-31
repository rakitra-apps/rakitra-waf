<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Where visitors reach this server. New DNS records lead there. -->
<script lang="ts">
  import { untrack } from 'svelte';
  import ArrowRight from '@lucide/svelte/icons/arrow-right';
  import MapPin from '@lucide/svelte/icons/map-pin';
  import Radar from '@lucide/svelte/icons/radar';
  import Waypoints from '@lucide/svelte/icons/waypoints';
  import { api, ask, message, type Schemas } from '$lib/api/client';
  import Review, { type Send } from '$lib/components/review.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Load from '$lib/components/ui/load.svelte';
  import Notice from '$lib/components/ui/notice.svelte';
  import Section from '$lib/components/ui/section.svelte';
  import Tags from '$lib/components/ui/tags.svelte';
  import Title from '$lib/components/ui/title.svelte';
  import { Resource } from '$lib/resource.svelte';
  import { t } from '$lib/i18n';

  let addresses = $state<string[]>([]);
  let filled = false;
  const dns = new Resource(async () => {
    const found = await ask(api.GET('/api/v1/dns'));
    // What someone typed stays when this is loaded again.
    untrack(() => {
      if (!filled) addresses = [...found.addresses];
      filled = true;
    });
    return found;
  });
  let busy = $state<'detect' | 'save'>();
  let error = $state('');
  let done = $state('');
  let detected = $state(false);
  let plan = $state.raw<Schemas['Plan']>();
  let send = $state.raw<Send>();

  async function attempt(what: NonNullable<typeof busy>, work: () => Promise<void>) {
    busy = what;
    error = done = '';
    detected = false;
    try {
      await work();
    } catch (problem) {
      error = message(problem);
    } finally {
      busy = undefined;
    }
  }

  const detect = () =>
    attempt('detect', async () => {
      const { found } = await ask(api.GET('/api/v1/dns/addresses'));
      if (found.length) {
        addresses = found;
        detected = true;
      } else error = t('The address could not be found. Enter it yourself. Your hosting provider shows it.');
    });

  function save(event: SubmitEvent) {
    event.preventDefault();
    const wanted = $state.snapshot(addresses);
    void attempt('save', async () => {
      const step: Send = (step) =>
        ask(api.POST('/api/v1/dns', { body: { addresses: wanted, ...step } }));
      plan = await step({ dry_run: true, accept_loosening: false });
      send = step;
    });
  }
</script>

<Title
  text={t('Addresses of this server')}
  about={t('The public IP addresses where visitors reach this server. New DNS records lead here.')}
/>
{#if done}<Notice kind="success" class="mb-4">{done}</Notice>{/if}
{#if error}<Notice kind="danger" class="mb-4">{error}</Notice>{/if}
<Load resource={dns}>
  {#snippet children()}
    <div class="grid items-start gap-4 lg:grid-cols-[3fr_2fr]">
      <form onsubmit={save}>
        <Section
          icon={MapPin}
          title={t('Public IP addresses')}
          about={t('Usually one IPv4 address, and an IPv6 address if your server has one.')}
        >
          <Tags
            label={t('Public IPs')}
            hint={t('Not a private address such as 10.0.0.5 or 192.168.1.5. The internet cannot reach those.')}
            placeholder="203.0.113.7"
            bind:value={addresses}
          />
          {#if detected}
            <Notice kind="info">
              {t('This is how the internet sees this server. Compare it with the address at your hosting provider, then save.')}
            </Notice>
          {/if}
          <div class="flex flex-wrap justify-end gap-2">
            <Button variant="outline" disabled={Boolean(busy)} onclick={detect}>
              <Radar class="size-4" aria-hidden="true" />{busy === 'detect' ? t('Looking…') : t('Find automatically')}
            </Button>
            <Button type="submit" disabled={Boolean(busy)}>{t('Review and save')}</Button>
          </div>
        </Section>
      </form>
      <Section
        icon={Waypoints}
        title={t('What this is for')}
        about={t('When you add an application, its domain gets these records:')}
      >
        {#if addresses.length}
          <ul class="space-y-2" aria-label={t('Example')}>
            {#each addresses as address (address)}
              <li class="flex flex-wrap items-center gap-2 rounded-control border bg-background p-3 font-mono text-xs/5">
                <span class="rounded-md bg-border/60 px-2">{address.includes(':') ? 'AAAA' : 'A'}</span>
                <span>shop.example.com</span>
                <ArrowRight class="size-3.5 text-muted-foreground" aria-hidden="true" />
                <span class="wrap-anywhere">{address}</span>
              </li>
            {/each}
          </ul>
        {:else}
          <p class="rounded-control border border-dashed p-3 text-muted-foreground">
            {t('Enter an address to see an example.')}
          </p>
        {/if}
        <p class="text-muted-foreground">{t('Records that exist already do not change when you save here.')}</p>
      </Section>
    </div>
  {/snippet}
</Load>

{#if plan && send}
  <Review
    title={t('Addresses of this server')}
    {plan}
    {send}
    onclose={() => (plan = undefined)}
    ondone={async (text) => {
      done = text;
      await dns.refresh();
    }}
  />
{/if}
