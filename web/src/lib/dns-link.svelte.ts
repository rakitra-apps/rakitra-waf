// SPDX-License-Identifier: AGPL-3.0-only
import { api, ask, message, type Schemas } from './api/client';
import type { Settings } from './apps';
import { session } from './session.svelte';

/** Where domains lead, and what someone chose to do about it. */
export class DnsLinker {
  links = $state.raw<Schemas['DnsLinks']>();
  busy = $state(false);
  error = $state('');
  /** Makes the records that are missing. */
  add = $state(true);
  /** Domains whose present records may go. Nothing is replaced without this choice. */
  replace = $state<string[]>([]);
  proxied = $state(true);
  /** Only for the panel: to its address in the VPN. */
  vpn = $state(false);
  /** Whether the records were asked for. */
  tried = $state(false);
  #request?: Schemas['DnsLinkRequest'];
  #round = 0;

  readonly chosen = $derived(
    (this.links?.domains ?? []).filter(
      ({ domain, state }) =>
        (state === 'add' && this.add) || (state === 'elsewhere' && this.replace.includes(domain)),
    ),
  );
  /** Whether the provider of a new record has a proxy at all. */
  readonly proxiable = $derived(!this.vpn && this.chosen.some((link) => link.proxiable));
  /** Whether someone has to tell what is in front, because nobody here knows. */
  readonly unsure = $derived(
    this.links?.domains.some(({ state }) => state === 'manual' || state === 'failed') ?? true,
  );
  /** The proxy that the application has to trust. */
  readonly proxy = $derived.by(() => {
    const through = this.links?.domains.some(
      ({ state, proxied }) => proxied && (state === 'here' || state === 'unknown'),
    );
    return through || (this.proxiable && this.proxied) ? this.links?.proxy : undefined;
  });

  static readonly possible = () => session.can('dns:read');

  async #ask(work: () => Promise<Schemas['DnsLinks']>) {
    const round = ++this.#round;
    this.busy = true;
    this.error = '';
    try {
      const links = await work();
      return round === this.#round ? links : undefined;
    } catch (problem) {
      if (round === this.#round) this.error = message(problem);
    } finally {
      if (round === this.#round) this.busy = false;
    }
  }

  /** Changes nothing. */
  async check(domains: string[]) {
    this.tried = false;
    this.links = undefined;
    this.replace = [];
    if (!domains.length || !DnsLinker.possible()) return;
    const body = { domains, vpn: this.vpn, proxied: null, replace: [] };
    const links = await this.#ask(() => ask(api.POST('/api/v1/dns/check', { body })));
    if (!links) return;
    this.links = links;
    const open = links.domains.filter((link) => link.proxiable && link.state !== 'here');
    if (open.length) this.proxied = open.some((link) => link.proxied);
  }

  /** Makes the records that were chosen. The same again after a failure. */
  async make() {
    if (!this.tried) {
      if (!this.chosen.length || !session.can('dns:write')) return;
      this.#request = {
        domains: this.chosen.map((link) => link.domain),
        vpn: this.vpn,
        proxied: this.proxiable ? this.proxied : null,
        replace: this.chosen.flatMap((link) => (link.state === 'elsewhere' ? link.before : [])),
      };
    }
    const body = this.#request;
    if (!body) return;
    this.tried = true;
    const done = await this.#ask(() => ask(api.POST('/api/v1/dns/link', { body })));
    if (!done) return;
    const others = this.links?.domains ?? [];
    const domains = others.map((old) => done.domains.find((one) => one.domain === old.domain) ?? old);
    this.links = { domains, proxy: done.proxy ?? this.links?.proxy };
  }
}

/** Trusts a proxy, next to those that are there. A header for another proxy stays. */
export function trust(client_ip: Settings['client_ip'], proxy?: Schemas['DnsProxy'] | null) {
  if (!proxy) return client_ip;
  const old = client_ip.trusted_proxies;
  return {
    header: old.length ? client_ip.header : proxy.header,
    trusted_proxies: [...new Set([...old, ...proxy.networks])],
  };
}

/** Domains with records that Rakitra WAF made. Nobody is bothered when that is not known. */
export async function madeFor(domains: string[]): Promise<Schemas['DnsPlan'] | undefined> {
  if (!domains.length || !session.can('dns:write')) return;
  try {
    const plan = await ask(api.POST('/api/v1/dns/unlink', { body: { domains, dry_run: true } }));
    return plan.changes.length ? plan : undefined;
  } catch {
    return;
  }
}
