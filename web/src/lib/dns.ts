// SPDX-License-Identifier: AGPL-3.0-only
import type { Schemas } from './api/client';
import { nameLocale, t } from './i18n';

type Kind = { about: string; value: string; example: string };

/** The types that people use most. Others only have their name. */
export const recordKinds: Record<string, Kind> = {
  A: { about: t('Leads a name to an IPv4 address.'), value: t('IPv4 address'), example: '203.0.113.7' },
  AAAA: { about: t('Leads a name to an IPv6 address.'), value: t('IPv6 address'), example: '2001:db8::7' },
  CNAME: { about: t('Makes a name follow another name.'), value: t('Target name'), example: 'server.example.com' },
  MX: { about: t('Says which server receives email for this name.'), value: t('Mail server'), example: 'mail.example.com' },
  TXT: { about: t('Holds a text, for example to prove that a domain is yours or for SPF and DKIM.'), value: t('Text'), example: 'v=spf1 -all' },
  NS: { about: t('Lets other name servers answer for this name.'), value: t('Name server'), example: 'ns1.example.com' },
  CAA: { about: t('Says who may issue certificates for this domain.'), value: t('Value'), example: '' },
  SRV: { about: t('Says at which server and port a service is found.'), value: t('Value'), example: '' },
  PTR: { about: t('Leads an address back to a name.'), value: t('Target name'), example: 'server.example.com' },
};

const units = [['day', 86_400], ['hour', 3600], ['minute', 60], ['second', 1]] as const;

/** `5 min`. One second means that the provider chooses. */
export function formatTtl(seconds: number, unitDisplay: 'short' | 'long' = 'short'): string {
  if (seconds === 1) return t('Automatic');
  const [unit, size] = units.find(([, size]) => seconds % size === 0) ?? units[3];
  return new Intl.NumberFormat(nameLocale, { style: 'unit', unit, unitDisplay }).format(seconds / size);
}

/** `['shop', '.example.com']`, so that the part that differs stands out. */
export function splitName(name: string, zone: string): [string, string] {
  const end = `.${zone}`;
  return name.endsWith(end) ? [name.slice(0, -end.length), end] : [name, ''];
}

/** Usual times that the provider accepts. The present one is always there. */
export function ttlChoices(limits: Schemas['DnsTtl'], present: number): number[] {
  const usual = [60, 300, 600, 1800, 3600, 18_000, 86_400, limits.usual, limits.min];
  const possible = usual.filter((one) => one >= limits.min && one <= limits.max && one > 1);
  const all = [...(limits.automatic ? [1] : []), ...possible, present];
  return [...new Set(all)].sort((a, b) => a - b);
}
