// SPDX-License-Identifier: AGPL-3.0-only
import type { Schemas } from './api/client';
import { t } from './i18n';
import { said } from './server-text';

type Finding = Schemas['Finding'];
type Words = {
  title: string;
  /** What to do in this panel. The server explains it for the configuration file. */
  fix?: string;
  /** The part of the application where that is, and its name there. */
  tab?: [path: string, label: string];
  /** What the server saw only repeats the title. */
  plain?: boolean;
};

/** Titles of `doctor.rs`. What is not here is shown as the server says it. */
const words: Record<string, Words> = {
  'The upstream uses a public address': {
    title: t('Attackers may reach your application directly'),
    fix: t('Let the firewall of the application accept only the IP of this server, or use a private network. Then try to open the address from another computer. It should not answer.'),
  },
  'The upstream is also open to the network': {
    title: t('Your application also answers without protection'),
    fix: t('Let the application listen on 127.0.0.1 only, or close its port in the firewall.'),
  },
  'The domain points straight at the upstream': {
    title: t('The domain skips the protection'),
    fix: t('Change the DNS of the domain, so that it points to this server.'),
  },
  'Client IP headers can be forged': {
    title: t('Visitors can pretend to have another IP'),
    fix: t('Under “Trusted proxies”, keep only the addresses of the CDN or proxy that is really in front of this server.'),
    tab: ['proxy', t('Connection')],
  },
  'There seems to be a proxy that is not trusted yet': {
    title: t('All visitors seem to have the same IP'),
    fix: t('Add the addresses of your CDN or proxy under “Trusted proxies”.'),
    tab: ['proxy', t('Connection')],
  },
  'The panel is open without TLS outside of the VPN': {
    title: t('The panel is open without encryption outside of the VPN'),
    fix: t('Under Remote access, choose the address of this server in the VPN, or close it there.'),
  },
  'The panel cannot be opened in the VPN': {
    title: t('The panel cannot be opened in the VPN'),
    fix: t('Turn on the VPN on this server, or choose another address under Remote access. It is tried again by itself.'),
  },
  'No HTTPS': {
    title: t('The connection is not encrypted'),
    fix: t('Turn on HTTPS. A free certificate can be requested for you.'),
    tab: ['tls', 'HTTPS'],
    plain: true,
  },
  'HTTP is not redirected to HTTPS': {
    title: t('Visitors can stay on the unencrypted address'),
    fix: t('Turn on “Send visitors to HTTPS”.'),
    tab: ['tls', 'HTTPS'],
  },
  'HSTS is not enabled': {
    title: t('Browsers do not remember to use HTTPS'),
    fix: t('Turn on “Make browsers remember HTTPS” once HTTPS has worked well for a while.'),
    tab: ['tls', 'HTTPS'],
  },
  Certificate: {
    title: t('The certificate needs attention'),
    fix: t('Look at what went wrong, or install another certificate.'),
    tab: ['tls', 'HTTPS'],
  },
  'The upstream certificate is not verified': {
    title: t('Nobody checks if this is your real application'),
    fix: t('Tell which authority signed the certificate of the application, and turn on “Verify its certificate”.'),
    tab: ['proxy', t('Connection')],
  },
  'Protection is off': {
    title: t('This application is not protected'),
    fix: t('Turn protection on. Start with only recording if you are not sure.'),
    tab: ['', 'overview'],
  },
  'Attacks are only recorded': {
    title: t('Attacks are recorded, but not blocked'),
    fix: t('Look at “Ready to block?” under Protection, and then start to block.'),
    tab: ['', 'overview'],
  },
  'Requests pass when inspection fails': {
    title: t('Requests get in when they cannot be checked'),
    fix: t('Turn off “Let requests through when inspection fails”.'),
    tab: ['detection', t('Detection')],
  },
  'The DNS provider cannot be used': { title: t('The DNS provider refuses the token') },
  'New addresses of Cloudflare are not trusted yet': { title: t('New addresses of Cloudflare are not trusted yet') },
  'A domain does not lead to this server': { title: t('A domain does not lead to this server') },
  'A DNS record shows the address of this server': { title: t('A DNS record shows the address of this server') },
  'DNS could not be checked': { title: t('DNS could not be checked') },
  'No attack detectors are active': { title: t('Nothing looks for attacks') },
  'Exceptions expiring soon': {
    title: t('An exception ends soon'),
    fix: t('Extend it under Activity, Exceptions, if real visitors still need it.'),
  },
  'The panel sign-in page is open to every address': {
    title: t('Anyone can open the sign-in page of this panel'),
  },
  'Upstream is not exposed': { title: t('No way around the protection was found') },
  'Client IP': { title: t('Visitors cannot fake their IP') },
  TLS: { title: t('HTTPS is set up well') },
  Mode: { title: t('Attacks are blocked') },
  Storage: { title: t('Events can be stored') },
  'Remote access': { title: t('Opening this panel from elsewhere') },
};

/** The part of an application where a finding can be solved. */
export function findingPage(title: string, app: string): string | undefined {
  const tab = words[title]?.tab;
  return tab && `/apps/${encodeURIComponent(app)}${tab[0] && `/${tab[0]}`}`;
}

export const urgency = {
  critical: { title: t('Fix now'), symbol: '✕', color: 'text-danger' },
  medium: { title: t('Better to fix'), symbol: '⚠', color: 'text-warning' },
  info: { title: t('Good to know'), symbol: 'ℹ', color: 'text-info' },
} as const;
export type Urgency = keyof typeof urgency;

export type Problem = Words & {
  level: string;
  impact: string;
  /** Where it was seen. The application is absent when it is about the whole server. */
  places: { app?: string; evidence: string }[];
};

/** The same problem in several applications is one problem with several places. */
export function group(findings: Finding[]): Problem[] {
  const problems = new Map<string, Problem>();
  for (const { level, title, app, evidence, impact, fix } of findings) {
    const key = [level, title, impact, fix].join('\n');
    const found = problems.get(key) ?? {
      fix: said(fix ?? ''),
      ...words[title],
      title: words[title]?.title ?? said(title),
      level,
      impact: said(impact ?? ''),
      places: [],
    };
    found.places.push({ app: app ?? undefined, evidence: words[title]?.plain ? '' : said(evidence) });
    problems.set(key, found);
  }
  return [...problems.values()];
}
