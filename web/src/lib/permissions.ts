// SPDX-License-Identifier: AGPL-3.0-only
import { t } from './i18n';
/** What a program may do with a token, in words. The names are those of `access.rs`. */
export type Area = {
  label: string;
  text: string;
  view?: string;
  change?: string;
  /** What to call `change`, when that word would mislead. */
  verb?: string;
};

/** These can be limited to some applications. The server refuses that for the others. */
export const appAreas: Area[] = [
  {
    label: t('Applications'),
    text: t('Changing means turning protection on or off.'),
    view: 'apps:read',
    change: 'apps:mode',
  },
  { label: t('Rules'), text: t('What is looked for in requests.'), view: 'rules:read' },
  {
    label: t('IPs and countries'),
    text: t('Who may open the applications.'),
    view: 'access:read',
    change: 'access:write',
  },
  {
    label: t('Events'),
    text: t('Changing means deciding if it was a real visitor.'),
    view: 'events:read',
    change: 'events:write',
  },
  {
    label: t('Exceptions'),
    text: t('What is let through on purpose.'),
    view: 'exceptions:read',
    change: 'exceptions:write',
  },
  {
    label: t('Try a change'),
    text: t('Test a rule on requests from the past.'),
    change: 'replay',
    verb: t('Allow'),
  },
  {
    label: t('AI Advisor'),
    text: t('Ask about an event. It only gets to see what the token may view.'),
    change: 'advisor:ask',
    verb: t('Allow'),
  },
  {
    label: t('AI chat'),
    text: t('Ask in your own words. It only reads what the token may view.'),
    change: 'advisor:chat',
    verb: t('Allow'),
  },
];

export const serverAreas: Area[] = [
  {
    label: t('Configuration'),
    text: t('All settings, also those of applications and rules.'),
    view: 'config:read',
    change: 'config:write',
  },
  { label: t('Security check'), text: t('Look for ways around the protection.'), view: 'doctor:read' },
  { label: t('Audit log'), text: t('Who did what in the panel.'), view: 'audit:read' },
  {
    label: t('Backups'),
    text: t('Make, download, and restore them.'),
    change: 'backup:write',
    verb: t('Allow'),
  },
  {
    label: 'DNS',
    text: t('Domains and records at your DNS provider.'),
    view: 'dns:read',
    change: 'dns:write',
  },
  {
    label: t('Updates'),
    text: t('Look for new versions and prepare them.'),
    change: 'update:write',
    verb: t('Allow'),
  },
];

/** `none`, `view` or `change`. */
export type Level = string;

export const levels = ({ view, change, verb }: Area) => [
  { value: 'none', label: t('No') },
  ...(view ? [{ value: 'view', label: t('View') }] : []),
  ...(change ? [{ value: 'change', label: verb ?? t('Change') }] : []),
];

/** Someone who may change something can see it too. */
export const scopesOf = ({ view, change }: Area, level: Level): string[] =>
  [level === 'none' ? undefined : view, level === 'change' ? change : undefined].filter(
    (scope) => scope !== undefined,
  );

/** The other way around: `Events (view)`. Names this panel does not know stay as they are. */
export function describe(scopes: string[]): string[] {
  const left = new Set(scopes);
  const found = [...appAreas, ...serverAreas].flatMap(({ label, view, change, verb }) => {
    const may = [
      view && left.delete(view) ? t('view') : '',
      change && left.delete(change) && !verb ? t('change') : '',
    ].filter(Boolean);
    const allowed = verb && change && scopes.includes(change);
    if (allowed) return [label];
    return may.length ? [`${label} (${may.join(t(' and '))})`] : [];
  });
  return [...found, ...left];
}
