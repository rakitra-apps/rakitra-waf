// SPDX-License-Identifier: AGPL-3.0-only
import { t } from './i18n';
/** A status always has a symbol and a text, not only a color (UI-03). */
const [good, attention, bad, neutral, note] = [
  'text-success',
  'text-warning',
  'text-danger',
  'text-muted-foreground',
  'text-info',
];

export const badges = {
  block: { symbol: '●', text: t('Protect'), color: good },
  detect: { symbol: '◐', text: t('Detect'), color: attention },
  off: { symbol: '○', text: t('Disabled'), color: neutral },
  offline: { symbol: '✕', text: t('Offline'), color: bad },
  blocked: { symbol: '⊘', text: t('Blocked'), color: bad },
  flagged: { symbol: '⚑', text: t('Flagged'), color: attention },
  active: { symbol: '●', text: t('Active'), color: good },
  stopped: { symbol: '✕', text: t('Stopped'), color: bad },
  reset: { symbol: '◐', text: t('Waiting for new password'), color: attention },
  disabled: { symbol: '○', text: t('Disabled'), color: neutral },
  expired: { symbol: '○', text: t('Expired'), color: neutral },
  revoked: { symbol: '○', text: t('Revoked'), color: neutral },
  succeeded: { symbol: '✓', text: t('Succeeded'), color: good },
  refused: { symbol: '✕', text: t('Refused'), color: attention },
  denied: { symbol: '⊘', text: t('Not permitted'), color: bad },
  critical: { symbol: '✕', text: t('Critical'), color: bad },
  high: { symbol: '▲', text: t('High'), color: bad },
  medium: { symbol: '⚠', text: t('Medium'), color: attention },
  low: { symbol: '○', text: t('Low'), color: neutral },
  info: { symbol: 'ℹ', text: t('Info'), color: note },
  ok: { symbol: '✓', text: t('Passed'), color: good },
  ready: { symbol: '✓', text: t('Ready to block'), color: good },
  review: { symbol: '⚑', text: t('Needs review'), color: attention },
  waiting: { symbol: '◐', text: t('Collecting data'), color: neutral },
  spike: { symbol: '⚠', text: t('Block spike'), color: attention },
  upstream: { symbol: '✕', text: t('Upstream down'), color: bad },
  recovered: { symbol: '✓', text: t('Recovered'), color: good },
  networks: { symbol: '⚠', text: 'Cloudflare', color: attention },
  certificate: { symbol: '⚠', text: t('Certificate'), color: attention },
};

export type BadgeName = keyof typeof badges;

/** Values the server may add later are shown as neutral information. */
export const badge = (name: string): BadgeName => (name in badges ? (name as BadgeName) : 'info');
