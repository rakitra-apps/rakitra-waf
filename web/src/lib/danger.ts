// SPDX-License-Identifier: AGPL-3.0-only
/** When an attack is serious enough for an alarm. Everyone chooses that in their own browser. */
import type { Request } from './watch.svelte';
import { stored } from './stored';
import { detectorNames } from './rules';
import { t } from './i18n';

export type Standard = {
  on: boolean;
  /** An attack reached the application, because it was only recorded. */
  passed: boolean;
  /** Score of one request. Zero when it does not matter. */
  score: number;
  /** Attacks within a minute. Zero when it does not matter. */
  many: number;
  /** Kinds of attacks that do not count. */
  ignored: string[];
};
export type Reason = 'passed' | 'score' | 'many';

export const defaults: Standard = { on: true, passed: true, score: 10, many: 20, ignored: [] };
export const MINUTE = 60_000;
const KEY = 'live-danger';

/** What can count as an attack. The others are about answers, or are limits. */
export const attackNames: Record<string, string> = {
  ...Object.fromEntries(
    Object.entries(detectorNames).filter(
      ([name]) => !['data_leak', 'error_leak', 'malformed_body'].includes(name),
    ),
  ),
  custom: t('Custom rules'),
  rule_set: t('Rule packages'),
};

/** A number that was typed, or the usual one when it is none. */
const count = (value: unknown, usual: number) =>
  typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.round(value) : usual;

export function loadStandard(): Standard {
  try {
    const found = JSON.parse(stored.get(KEY) ?? '{}') as Partial<Standard>;
    return {
      on: found.on ?? defaults.on,
      passed: found.passed ?? defaults.passed,
      score: count(found.score, defaults.score),
      many: count(found.many, defaults.many),
      ignored: Array.isArray(found.ignored) ? found.ignored.map(String) : [],
    };
  } catch {
    return { ...defaults };
  }
}

export const saveStandard = (standard: Standard) => stored.set(KEY, JSON.stringify(standard));

export const counts = (request: Request, standard: Standard) =>
  standard.on && request.attack && !standard.ignored.includes(request.category ?? '');

/** Why this request is dangerous, if it is. `recent` has the times of the attacks that count. */
export function danger(
  request: Request,
  recent: number[],
  standard: Standard,
): Reason | undefined {
  if (!counts(request, standard)) return undefined;
  if (standard.passed && request.action !== 'blocked') return 'passed';
  if (standard.score > 0 && request.score >= standard.score) return 'score';
  const within = recent.filter((time) => time > request.time - MINUTE && time <= request.time);
  if (standard.many > 0 && within.length >= standard.many) return 'many';
  return undefined;
}
