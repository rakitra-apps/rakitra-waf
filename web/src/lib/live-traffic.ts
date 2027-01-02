// SPDX-License-Identifier: AGPL-3.0-only
import { attackNames } from './danger';
import { categoryNames } from './statistics';
import type { Request } from './watch.svelte';
import { t } from './i18n';

/** What was found in a request. */
export const kindOf = ({ category }: Request): string =>
  (category && (attackNames[category] ?? categoryNames[category])) ||
  (category === 'api' ? t('API protection') : t('Something suspicious'));
