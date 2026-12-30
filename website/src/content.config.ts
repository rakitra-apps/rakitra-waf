// SPDX-License-Identifier: AGPL-3.0-only
import { docsCollection } from '@cloudflare/nimbus-docs/content';
import { defineCollection } from 'astro:content';
import { z } from 'astro/zod';

export const collections = {
  docs: defineCollection(
    docsCollection({
      schemaFields: {
        /** The file in the repository that the page comes from, for "Edit page". */
        source: z.string(),
      },
    }),
  ),
};
