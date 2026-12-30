// SPDX-License-Identifier: AGPL-3.0-only
import nimbus, { defineConfig as defineNimbusConfig } from '@cloudflare/nimbus-docs';
import { tableScroll } from '@cloudflare/nimbus-docs/markdown';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'astro/config';
import { alerts, diagrams } from './src/markdown/plugins';

const docs = defineNimbusConfig({
  site: 'https://waf.rakitra.app',
  title: 'Rakitra WAF',
  description:
    'A self-hosted web application firewall that you are not afraid to switch to block mode. Free and open source.',
  locale: 'en',
  github: 'https://github.com/rakitra-apps/rakitra-waf',
  socialImageAlt: 'Rakitra WAF, a self-hosted web application firewall',
  sidebar: {
    items: [{ autogenerate: { directory: 'docs' } }],
    indexDisplay: 'overview-leaf',
    overviewLabel: 'Overview',
    defaultCollapsed: true,
  },
});

export default defineConfig({
  output: 'static',
  vite: {
    plugins: [tailwindcss()],
    // The logo, the world map, and the pictures come from other folders of the repository.
    server: { fs: { allow: ['..'] } },
  },
  prefetch: { prefetchAll: true, defaultStrategy: 'hover' },
  integrations: [
    nimbus(docs, {
      // docs/ uses the callouts of GitHub, see src/markdown/plugins.ts.
      admonitions: false,
      // The pages are .md, so there are no components in them.
      validateMdx: false,
      markdown: { mdastPlugins: [diagrams], hastPlugins: [tableScroll(), alerts] },
    }),
  ],
});
