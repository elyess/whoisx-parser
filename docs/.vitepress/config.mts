import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig } from 'vitepress';

const pkg = JSON.parse(
  readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), '../../package.json'), 'utf8'),
) as { version: string };

export default defineConfig({
  title: 'whoisx-parser',
  description: 'Zero-dependency TypeScript parser for WHOIS text and RDAP JSON',
  base: '/whoisx-parser/',
  cleanUrls: true,
  lastUpdated: true,

  head: [['meta', { name: 'theme-color', content: '#3b82f6' }]],

  themeConfig: {
    siteTitle: 'whoisx-parser',

    search: {
      provider: 'local',
    },

    nav: [
      { text: 'Guide', link: '/guide/getting-started', activeMatch: '/guide/' },
      { text: 'API', link: '/api/', activeMatch: '/api/' },
      { text: 'Reference', link: '/reference/registries', activeMatch: '/reference/' },
      {
        text: 'Ecosystem',
        items: [
          { text: 'WhoisX Overview', link: '/guide/ecosystem' },
          { text: 'whoisx (umbrella) ↗', link: 'https://github.com/elyess/whoisx' },
          { text: 'whoisx-client Docs ↗', link: 'https://elyess.github.io/whoisx-client/' },
          { text: 'whoisx-client GitHub ↗', link: 'https://github.com/elyess/whoisx-client' },
        ],
      },
      {
        text: `v${pkg.version}`,
        items: [
          { text: 'Versions & Changelog', link: '/versions/' },
          { text: 'npm ↗', link: 'https://www.npmjs.com/package/whoisx-parser' },
          { text: 'Releases ↗', link: 'https://github.com/elyess/whoisx-parser/releases' },
        ],
      },
    ],

    sidebar: {
      '/guide/': [
        {
          text: 'Guide',
          items: [
            { text: 'Getting Started', link: '/guide/getting-started' },
            { text: 'Examples', link: '/guide/examples' },
            { text: 'WhoisX & whoisx-client', link: '/guide/ecosystem' },
          ],
        },
      ],
      '/api/': [
        {
          text: 'API Reference',
          items: [
            { text: 'Parse Functions', link: '/api/' },
            { text: 'Low-Level Helpers', link: '/api/helpers' },
            { text: 'Types & Errors', link: '/api/types' },
          ],
        },
      ],
      '/reference/': [
        {
          text: 'Reference',
          items: [
            { text: 'Supported Registries & Dialects', link: '/reference/registries' },
            { text: 'Dates, Status & Availability', link: '/reference/normalization' },
          ],
        },
      ],
      '/versions/': [
        {
          text: 'Releases',
          items: [{ text: 'Versions & Changelog', link: '/versions/' }],
        },
      ],
    },

    socialLinks: [
      { icon: 'github', link: 'https://github.com/elyess/whoisx-parser' },
      { icon: 'npm', link: 'https://www.npmjs.com/package/whoisx-parser' },
    ],

    editLink: {
      pattern: 'https://github.com/elyess/whoisx-parser/edit/main/docs/:path',
      text: 'Edit on GitHub',
    },

    footer: {
      message:
        'MIT License (<a href="https://github.com/elyess/whoisx-parser/blob/main/LICENSE">LICENSE</a>). Companion client: <a href="https://elyess.github.io/whoisx-client/">whoisx-client</a>.',
      copyright: 'Copyright © 2025-2026 Elyess Zouaghi',
    },
  },
});
