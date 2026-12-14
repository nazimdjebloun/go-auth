import { docs } from 'collections/server';
import { loader, multiple } from 'fumadocs-core/source';
import { icons } from 'lucide-react';
import { createElement } from 'react';
import { docsContentRoute, docsImageRoute, docsRoute, gitConfig } from './shared';
import { openapi, openapiSource } from './openapi';

// Brand marks lucide-react doesn't ship (it only has generic UI icons, no
// logos) — used for the OAuth provider pages in the sidebar. `currentColor`
// on github lets it follow the sidebar's text color in both themes; google's
// mark is inherently four-color and stays fixed.
const brandIcons: Record<string, string> = {
  github:
    '<path fill="currentColor" d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0 0 24 12c0-6.63-5.37-12-12-12z"/>',
  google:
    '<path fill="#4285F4" d="M23.52 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.44 3.58v3h3.86c2.26-2.09 3.63-5.17 3.63-8.82z"/><path fill="#34A853" d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09C3.26 21.3 7.31 24 12 24z"/><path fill="#FBBC05" d="M5.27 14.29c-.24-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.98-3.09z"/><path fill="#EA4335" d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"/>',
};

// See https://fumadocs.dev/docs/headless/source-api for more info
export const source = loader({
  baseUrl: docsRoute,
  source: multiple({
    docs: docs.toFumadocsSource(),
    openapi: await openapiSource(),
  }),
  plugins: [openapi.loaderPlugin()],
  icon(icon) {
    if (!icon) return undefined;
    if (icon in brandIcons) {
      return createElement('svg', {
        key: icon,
        viewBox: '0 0 24 24',
        width: 18,
        height: 18,
        dangerouslySetInnerHTML: { __html: brandIcons[icon] },
      });
    }
    const Icon = icons[icon as keyof typeof icons];
    if (!Icon) {
      console.warn(`[icon] Unknown icon detected: ${icon}.`);
      return undefined;
    }
    return createElement(Icon, { key: icon });
  },
});

export function getPageImageUrl(page: (typeof source)['$inferPage']) {
  const segments = [...page.slugs, 'image.png'];

  return {
    segments,
    url: '/' + [page.locale, ...docsImageRoute.split('/'), ...segments].filter(Boolean).join('/'),
  };
}

export function getPageMarkdownUrl(page: (typeof source)['$inferPage']) {
  const segments = [...page.slugs, 'content.md'];

  return {
    segments,
    url: '/' + [page.locale, ...docsContentRoute.split('/'), ...segments].filter(Boolean).join('/'),
  };
}

export async function getLLMText(page: (typeof source)['$inferPage']) {
  if (page.type === 'openapi') {
    // Generated API pages have no Markdown body: name the route and point to
    // the document, which holds the schemas.
    const routes = (page.data.getOpenAPIPageProps().operations ?? [])
      .map((op) => `- \`${op.method.toUpperCase()} ${op.path}\``)
      .join('\n');
    const text = page.data.structuredData.contents.map((item) => item.content).join('\n\n');
    return `# ${page.data.title} (${page.url})

${routes}

${text}

Request and response schemas: https://github.com/${gitConfig.user}/${gitConfig.repo}/blob/${gitConfig.branch}/openapi/openapi.json`;
  }

  const processed = await page.data.getText('processed');

  return `# ${page.data.title} (${page.url})

${processed}`;
}
