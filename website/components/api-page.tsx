'use client';

import { createOpenAPIPage } from 'fumadocs-openapi/ui';

// The routes run on cookies, CSRF tokens and an allowed origin, so a
// playground on the docs site could not call anybody's server. The pages show
// the requests, responses and code samples instead.
export const OpenAPIPage = createOpenAPIPage({
  playground: { enabled: false },
});
