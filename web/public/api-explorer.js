'use strict';

// The API explorer: Swagger UI over the two OpenAPI documents of this Workbench, /openapi.json (written
// by hand, checked against the routes) and /mcp-openapi.json (made from the MCP tools). It is served by
// the Workbench because the Workbench answers only its own origin. launch-secret.js adds the launch
// secret inside fetch, so neither the page nor the curl command it shows contains it.
(() => {
  const SPECS = { http: '/openapi.json', mcp: '/mcp-openapi.json' };
  const HOSTED = 'Hosted web app';
  const METHODS = ['get', 'post', 'put', 'patch', 'delete'];
  const asked = new URLSearchParams(location.search).get('spec');
  const name = Object.hasOwn(SPECS, asked ?? '') ? asked : 'http';
  const status = document.getElementById('explorer-status');

  async function json(url) {
    const response = await (window.ThreatlintProfile?.fetch || fetch)(url);
    if (!response.ok) throw new Error(`${url} answered ${response.status}`);
    return response.json();
  }

  /** Shows each operation's permission, and leaves out what this Workbench does not serve. */
  function prepare(spec, local) {
    for (const [path, item] of Object.entries(spec.paths)) {
      for (const method of METHODS) {
        const operation = item[method];
        if (!operation) continue;
        if (local && operation.tags.includes(HOSTED)) {
          delete item[method];
          continue;
        }
        const permission = operation['x-permission'];
        if (!permission) continue;
        const credential = operation['x-uses-credential']
          ? ' Uses a saved connection, a sign-in or a key you send.'
          : '';
        operation.description = [
          `**Permission:** \`${permission}\`.${credential}`,
          operation.description,
        ]
          .filter(Boolean)
          .join('\n\n');
      }
      if (!METHODS.some(method => item[method])) delete spec.paths[path];
    }
    if (local) {
      spec.tags = spec.tags.filter(tag => tag.name !== HOSTED);
      // Only hosted endpoints take a token.
      delete spec.components?.securitySchemes;
    }
    return spec;
  }

  /** The filter box searches addresses and summaries too; Swagger UI's own reads only the area's name. */
  function opsFilter(areas, phrase) {
    const words = phrase.toLowerCase().split(/\s+/).filter(Boolean);
    return areas
      .map((area, tag) =>
        area.update('operations', operations =>
          operations.filter(operation => {
            const text = [
              tag,
              operation.get('method'),
              operation.get('path'),
              operation.getIn(['operation', 'summary']),
            ]
              .join(' ')
              .toLowerCase();
            return words.every(word => text.includes(word));
          }),
        ),
      )
      .filter(area => area.get('operations').size > 0);
  }

  /**
   * Swagger UI passes each request through here before it sends it. An MCP call gets the Accept header
   * that its transport needs; an MCP tool asks through its own arguments (`confirm` and the like). Any
   * other request that can change something is sent only after a yes: some act at once, with nothing to
   * fill in.
   */
  function requestInterceptor(request) {
    const { pathname, search } = new URL(request.url, location.href);
    const method = request.method.toUpperCase();
    if (pathname === '/api/mcp' && method === 'POST') {
      delete request.headers.accept;
      request.headers.Accept = 'application/json, text/event-stream';
    } else if (
      method !== 'GET' &&
      !window.confirm(
        `Send ${method} ${pathname}${search}?\n\nThis is a real request and can change or delete data.`,
      )
    )
      // In place of the request itself. Swagger UI cannot show a request whose interceptor throws.
      request.userFetch = async () => {
        throw new Error('Not sent: you did not confirm the request.');
      };
    return request;
  }

  async function start() {
    document.querySelector(`[data-spec="${name}"]`).setAttribute('aria-current', 'page');
    // A launch link opened on this page is exchanged for the secret first.
    await window.ThreatlintLaunch?.ready;
    const [spec, access] = await Promise.all([json(SPECS[name]), json('/api/access')]);
    window.SwaggerUIBundle({
      spec: prepare(spec, access.local === true),
      dom_id: '#explorer',
      deepLinking: true,
      docExpansion: 'list',
      defaultModelsExpandDepth: -1,
      filter: true,
      plugins: [{ fn: { opsFilter } }],
      requestInterceptor,
      // Nothing is sent to a validator on the internet.
      validatorUrl: null,
    });
    status.hidden = true;
  }

  start().catch(() => {
    status.textContent =
      'The API explorer could not load. Check that Threatlint is running and that you are signed in, then reload this page.';
  });
})();
