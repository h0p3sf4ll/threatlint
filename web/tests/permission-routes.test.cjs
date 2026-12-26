'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { METHODS, PAGE, SPEC, expected } = require('../scripts/http-api-reference.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { createDesktopAccess } = require('../lib/desktop-access.cjs');
const { createMcpServer } = require('../lib/mcp.cjs');
const permissions = require('../lib/permissions.cjs');
const rbac = require('../lib/rbac.cjs');
const {
  registerOrganizationIntegrationRoutes,
} = require('../lib/routes/organization-integrations.cjs');

/**
 * Every /api route of the Workbench by the permission it needs. A * marks a route that uses a
 * credential: a saved connection, a sign-in at another service, or a key the request brings. Add a new
 * route here, and decide both; then describe it in public/openapi.json.
 */
const ROUTES = {
  read: `
    GET /api/config
    GET /api/semgrep/engine
    GET /api/servicenow/settings
    GET /api/semgrep/settings
    GET /api/setup/status
    GET /api/agents
    GET /api/skills
    GET /api/examples/fp-review
    GET /api/examples/runtime
    GET /api/fs/browse
    GET /api/sessions
    GET /api/session/:id
    GET /api/session/:id/reports
    GET /api/report/:sessionId/:agentId/:ts/onepager
    GET /api/report/:sessionId/:agentId/:ts/:fmt
    GET /api/codex/login
    GET /api/model-preferences
    GET /api/organization-model
    PUT /api/model-preferences
    GET /api/ui-preferences
    PUT /api/ui-preferences
    GET /api/scm/providers
    GET /api/runtime/scans
    GET /api/runtime/scans/:id
    GET /api/runtime/scans/:id/export
    GET /api/metrics/preferences
    POST /api/metrics/preferences
    GET /api/metrics/schema
    GET /api/metrics/sources
    GET /api/trackers
    GET /api/metrics/trackers
    GET /api/trackers/servicenow-avit/aggregate
    GET /api/metrics/overview
    POST /api/metrics/query
    GET /api/metrics/export
    GET /api/dashboards
    GET /api/help
    GET /api/conversations
    GET /api/conversations/:id
    DELETE /api/conversations/:id
    GET /api/sidekick/orgs
    GET /api/sidekick/loadouts
    GET /api/sidekick/runs
    GET /api/sidekick/runs/:id/rows
    GET /api/sidekick/runs/:id/workbook
    GET /api/sidekick/trends
    GET /api/sidekick/actions
    GET /api/sidekick/jobs/:id
    GET /api/scan-import
    GET /api/scan-import/:id
    GET /api/issue-trackers/:id/settings
    GET /api/scanners
    GET /api/scanners/:tool/settings
    GET /api/triage/scanner-tuning
    GET /api/security-scanner/scans
    GET /api/security-scanner/scans/:id
    GET /api/detect-xshell/scans
    GET /api/detect-2shell/scans
    GET /api/detect-xshell/scans/:id
    GET /api/detect-2shell/scans/:id
    GET /api/detect-xshell/scans/:id/report
    GET /api/detect-2shell/scans/:id/report
    GET /api/intelligence/overview
    GET /api/intelligence/findings/:id
    GET /api/intelligence/composites/:id
    GET /api/library/reports
    GET /api/library/findings
    GET /api/library/facets
    GET /api/library/reports/:id
    GET /api/library/reports/:id/:format
    GET /api/shared-library
    POST /api/shared-library/code
    POST /api/shared-library/verify
    POST /api/shared-library/consent
    POST /api/shared-library/sign-out
    POST /api/shared-library/sync
    POST /api/shared-library/dismiss
    POST /api/shared-library/sign-in
    POST /api/shared-library/sign-in/open
    POST /api/shared-library/sign-in/cancel
    POST /api/shared-library/sign-in/confirm
    POST /api/shared-library/welcome
    POST /api/shared-library/organizations/refresh
    POST /api/shared-library/organizations/create
    POST /api/shared-library/organizations/accept
    POST /api/shared-library/organizations/decline
    POST /api/shared-library/organizations/open
    POST /api/shared-library/organizations/leave
    POST /api/shared-library/organizations/not-now
    GET /api/shared-library/members
    GET /api/shared-library/github-access
    GET /api/organization/changes
    GET /api/organization/decisions
    GET /api/organization/decisions/:report
    GET /api/working-copies/:report
    GET /api/access
    GET /api/management/issue-sources
    GET /api/management/connections
    GET /api/management/connections/import/:source
    GET /api/management/findings
    GET /api/management/audit
    GET /api/mcp
    POST /api/launch
    POST /api/launch/link
  `,
  review: `
    POST /api/scan-import *
    POST /api/design-inputs
    DELETE /api/design-inputs/:id
    GET /api/aws/login *
    POST /api/aws/login *
    DELETE /api/aws/login *
    POST /api/models *
    GET /api/lmstudio/models *
    POST /api/session/local
    POST /api/session/clone *
    DELETE /api/session/:id/reports/:reportId
    POST /api/codex/login *
    DELETE /api/codex/login *
    GET /api/scm/connections *
    POST /api/scm/reconnect *
    POST /api/scm/connections *
    DELETE /api/scm/connections/:id
    GET /api/scm/connections/:id/repositories *
    GET /api/scm/connections/:id/branches *
    POST /api/scm/checkout *
    POST /api/runtime/scans *
    POST /api/runtime/scans/:id/cancel
    POST /api/runtime/auth/browser/start *
    POST /api/runtime/auth/browser/:id/finish *
    POST /api/trackers/servicenow-avit/aggregate *
    POST /api/trackers/servicenow-avit/items *
    GET /api/trackers/servicenow-avit/context-values *
    POST /api/trackers/:id/sync *
    POST /api/dashboards
    PUT /api/dashboards/:id
    DELETE /api/dashboards/:id
    POST /api/triage/scanner-tuning
    POST /api/servicenow/attach-review *
    POST /api/servicenow/close-false-positive *
    POST /api/semgrep/false-positive/matches *
    POST /api/semgrep/false-positive/ignore *
    GET /api/sidekick/owner *
    POST /api/sidekick/loadouts
    DELETE /api/sidekick/loadouts/:name
    DELETE /api/sidekick/runs/:id
    POST /api/sidekick/branches *
    POST /api/sidekick/import *
    POST /api/sidekick/owner-cache/clear
    POST /api/sidekick/actions/purge
    POST /api/sidekick/avit/search *
    POST /api/sidekick/jobs *
    POST /api/sidekick/jobs/:id/cancel
    POST /api/scan-import/:id/cancel
    POST /api/scan-import/:id/upload *
    POST /api/scan-import/:id/servicenow *
    POST /api/scan-import/:id/scanner *
    POST /api/issue-trackers/:id/triage *
    POST /api/scanners/:tool/resolve *
    POST /api/security-scanner/scans *
    POST /api/security-scanner/scans/:id/cancel
    POST /api/security-scanner/scans/:id/fixes *
    POST /api/security-scanner/fixes/:id/apply
    POST /api/detect-xshell/scans *
    POST /api/detect-2shell/scans *
    POST /api/detect-xshell/scans/:id/cancel
    POST /api/detect-2shell/scans/:id/cancel
    POST /api/working-copies/:report
    POST /api/intelligence/sync
    POST /api/intelligence/ingestions
    POST /api/intelligence/findings/:id/reviews
    POST /api/intelligence/findings/resolve
    POST /api/intelligence/composites
    POST /api/intelligence/composites/:id/servicenow-preview
    POST /api/intelligence/developer-risk-preview
    DELETE /api/library/reports/:id
    POST /api/mcp *
    DELETE /api/mcp
    POST /api/management/connections/:id/activate *
  `,
  manageFindings: `
    POST /api/management/findings/pull *
    POST /api/management/findings/import *
    POST /api/management/findings/create *
    POST /api/management/findings/sync *
    POST /api/management/findings/:id/close *
  `,
  manageSettings: `
    GET /api/aws/profiles
    POST /api/aws/setup
    POST /api/servicenow/settings *
    POST /api/semgrep/settings *
    DELETE /api/issue-trackers/:id/settings
    POST /api/scanners/:tool/settings *
    POST /api/management/connections *
    POST /api/management/connections/connect *
    POST /api/management/connections/import/:source *
    POST /api/management/connections/:id/default
    DELETE /api/management/connections/:id
    POST /api/management/connections/:id/test *
  `,
  manageMembers: `
    POST /api/shared-library/organizations/delete
    POST /api/shared-library/members/find
    POST /api/shared-library/members/add
    POST /api/shared-library/members/invite
    POST /api/shared-library/members/revoke
    POST /api/shared-library/members/role
    POST /api/shared-library/members/remove
    POST /api/shared-library/github-access/connect
    POST /api/shared-library/github-access/role
    POST /api/shared-library/github-access/disconnect
  `,
};
/** Registered only on a computer with a shared library, for the open organization. */
const ORGANIZATION_ROUTES = {
  read: `
    GET /api/management/connections/:id/history
  `,
  manageSettings: `
    POST /api/management/connections/organization-model
    POST /api/management/connections/models *
  `,
};
/**
 * Every MCP tool by the route of the Workbench that does the same, whose permission it takes. One without
 * such a route (the page does it over the socket, or not at all) names the permission.
 */
const TOOLS = `
  list_agents GET /api/agents
  get_agent GET /api/agents
  list_skills GET /api/skills
  list_workspaces GET /api/sessions
  open_workspace POST /api/session/local
  clone_repository POST /api/session/clone
  get_workspace GET /api/session/:id
  read_file read
  find_files read
  search_files read
  inspect_git read
  list_findings GET /api/intelligence/overview
  get_finding GET /api/intelligence/findings/:id
  list_reports GET /api/session/:id/reports
  get_report GET /api/report/:sessionId/:agentId/:ts/:fmt
  save_report review
  delete_report DELETE /api/session/:id/reports/:reportId
  export_report GET /api/report/:sessionId/:agentId/:ts/:fmt
  get_model_providers GET /api/config
  list_models POST /api/models
  get_setup_status GET /api/setup/status
  sync_reports POST /api/intelligence/sync
  ingest_findings POST /api/intelligence/ingestions
  review_finding POST /api/intelligence/findings/:id/reviews
  resolve_findings POST /api/intelligence/findings/resolve
  correlate_findings POST /api/intelligence/composites
  get_composite GET /api/intelligence/composites/:id
  preview_composite_servicenow POST /api/intelligence/composites/:id/servicenow-preview
  preview_developer_risk POST /api/intelligence/developer-risk-preview
  list_source_providers GET /api/scm/providers
  list_sources GET /api/scm/connections
  connect_source POST /api/scm/connections
  reconnect_source POST /api/scm/reconnect
  disconnect_source DELETE /api/scm/connections/:id
  list_repositories GET /api/scm/connections/:id/repositories
  list_branches GET /api/scm/connections/:id/branches
  checkout_repository POST /api/scm/checkout
  start_xshell_scan POST /api/detect-xshell/scans
  list_xshell_scans GET /api/detect-xshell/scans
  get_xshell_scan GET /api/detect-xshell/scans/:id
  cancel_xshell_scan POST /api/detect-xshell/scans/:id/cancel
  start_avit_review review
  list_avit_reviews read
  get_avit_review read
  cancel_avit_review review
  start_scan POST /api/security-scanner/scans
  list_scans GET /api/security-scanner/scans
  get_scan GET /api/security-scanner/scans/:id
  cancel_scan POST /api/security-scanner/scans/:id/cancel
  propose_fix POST /api/security-scanner/scans/:id/fixes
  apply_fix POST /api/security-scanner/fixes/:id/apply
  start_review review
  list_reviews read
  get_review read
  cancel_review review
  start_scanner_review review
  ask_question review
  list_conversations GET /api/conversations
  get_conversation GET /api/conversations/:id
  post_scanner_review POST /api/scanners/:tool/resolve
  upload_design_inputs POST /api/design-inputs
  remove_design_inputs DELETE /api/design-inputs/:id
  import_scan_report POST /api/scan-import
  list_imports GET /api/scan-import
  get_import GET /api/scan-import/:id
  post_import_review POST /api/scan-import/:id/scanner
  triage_tickets POST /api/issue-trackers/:id/triage
  start_runtime_scan POST /api/runtime/scans
  list_runtime_scans GET /api/runtime/scans
  get_runtime_scan GET /api/runtime/scans/:id
  cancel_runtime_scan POST /api/runtime/scans/:id/cancel
  export_runtime_scan GET /api/runtime/scans/:id/export
  start_browser_signin POST /api/runtime/auth/browser/start
  finish_browser_signin POST /api/runtime/auth/browser/:id/finish
`;
const listed = routes =>
  Object.entries(routes).flatMap(([permission, text]) =>
    text
      .trim()
      .split('\n')
      .map(line => {
        const [method, route, credential] = line.trim().split(' ');
        return { method, route, permission, credential: credential === '*' };
      }),
  );
const LISTED = listed(ROUTES);
const key = ({ method, route }) => `${method} ${route}`;

/** A route registered for every method answers all the rest with 405. */
const EVERY_METHOD = 20;

function registered(stack, mount = '') {
  const found = new Set();
  const walk = stack => {
    for (const layer of stack) {
      if (layer.route) {
        const methods = Object.keys(layer.route.methods).map(name => name.toUpperCase());
        const named = methods.length > EVERY_METHOD ? ['GET', 'POST', 'DELETE'] : methods;
        for (const route of [layer.route.path].flat())
          if (`${mount}${route}`.startsWith('/api'))
            for (const method of named) found.add(`${method} ${mount}${route}`);
      } else if (layer.handle?.stack) walk(layer.handle.stack);
    }
  };
  walk(stack);
  return found;
}

describe('Feature: one permission table for the desktop and the web', () => {
  it('Scenario: Given every /api route the Workbench registers, when compared with the list, then each is listed once with the permission the table answers', async t => {
    const { workbench } = await startWorkbench(t);
    assert.deepEqual(
      [...registered(workbench.app.router.stack)].toSorted(),
      LISTED.map(key).toSorted(),
      'a new route needs a line in ROUTES: its permission, and whether it uses a credential',
    );
    for (const entry of LISTED)
      for (const route of [entry.route, `${entry.route.toUpperCase()}/`])
        assert.equal(
          permissions.requiredPermission(entry.method, route),
          entry.permission,
          `${entry.method} ${route}`,
        );
  });

  it('Scenario: Given the routes for the connections of the open organization, when compared with the lists, then each is there with the permission the table answers', () => {
    const mounted = [];
    registerOrganizationIntegrationRoutes(
      { use: (mount, router) => mounted.push(...registered(router.stack, mount)) },
      { configuration: {}, localConnections: async () => 0 },
    );
    const every = [...LISTED, ...listed(ORGANIZATION_ROUTES)];
    assert.notEqual(mounted.length, 0);
    assert.deepEqual(
      mounted.filter(route => !every.some(entry => key(entry) === route)),
      [],
    );
    for (const entry of listed(ORGANIZATION_ROUTES)) {
      assert.ok(mounted.includes(key(entry)), key(entry));
      assert.equal(permissions.requiredPermission(entry.method, entry.route), entry.permission);
    }
  });

  it('Scenario: Given the OpenAPI document, when compared with the lists, then it describes each route once, with its permission and whether it uses a credential, and docs/http-api.md is made from it', () => {
    const spec = JSON.parse(fs.readFileSync(SPEC, 'utf8'));
    const described = Object.entries(spec.paths).flatMap(([address, item]) =>
      METHODS.filter(method => item[method] && !item[method].tags.includes('Hosted web app')).map(
        method => {
          const { 'x-permission': permission, 'x-uses-credential': credential } = item[method];
          const route = address.replace(/\{(\w+)\}/g, ':$1');
          return `${method.toUpperCase()} ${route} ${permission}${credential ? ' *' : ''}`;
        },
      ),
    );
    assert.deepEqual(
      described.toSorted(),
      [...LISTED, ...listed(ORGANIZATION_ROUTES)]
        .map(entry => `${key(entry)} ${entry.permission}${entry.credential ? ' *' : ''}`)
        .toSorted(),
      'describe a new or changed route in web/public/openapi.json',
    );
    const page = fs.readFileSync(PAGE, 'utf8').replaceAll('\r\n', '\n');
    assert.ok(page === expected(page, spec), 'run npm --prefix web run docs:api');
  });

  it('Scenario: Given nobody signed in where a sign-in is required, when every listed route is checked, then every GET that uses no saved credential is answered and, of the rest, only what concerns the person and the setup link of their company', () => {
    const allowed = LISTED.filter(entry => permissions.allowedSignedOut(entry.method, entry.route));
    assert.deepEqual(
      LISTED.filter(entry => entry.method === 'GET' && !allowed.includes(entry)),
      LISTED.filter(
        entry =>
          entry.method === 'GET' &&
          entry.permission === 'review' &&
          // How the company's AWS sign-in is getting on, which the page follows from its start.
          entry.route !== '/api/aws/login',
      ),
    );
    assert.deepEqual(
      allowed
        .filter(entry => entry.method !== 'GET' && !entry.route.startsWith('/api/shared-library/'))
        .map(key),
      [
        'PUT /api/model-preferences',
        'PUT /api/ui-preferences',
        'POST /api/metrics/preferences',
        'POST /api/metrics/query',
        'POST /api/launch',
        'POST /api/launch/link',
        'POST /api/aws/setup',
      ],
    );
  });

  it('Scenario: Given a read route, when the list says it uses a credential, then this fails', () => {
    assert.deepEqual(
      LISTED.filter(entry => entry.permission === 'read' && entry.credential).map(key),
      [],
    );
  });

  it('Scenario: Given a saved ServiceNow connection and a model key, when every read GET is asked, then no service is called and no saved token is opened', async t => {
    const calls = [];
    const { api } = await startWorkbench(t, {
      env: {
        THREATLINT_SNOW_INSTANCE: 'https://example.service-now.com',
        THREATLINT_SNOW_CLIENT_ID: 'fixture-client',
        THREATLINT_SNOW_CLIENT_SECRET: 'fixture-secret',
        LMSTUDIO_API_KEY: 'fixture-key',
      },
      integrations: {
        fetchImpl: async url => {
          calls.push(String(url));
          throw new Error('no network');
        },
        threatlintCli: async args => {
          if (args.includes('token')) calls.push(args.join(' '));
          return { code: 1, stdout: '', stderr: '' };
        },
        sidekickCli: async () => ({ code: 0, stdout: '{}', stderr: '' }),
        semgrepEngineStatus: async () => ({}),
      },
    });
    for (const { method, route, permission } of LISTED)
      if (method === 'GET' && permission === 'read') await api(route.replaceAll(/:\w+/g, 'x'));
    assert.deepEqual(calls, []);
    // The same connection is used by a route that says so.
    await api('/api/trackers/servicenow-avit/context-values?field=repository&q=api');
    assert.notEqual(calls.length, 0);
  });

  it('Scenario: Given every MCP tool, when it is called, then it first asks for the permission of the route that does the same, and does nothing when that is refused', async () => {
    const asked = [];
    const refused = { error: 'Refused here.' };
    const server = createMcpServer({
      access: { toolRefusal: permission => asked.push(permission) && refused },
      store: { sessions: new Map() },
      ...Object.fromEntries(
        'intelligence reports workspaces reviews sources securityScanner scanImports designInputs runtime history conversations scannerBatch avitRuns twoShellFleet'
          .split(' ')
          .map(name => [name, Object.freeze({})]),
      ),
    });
    const tools = server._registeredTools;
    const needs = Object.fromEntries(
      TOOLS.trim()
        .split('\n')
        .map(line => {
          const [name, method, route] = line.trim().split(' ');
          if (route)
            assert.ok(
              LISTED.some(entry => key(entry) === `${method} ${route}`),
              line,
            );
          return [name, route ? permissions.requiredPermission(method, route) : method];
        }),
    );
    assert.deepEqual(
      Object.keys(tools).toSorted(),
      Object.keys(needs).toSorted(),
      'a new tool needs a line in TOOLS',
    );
    for (const [name, permission] of Object.entries(needs)) {
      const { isError, content } = await tools[name].handler({}, {});
      assert.deepEqual([isError, content[0].text], [true, refused.error], name);
      assert.deepEqual(asked.splice(0), [permission], name);
    }
  });

  it('Scenario: Given an MCP tool that only reads, when it is called signed out, with the open organization unknown and as a viewer, then only the viewer gets an answer', () => {
    const open = { name: 'Acme', role: 'viewer' };
    const codes = [
      { signedIn: () => false, scopeKnown: () => false },
      { signedIn: () => true, scopeKnown: () => false },
      { signedIn: () => true },
      {},
    ].map(
      state =>
        createDesktopAccess({ organization: () => open, ...state }).toolRefusal('read')?.code ??
        null,
    );
    assert.deepEqual(codes, ['sign_in_required', 'organization_unknown', null, null]);
  });

  it('Scenario: Given the gateway and the desktop, when they decide, then both take the table from permissions.cjs', () => {
    assert.equal(rbac.PERMISSIONS, permissions.PERMISSIONS);
    assert.equal(rbac.ROLES, permissions.ROLES);
    assert.equal(rbac.requiredPermission, permissions.requiredPermission);
    for (const file of ['rbac.cjs', 'desktop-access.cjs'])
      assert.match(
        fs.readFileSync(path.join(__dirname, '../lib', file), 'utf8'),
        /require\('\.\/permissions\.cjs'\)/,
        file,
      );
  });
});
