'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const Ajv = require('ajv/dist/2020').default;
const { METHODS } = require('../scripts/http-api-reference.cjs');

const PUBLIC = path.join(__dirname, '../public');
const read = name => fs.readFileSync(path.join(PUBLIC, name), 'utf8');
const SPECS = { http: 'openapi.json', mcp: 'mcp-openapi.json' };
const operations = spec =>
  Object.entries(spec.paths).flatMap(([address, item]) =>
    METHODS.filter(method => item[method]).map(method => ({ address, method, ...item[method] })),
  );
/** Every value of a flag that says yes to something, wherever it is in an example. */
const consents = value =>
  value && typeof value === 'object'
    ? Object.entries(value).flatMap(([key, item]) =>
        /^(?:confirm|consent|optIn|authorized|writeback)/i.test(key) ? [item] : consents(item),
      )
    : [];

/** Runs the page's script with a stand-in for Swagger UI and answers what it was started with. */
async function explorer({ search = '', access = { local: true }, failing = false, agrees } = {}) {
  const status = { hidden: false, textContent: 'Loading…' };
  const tabs = [];
  let started = null;
  vm.runInNewContext(read('api-explorer.js'), {
    URL,
    URLSearchParams,
    location: { search, href: `http://127.0.0.1:3000/api-explorer.html${search}` },
    window: {
      SwaggerUIBundle: options => (started = options),
      confirm: question => agrees(question),
    },
    document: {
      getElementById: () => status,
      querySelector: selector => ({ setAttribute: () => tabs.push(selector) }),
    },
    fetch: async url => ({
      ok: !failing,
      status: failing ? 401 : 200,
      json: async () => (url === '/api/access' ? access : JSON.parse(read(url.slice(1)))),
    }),
  });
  for (let turn = 0; turn < 20 && !started; turn++) await new Promise(setImmediate);
  return { started, status, tabs };
}

describe('Feature: the OpenAPI documents of the API explorer', () => {
  for (const [name, file] of Object.entries(SPECS))
    it(`Scenario: Given ${file}, when it is read, then ids are unique, areas are declared, and each example is valid and agrees to nothing`, () => {
      const spec = JSON.parse(read(file));
      const all = operations(spec);
      assert.ok(all.length > 70, `${all.length} operations`);
      assert.equal(new Set(all.map(operation => operation.operationId)).size, all.length);
      const areas = new Set(spec.tags.map(tag => tag.name));
      const ajv = new Ajv({ strict: false, validateFormats: false });
      for (const { address, method, tags, parameters = [], requestBody, responses } of all) {
        const where = `${method} ${address}`;
        assert.ok(tags.length === 1 && areas.has(tags[0]), where);
        assert.ok(Object.keys(responses).length > 0, where);
        assert.deepEqual(
          parameters.filter(parameter => parameter.in === 'path').map(({ name: id }) => id),
          [...address.matchAll(/\{(\w+)\}/g)].map(match => match[1]),
          where,
        );
        const body = requestBody?.content['application/json'];
        if (!body) continue;
        const given = consents(body.example);
        assert.ok(!given.includes(true), `${where}: an example agrees to something`);
        // An MCP tool takes only true as a consent, so an example without it is refused on purpose.
        if (name === 'mcp' && given.length) continue;
        const valid = ajv.compile(body.schema);
        // This one would replace everything that is saved, so its example is refused until it is edited.
        if (where === 'put /api/model-preferences') {
          assert.equal(valid(body.example), false, where);
          continue;
        }
        assert.ok(valid(body.example), `${where}: ${ajv.errorsText(valid.errors)}`);
      }
    });
});

describe('Feature: the API explorer page', () => {
  it('Scenario: Given a local Workbench, when the page opens, then it shows the endpoints with their permission and without the hosted ones', async () => {
    const { started, status, tabs } = await explorer();
    const shown = operations(started.spec);
    assert.ok(shown.length > 190);
    assert.ok(!shown.some(operation => operation.tags.includes('Hosted web app')));
    assert.ok(!started.spec.tags.some(tag => tag.name === 'Hosted web app'));
    const scan = started.spec.paths['/api/security-scanner/scans'].post;
    assert.match(scan.description, /^\*\*Permission:\*\* `review`\./);
    assert.equal(started.validatorUrl, null);
    assert.equal(status.hidden, true);
    assert.deepEqual(tabs, ['[data-spec="http"]']);
  });

  it('Scenario: Given the web app, when the page opens, then the hosted endpoints are there too', async () => {
    const { started } = await explorer({ access: {} });
    assert.ok(operations(started.spec).some(({ tags }) => tags.includes('Hosted web app')));
  });

  it('Scenario: Given spec= in the address, when the page opens, then only the two known documents can be chosen', async () => {
    const mcp = await explorer({ search: '?spec=mcp' });
    assert.ok(mcp.started.spec.paths['/api/mcp#start_scan']);
    for (const search of ['?spec=https://example.com/x.json', '?spec=constructor', '?url=x'])
      assert.deepEqual((await explorer({ search })).tabs, ['[data-spec="http"]'], search);
  });

  it('Scenario: Given a request, when it is executed, then an MCP call gets the Accept header its transport needs, and any other but a GET is sent only after a yes', async () => {
    const asked = [];
    let answer = false;
    const { started } = await explorer({ agrees: question => (asked.push(question), answer) });
    const send = (method, address) => {
      const url = `http://127.0.0.1:3000${address}`;
      return started.requestInterceptor({ url, method, headers: { accept: '*/*' } });
    };
    assert.deepEqual(
      { ...send('POST', '/api/mcp#start_scan').headers },
      { Accept: 'application/json, text/event-stream' },
    );
    assert.deepEqual({ ...send('GET', '/api/agents').headers }, { accept: '*/*' });
    assert.deepEqual(asked, []);
    const address = '/api/issue-trackers/github/settings?organization=none';
    for (const refused of [send('DELETE', address), send('POST', '/api/mcp-other')])
      await assert.rejects(refused.userFetch(), /Not sent/);
    assert.ok(asked[0].startsWith(`Send DELETE ${address}?`), asked[0]);
    answer = true;
    assert.equal(send('DELETE', address).userFetch, undefined);
    assert.equal(asked.length, 3);
  });

  it('Scenario: Given a document that cannot be read, when the page opens, then it says so', async () => {
    const { started, status } = await explorer({ failing: true });
    assert.equal(started, null);
    assert.match(status.textContent, /could not load/);
  });
});
