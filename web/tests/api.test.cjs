'use strict';
/**
 * HTTP API endpoint tests — spins up the server on a random port.
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const { server } = require('../server.js');
const { AGENTS, publicAgent } = require('../lib/agents.cjs');

let baseUrl;

function get(urlPath) {
  return new Promise((resolve, reject) => {
    http
      .get(`${baseUrl}${urlPath}`, res => {
        let body = '';
        res.on('data', d => (body += d));
        res.on('end', () => {
          try {
            resolve({ status: res.statusCode, body: JSON.parse(body) });
          } catch {
            resolve({ status: res.statusCode, body });
          }
        });
      })
      .on('error', reject);
  });
}

function post(urlPath, payload) {
  const data = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    const req = http.request(
      `${baseUrl}${urlPath}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) },
      },
      res => {
        let body = '';
        res.on('data', d => (body += d));
        res.on('end', () => {
          try {
            resolve({ status: res.statusCode, body: JSON.parse(body) });
          } catch {
            resolve({ status: res.statusCode, body });
          }
        });
      },
    );
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

before(
  () =>
    new Promise(resolve => {
      server.listen(0, () => {
        baseUrl = `http://localhost:${server.address().port}`;
        resolve();
      });
    }),
);

after(() => new Promise(resolve => server.close(resolve)));

describe('GET /api/agents', () => {
  // agent-roles.test.cjs pins publicAgent() to fixtures/agent-public.golden.json byte for byte, so
  // the route serving exactly that payload pins its ids, ordered skills, UI fields and categories.
  it('returns 200 with the public agent payload', async () => {
    const { status, body } = await get('/api/agents');
    assert.equal(status, 200);
    assert.deepEqual(body, JSON.parse(JSON.stringify(Object.values(AGENTS).map(publicAgent))));
  });
});

describe('POST /api/session/local', () => {
  it('400 when repoPath missing', async () => {
    const { status } = await post('/api/session/local', {});
    assert.equal(status, 400);
  });

  it('400 for non-existent path', async () => {
    const { status, body } = await post('/api/session/local', { repoPath: '/does/not/exist' });
    assert.equal(status, 400);
    assert.ok(body.error);
  });

  it('200 with sessionId for valid path', async () => {
    const { status, body } = await post('/api/session/local', { repoPath: os.tmpdir() });
    assert.equal(status, 200);
    assert.ok(body.sessionId);
    assert.ok(body.repoPath);
  });
});

describe('GET /api/fs/browse', () => {
  it('200 with entries for valid directory (defaults to homedir)', async () => {
    const { status, body } = await get('/api/fs/browse');
    assert.equal(status, 200);
    assert.ok(Array.isArray(body.entries));
  });

  it('200 with entries for an explicit path', async () => {
    const { status, body } = await get(`/api/fs/browse?path=${encodeURIComponent(os.tmpdir())}`);
    assert.equal(status, 200);
    assert.ok(Array.isArray(body.entries));
  });

  it('400 for a non-directory path', async () => {
    const { status } = await get('/api/fs/browse?path=/etc/hosts');
    assert.equal(status, 400);
  });
});

describe('GET /api/report (missing)', () => {
  it('404 for unknown report', async () => {
    const { status } = await get('/api/report/bad-session/bad-agent/0/md');
    assert.equal(status, 404);
  });
});
