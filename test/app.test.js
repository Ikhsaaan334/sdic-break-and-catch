'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const { createApp } = require('../src/app');

// A fresh random token per run: tests never need a real credential.
const TOKEN = crypto.randomUUID();
let server;
let baseUrl;

before(async () => {
  server = createApp({ adminToken: TOKEN });
  await new Promise((resolve) => server.listen(0, resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server.closeAllConnections();
  server.close();
});

function createPost(body, authorization) {
  const headers = { 'Content-Type': 'application/json' };
  if (authorization) headers.Authorization = authorization;
  return fetch(`${baseUrl}/posts`, { method: 'POST', headers, body: JSON.stringify(body) });
}

// Sends the text as is, for a body that JSON.stringify could never produce.
function postRawText(body) {
  return fetch(`${baseUrl}/posts`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` },
    body,
  });
}

test('GET /health answers ok', async () => {
  const res = await fetch(`${baseUrl}/health`);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { status: 'ok' });
});

test('POST /posts without a token is rejected', async () => {
  const res = await createPost({ title: 'No token' });
  assert.equal(res.status, 401);
});

test('POST /posts with a wrong token is rejected', async () => {
  const res = await createPost({ title: 'Wrong token' }, `Bearer ${crypto.randomUUID()}`);
  assert.equal(res.status, 401);
});

test('POST /posts with the token creates a post that can be read back', async () => {
  const res = await createPost({ title: 'Hello', content: 'First post' }, `Bearer ${TOKEN}`);
  assert.equal(res.status, 201);
  const created = await res.json();
  assert.equal(created.title, 'Hello');

  const read = await fetch(`${baseUrl}/posts/${created.id}`);
  assert.equal(read.status, 200);
  assert.deepEqual(await read.json(), created);
});

test(
  'POST /posts with a body far over the size limit is refused, and the server keeps working',
  { timeout: 15000 },
  async () => {
    // 5 MB to a 100 KB limit, with the right token: the limit is what has to refuse it. The client
    // goes on writing after the answer, like an attacker would, so it sees the 400 or, if the
    // connection is dropped first, only that.
    const outcome = await new Promise((resolve) => {
      const req = http.request(
        `${baseUrl}/posts`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` },
        },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode));
          res.on('close', () => resolve('connection dropped'));
          res.on('error', () => resolve('connection dropped'));
        },
      );
      req.on('error', () => resolve('connection dropped'));
      req.end(`{"title":"${'x'.repeat(5 * 1024 * 1024)}"}`);
    });
    assert.ok(outcome === 400 || outcome === 'connection dropped', `unexpected outcome: ${outcome}`);
    assert.equal((await fetch(`${baseUrl}/posts`)).status, 200);
  },
);

test('POST /posts without a title is rejected', async () => {
  const res = await createPost({ content: 'Missing title' }, `Bearer ${TOKEN}`);
  assert.equal(res.status, 400);
});

test('POST /posts with a body that is not JSON is rejected with 400', async () => {
  const before = await (await fetch(`${baseUrl}/posts`)).json();
  const res = await postRawText('{"title": ');
  assert.equal(res.status, 400);

  // The refused request created nothing.
  assert.deepEqual(await (await fetch(`${baseUrl}/posts`)).json(), before);
});

test('POST /posts with a very long title stores the title exactly as sent', async () => {
  // About 65,000 characters: long, but under the 100 KB limit for the whole body.
  const title = 'A very long title. '.repeat(3250).trim();
  const res = await createPost({ title }, `Bearer ${TOKEN}`);
  assert.equal(res.status, 201);
  assert.equal((await res.json()).title, title);
});

test('the app refuses to start without a token', () => {
  assert.throws(() => createApp({ adminToken: '' }), /ADMIN_TOKEN/);
});
