'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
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

test('POST /posts without a title is rejected', async () => {
  const res = await createPost({ content: 'Missing title' }, `Bearer ${TOKEN}`);
  assert.equal(res.status, 400);
});

test('the app refuses to start without a token', () => {
  assert.throws(() => createApp({ adminToken: '' }), /ADMIN_TOKEN/);
});
