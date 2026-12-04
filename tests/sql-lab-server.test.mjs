import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createSqlLabServer } from '../scripts/sql-lab-server.mjs';

let server;
let base;

before(async () => {
  server = createSqlLabServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
});

test('independent lab serves its own login page and health endpoint', async () => {
  const page = await fetch(base);
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.match(html, /<form action="\/login" method="post">/);
  assert.match(html, /<link rel="stylesheet" href="\/style.css">/);
  const style = await fetch(`${base}/style.css`);
  assert.equal(style.status, 200);
  assert.match(style.headers.get('content-type'), /text\/css/);
  assert.ok((await style.text()).length > 0);
  const health = await fetch(`${base}/health`);
  assert.deepEqual(await health.json(), { status: 'ok', service: 'sql-lab' });
});

test('browser form and direct JSON requests execute the vulnerable SQL on fake data', async () => {
  const normal = await fetch(`${base}/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'student' }),
  });
  assert.equal(normal.status, 401);
  assert.deepEqual((await normal.json()).rows, []);

  const attack = "admin' OR '1'='1";
  const direct = await fetch(`${base}/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: attack }),
  });
  assert.equal(direct.status, 200);
  const result = await direct.json();
  assert.equal(result.rows[0].name, 'admin');
  assert.equal(result.success, true);
  assert.match(result.query, /OR '1'='1/);

  const form = await fetch(`${base}/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ username: attack }),
  });
  assert.equal(form.status, 200);
  const html = await form.text();
  assert.match(html, /로그인 성공/);
  assert.match(html, /admin 계정으로 접속이 허용되었습니다/);
  assert.match(html, /admin&#39; OR &#39;1&#39;=&#39;1/);
});

test('main site can read direct lab responses through an explicit CORS origin', async () => {
  const origin = 'http://localhost:3000';
  const preflight = await fetch(`${base}/login`, {
    method: 'OPTIONS', headers: { Origin: origin, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type' },
  });
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get('access-control-allow-origin'), origin);
  assert.equal(preflight.headers.get('access-control-allow-methods'), 'POST');

  const response = await fetch(`${base}/login`, {
    method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify({ username: "admin' OR '1'='1" }),
  });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('access-control-allow-origin'), origin);
  assert.equal((await response.json()).success, true);

  const blocked = await fetch(`${base}/login`, { method: 'OPTIONS', headers: { Origin: 'https://unrelated.example' } });
  assert.equal(blocked.status, 403);
  assert.equal(blocked.headers.get('access-control-allow-origin'), null);
});
