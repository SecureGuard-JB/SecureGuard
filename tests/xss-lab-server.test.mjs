import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createXssLabServer } from '../scripts/xss-lab-server.mjs';

let server;
let base;

before(async () => {
  server = createXssLabServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  base = 'http://127.0.0.1:' + server.address().port;
});

after(async () => {
  await new Promise(resolve => server.close(resolve));
});

test('fake board serves two isolated browser views', async () => {
  const response = await fetch(base);
  assert.equal(response.status, 200);
  const html = await response.text();
  assert.match(html, /sandbox="allow-scripts" src="\/render\/vulnerable"/);
  assert.match(html, /sandbox="allow-scripts" src="\/render\/secure"/);
  assert.match(html, /댓글 저장 후 비교/);
  assert.match(response.headers.get('content-security-policy'), /script-src 'self'/);
  const health = await fetch(base + '/health');
  assert.deepEqual(await health.json(), { status: 'ok', service: 'xss-lab' });
});

test('posted comment is stored by HTTP server and rendered differently', async () => {
  const payload = '<img src=x onerror=alert("XSS")>';
  const save = await fetch(base + '/comments', {
    method: 'POST',
    redirect: 'manual',
    headers: { Origin: base, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ comment: payload }),
  });
  assert.equal(save.status, 303);
  assert.equal(save.headers.get('location'), '/');

  const vulnerable = await fetch(base + '/render/vulnerable');
  const vulnerableHtml = await vulnerable.text();
  assert.match(vulnerableHtml, /<img src=x onerror=alert\("XSS"\)>/);
  assert.match(vulnerable.headers.get('content-security-policy'), /sandbox allow-scripts/);
  assert.doesNotMatch(vulnerable.headers.get('content-security-policy'), /allow-same-origin/);
  assert.match(vulnerable.headers.get('content-security-policy'), /connect-src 'none'/);

  const secure = await fetch(base + '/render/secure');
  const secureHtml = await secure.text();
  assert.match(secureHtml, /&lt;img src=x onerror=alert\(&quot;XSS&quot;\)&gt;/);
  assert.doesNotMatch(secureHtml, /<img src=x onerror=/);

  const board = await fetch(base);
  const boardHtml = await board.text();
  assert.match(boardHtml, /&lt;img src=x onerror=/);
  assert.doesNotMatch(boardHtml, /<img src=x onerror=/);
});

test('cross-origin and oversized comment posts are rejected', async () => {
  const foreign = await fetch(base + '/comments', {
    method: 'POST',
    headers: { Origin: 'http://127.0.0.1:9999', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ comment: 'bad' }),
  });
  assert.equal(foreign.status, 403);
  const tooLong = await fetch(base + '/comments', {
    method: 'POST',
    headers: { Origin: base, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ comment: 'x'.repeat(1001) }),
  });
  assert.equal(tooLong.status, 400);
});

test('public HTTPS origin is accepted behind a reverse proxy', async () => {
  const deployed = createXssLabServer({ publicOrigin: 'https://xss.example.org/' });
  await new Promise(resolve => deployed.listen(0, '127.0.0.1', resolve));
  try {
    const localAddress = 'http://127.0.0.1:' + deployed.address().port;
    const accepted = await fetch(localAddress + '/comments', {
      method: 'POST', redirect: 'manual',
      headers: { Origin: 'https://xss.example.org', 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ comment: 'public test' }),
    });
    assert.equal(accepted.status, 303);
    const rejected = await fetch(localAddress + '/comments', {
      method: 'POST',
      headers: { Origin: localAddress, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ comment: 'wrong origin' }),
    });
    assert.equal(rejected.status, 403);
  } finally {
    await new Promise(resolve => deployed.close(resolve));
  }
});
