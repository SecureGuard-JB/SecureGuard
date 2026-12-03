import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createCsrfLabServers } from '../scripts/csrf-lab-server.mjs';

let lab;
let victimUrl;
let attackerUrl;
let cookie;
let token;

before(async () => {
  lab = createCsrfLabServers();
  ({ victimUrl, attackerUrl } = await lab.listen({ victimPort: 0, attackerPort: 0 }));
  const login = await fetch(`${victimUrl}/login`, { method: 'POST' });
  assert.equal(login.status, 200);
  cookie = login.headers.get('set-cookie').split(';')[0];
  assert.match(login.headers.get('set-cookie'), /HttpOnly; SameSite=Lax/);
  const account = await fetch(victimUrl, { headers: { Cookie: cookie } });
  token = (await account.text()).match(/name="csrf_token" value="([^"]+)"/)?.[1];
  assert.ok(token);
});

after(async () => {
  await lab.close();
});

test('two independent origins serve a victim account and an auto-submitting attacker form', async () => {
  assert.notEqual(new URL(victimUrl).origin, new URL(attackerUrl).origin);
  const page = await fetch(attackerUrl);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /취약한 서버 공격/);
  const attack = await fetch(`${attackerUrl}/attack?mode=vulnerable&email=attacker%40evil.example`);
  assert.equal(attack.status, 200);
  const html = await attack.text();
  assert.match(html, /document.getElementById\('attack'\).submit\(\)/);
  assert.match(html, new RegExp(`action="${victimUrl.replace(/[.*+?^\$\{\}()|[\]\\]/g, '\\$&')}/vulnerable/account/email"`));
  assert.equal(attack.headers.get('content-security-policy')?.includes(`form-action ${victimUrl}`), true);
});

test('a forged POST changes the fake account on vulnerable route', async () => {
  const result = await fetch(`${victimUrl}/vulnerable/account/email`, {
    method: 'POST',
    headers: { Cookie: cookie, Origin: attackerUrl, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'attacker@evil.example' }),
  });
  assert.equal(result.status, 200);
  assert.match(await result.text(), /CSRF 성공/);
  const account = await fetch(victimUrl, { headers: { Cookie: cookie } });
  assert.match(await account.text(), /attacker@evil.example/);
});

test('protected route rejects attacker origin and missing or wrong session token', async () => {
  for (const [origin, csrfToken] of [
    [attackerUrl, token],
    [victimUrl, ''],
    [victimUrl, 'wrong-token'],
  ]) {
    const response = await fetch(`${victimUrl}/protected/account/email`, {
      method: 'POST',
      headers: { Cookie: cookie, Origin: origin, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ email: 'blocked@evil.example', csrf_token: csrfToken }),
    });
    assert.equal(response.status, 403);
  }
  const account = await fetch(victimUrl, { headers: { Cookie: cookie } });
  assert.doesNotMatch(await account.text(), /blocked@evil.example/);
});

test('valid same-origin form with session-bound token changes email', async () => {
  const response = await fetch(`${victimUrl}/protected/account/email`, {
    method: 'POST',
    headers: { Cookie: cookie, Origin: victimUrl, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'student-new@secureguard.example', csrf_token: token }),
  });
  assert.equal(response.status, 200);
  assert.match(await response.text(), /정상 요청/);
});

test('unauthenticated mutations fail and health endpoint works', async () => {
  const mutation = await fetch(`${victimUrl}/vulnerable/account/email`, {
    method: 'POST',
    headers: { Origin: attackerUrl, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'attacker@evil.example' }),
  });
  assert.equal(mutation.status, 401);
  const health = await fetch(`${victimUrl}/health`);
  assert.deepEqual(await health.json(), { status: 'ok', service: 'csrf-lab' });
});
