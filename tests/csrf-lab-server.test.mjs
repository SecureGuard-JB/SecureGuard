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

test('public victim and attacker services use their HTTPS origins and a cross-site cookie', async () => {
  const origins = {
    publicVictimOrigin: 'https://victim.example.org/',
    publicAttackerOrigin: 'https://attacker.example.net/',
  };
  const publicVictim = createCsrfLabServers(origins);
  const publicAttacker = createCsrfLabServers(origins);
  await publicVictim.listen({ victimPort: 0, mode: 'victim' });
  await publicAttacker.listen({ attackerPort: 0, mode: 'attacker' });
  try {
    const victimLocal = 'http://127.0.0.1:' + publicVictim.victim.address().port;
    const attackerLocal = 'http://127.0.0.1:' + publicAttacker.attacker.address().port;
    const attackerHealth = await fetch(attackerLocal + '/health');
    assert.deepEqual(await attackerHealth.json(), { status: 'ok', service: 'csrf-lab-attacker' });
    const login = await fetch(victimLocal + '/login', { method: 'POST' });
    assert.match(login.headers.get('set-cookie'), /HttpOnly; SameSite=None; Secure/);
    const victimPage = await fetch(victimLocal, { headers: { Cookie: login.headers.get('set-cookie').split(';')[0] } });
    assert.match(await victimPage.text(), /https:\/\/attacker\.example\.net\//);
    const attack = await fetch(attackerLocal + '/attack?mode=vulnerable&email=attacker%40evil.example');
    assert.match(await attack.text(), /https:\/\/victim\.example\.org\/vulnerable\/account\/email/);
    assert.match(attack.headers.get('content-security-policy'), /form-action https:\/\/victim\.example\.org/);
  } finally {
    await Promise.all([publicVictim.close(), publicAttacker.close()]);
  }
});

test('a new public service stays healthy while its HTTPS origins are being configured', async () => {
  const pending = createCsrfLabServers({ publicVictimOrigin: '', publicAttackerOrigin: '' });
  await pending.listen({ victimPort: 0, mode: 'victim' });
  try {
    const localAddress = 'http://127.0.0.1:' + pending.victim.address().port;
    assert.equal((await fetch(localAddress + '/health')).status, 200);
    const page = await fetch(localAddress);
    assert.equal(page.status, 503);
    assert.match(await page.text(), /CSRF_LAB_VICTIM_ORIGIN/);
  } finally {
    await pending.close();
  }
});
