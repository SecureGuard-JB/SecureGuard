import test from 'node:test';
import assert from 'node:assert/strict';
import { htmlDocument, nosqlValueError, parseRequestValue, runNoSql, runSql, sandboxShapeErrors } from '../lib/sandbox.ts';
import { loadSqlEngine, sandboxErrorsFor } from '../lib/sandbox-check.ts';
import { validateMission } from '../lib/mission-engine.ts';
import { maskName, missionStatsPipeline, rankingPipeline } from '../lib/stats-pipelines.ts';
import { seedMissions } from './helpers/seed.mjs';

const mission = id => seedMissions.find(m => m.missionId === id);

test('every seed mission with a sandbox really behaves as described (sample, normal, variant)', async () => {
  const withSandbox = seedMissions.filter(m => m.sandbox);
  assert.equal(withSandbox.length, seedMissions.length, 'every mission now runs for real');
  for (const m of withSandbox) {
    const { errors, mission: clean } = validateMission(m);
    assert.deepEqual(errors, [], m.missionId);
    assert.deepEqual(await sandboxErrorsFor(clean), [], m.missionId);
    assert.deepEqual(clean.sandbox, m.sandbox, `${m.missionId} sandbox is kept by the validator`);
  }
});

test('SQL Injection runs real SQL on a throwaway SQLite database', async () => {
  const SQL = await loadSqlEngine();
  const sb = mission('injection').sandbox;
  const run = (input, secure = false) => runSql(SQL, sb, input, secure);
  // classic bypasses really return rows
  for (const input of ["admin' OR '1'='1", "admin' --", "' OR 1=1 --", "' UNION SELECT id, name, role, memo FROM users --"]) assert.equal(run(input).success, true, input);
  assert.equal(run("' UNION SELECT id, name, role, memo FROM users --").rows.length, 3);
  // normal / broken input does not
  assert.equal(run('student').success, false);
  const broken = run("it's");
  assert.equal(broken.success, false);
  assert.match(broken.error, /syntax error/);
  // the patched query binds the input as data
  const safe = run("admin' OR '1'='1", true);
  assert.equal(safe.success, false);
  assert.equal(safe.rows.length, 0);
  assert.match(safe.query, /name = \? AND password = \?/);
  // a second statement after ; is never executed (driver without multi-statement support)
  assert.equal(run("'; DROP TABLE users; --").error, null);
  assert.equal(run("admin' --").success, true, 'table still exists on the next run');
});

test('SQL sandbox refuses expensive or dangerous queries before running them', async () => {
  const SQL = await loadSqlEngine();
  const sb = mission('injection').sandbox;
  const run = input => runSql(SQL, sb, input, false);
  assert.match(run("' UNION SELECT 1,2,3,4 FROM users a, users b, users c, users d --").error, /큰 조인/);
  assert.match(run("' UNION SELECT 1,2,3,x FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT x FROM c) --").error, /재귀|큰 조인/);
  assert.match(run("' OR length(zeroblob(1000000000)) --").error, /허용하지 않는 SQL 함수/);
  assert.match(run("' OR printf('%.1000000000c', 'x') --").error, /허용하지 않는 SQL 함수/);
  assert.match(run('x'.repeat(301)).error, /너무 깁니다/);
});

test('NoSQL Injection runs MongoDB query operators on fake documents', () => {
  const sb = mission('nosql').sandbox;
  assert.equal(runNoSql(sb, '{"$ne": null}', false).success, true);
  assert.equal(runNoSql(sb, '{"$gt": ""}', false).success, true);
  assert.equal(runNoSql(sb, '{"$regex": "^A"}', false).success, true);
  assert.equal(runNoSql(sb, 'password123', false).success, false);
  assert.equal(runNoSql(sb, '{"$in": ["nope"]}', false).success, false);
  // passwords are never shown
  assert.ok(!JSON.stringify(runNoSql(sb, '{"$ne": null}', false).rows).includes('Mongo#2026'));
  // the patched code rejects non-strings before querying
  const safe = runNoSql(sb, '{"$ne": null}', true);
  assert.equal(safe.success, false);
  assert.equal(safe.rejected, true);
  assert.equal(runNoSql(sb, 'password123', true).rejected, false);
});

test('NoSQL sandbox allows only plain query operators', () => {
  assert.equal(parseRequestValue('{"$ne": null}').$ne, null);
  assert.equal(parseRequestValue('plain text'), 'plain text');
  assert.equal(parseRequestValue('{broken'), '{broken');
  for (const op of ['$where', '$function', '$expr', '$accumulator', '$jsonSchema']) assert.match(nosqlValueError({ [op]: 'x' }), /허용하지 않는 연산자/, op);
  assert.match(nosqlValueError({ $regex: 'a'.repeat(61) }), /60자/);
  assert.match(nosqlValueError({ a: { b: { c: { d: { e: { f: 1 } } } } } }), /중첩/);
  assert.equal(nosqlValueError({ $ne: null }), null);
  const sb = mission('nosql').sandbox;
  assert.match(runNoSql(sb, '{"$where": "sleep(1000)"}', false).error, /\$where/);
});

test('XSS victim page escapes the comment in secure mode and reports what the script did', () => {
  const sb = mission('xss').sandbox;
  const payload = '<img src=x onerror=alert(1)>';
  const vulnerable = htmlDocument(sb, payload, false, 'tok');
  const secure = htmlDocument(sb, payload, true, 'tok');
  assert.ok(vulnerable.includes(`<div class="comment">${payload}</div>`));
  assert.ok(secure.includes('<div class="comment">&lt;img src=x onerror=alert(1)&gt;</div>'));
  assert.ok(!secure.includes(payload));
  // fake cookie only; the hook reports through postMessage with the frame's token
  assert.ok(vulnerable.includes(JSON.stringify(sb.cookie)) && vulnerable.includes('"tok"'));
});

test('sandbox shape validation', () => {
  assert.deepEqual(sandboxShapeErrors(mission('injection').sandbox), []);
  assert.match(sandboxShapeErrors({ kind: 'sql', setup: 'x', query: 'no placeholder', safeQuery: 'a = ?', safeParams: ['{input}'] }).join(' '), /query/);
  assert.match(sandboxShapeErrors({ kind: 'sql', setup: 'x', query: "'{input}'", safeQuery: 'a = ? and b = ?', safeParams: ['{input}'] }).join(' '), /개수/);
  assert.match(sandboxShapeErrors({ kind: 'html', template: '<p>x</p>', cookie: 'c' }).join(' '), /template/);
  assert.match(sandboxShapeErrors({ kind: 'shell' }).join(' '), /kind/);
  const bad = { ...mission('nosql'), sandbox: { ...mission('nosql').sandbox, filter: { name: 'admin', password: 'fixed' } } };
  assert.match(validateMission(bad).errors.join(' '), /filter/);
});

test('ranking masks names and pipelines have the expected shape', () => {
  // only the first letter, with a fixed number of stars: neither the rest nor the length of the name shows
  assert.equal(maskName('박다혜'), '박**');
  assert.equal(maskName('이수'), '이**');
  assert.equal(maskName('Christopher'), 'C**');
  assert.equal(maskName(''), '학**');
  const ranking = rankingPipeline(5);
  assert.deepEqual(ranking.find(s => s.$limit), { $limit: 5 });
  assert.ok(ranking.some(s => s.$lookup?.from === 'users'));
  // only the masked name, score and counts leave the database (no email)
  assert.ok(!JSON.stringify(ranking).includes('email'));
  assert.ok(missionStatsPipeline()[0].$group.solvers);
});

/* ---------- missions that now run for real (live kinds) ---------- */
test('access: a real SQLite lookup without an owner check leaks other users\' documents', async () => {
  const { runSql } = await import('../lib/sandbox.ts');
  const SQL = await loadSqlEngine();
  const sb = mission('access').sandbox;
  const run = (input, secure = false) => runSql(SQL, sb, input, secure);
  assert.equal(run('1002').success, true);
  assert.match(run('1004').summary, /admin/);
  assert.equal(run('1001').success, false, 'my own document is not an attack');
  assert.equal(run('42').rows.length, 0);
  // the id is bound as a value: this is IDOR, not SQL injection
  assert.equal(run('1002 OR 1=1').rows.length, 0);
  assert.equal(run('1002', true).success, false);
  assert.match(run('1002', true).query, /owner = \?/);
});

test('auth: the server really cracks weak passwords and the policy rejects them', async () => {
  const { runPassword } = await import('../lib/sandbox.ts');
  const { sandboxTools } = await import('../lib/sandbox-check.ts');
  const sb = mission('auth').sandbox;
  const weak = runPassword(sandboxTools, sb, '1234', false);
  assert.equal(weak.success, true);
  assert.match(weak.summary, /번째 시도/);
  assert.equal(runPassword(sandboxTools, sb, 'Summer2025', false).success, true, 'dictionary word + year');
  assert.equal(runPassword(sandboxTools, sb, 'zq', false).success, true, 'short lowercase');
  assert.equal(runPassword(sandboxTools, sb, 'SecureGuard!2026', false).success, false);
  assert.equal(runPassword(sandboxTools, sb, '1234', true).rejected, true);
  assert.equal(runPassword(sandboxTools, sb, 'password123456', true).rejected, true, 'long but common');
  assert.equal(runPassword(sandboxTools, sb, 'SecureGuard!2026', true).rejected, false);
  assert.ok(!JSON.stringify(weak).includes(sandboxTools.sha256('1234')), 'the full hash is never shown');
});

test('integrity: edited orders are processed without a signature check; real HMAC rejects them', async () => {
  const { runHmac } = await import('../lib/sandbox.ts');
  const { sandboxTools } = await import('../lib/sandbox-check.ts');
  const sb = mission('integrity').sandbox;
  const run = (input, secure = false) => runHmac(sandboxTools, sb, input, secure);
  const tampered = run('{"item":"book","price":100}');
  assert.equal(tampered.success, true);
  assert.ok(tampered.rows.some(r => r.필드 === 'price' && r.변경 === '변조됨'));
  assert.equal(run('{"price":59000,"item":"book"}').success, false, 'same order, different key order');
  assert.equal(run('not json').success, false);
  assert.equal(run('{"item":"book","price":100}', true).rejected, true);
  assert.equal(run(sb.original, true).rejected, false, 'the original order verifies');
});

test('design: real concurrent requests race on check-then-act; the atomic claim applies once', async () => {
  const { runRace } = await import('../lib/sandbox.ts');
  const sb = mission('design').sandbox;
  const race = await runRace(sb, '5', false);
  assert.equal(race.success, true);
  assert.equal(race.rows.filter(r => r.결과 === '할인 적용').length, 5);
  assert.equal((await runRace(sb, '1', false)).success, false);
  const safe = await runRace(sb, '5', true);
  assert.equal(safe.rows.filter(r => r.결과 === '할인 적용').length, 1);
  assert.ok((await runRace(sb, '99', false)).error);
});

test('crypto: plaintext protocols leak the request; https carries real AES-GCM ciphertext', async () => {
  const { runTransport } = await import('../lib/sandbox.ts');
  const { sandboxTools } = await import('../lib/sandbox-check.ts');
  const sb = mission('crypto').sandbox;
  const http = runTransport(sandboxTools, sb, 'http', false);
  assert.equal(http.success, true);
  assert.ok(http.rows[0].내용.includes('amount=39000'));
  const https = runTransport(sandboxTools, sb, 'HTTPS', false);
  assert.equal(https.success, false);
  assert.ok(!https.rows[0].내용.includes('amount'));
  assert.notEqual(runTransport(sandboxTools, sb, 'https', false).rows[0].내용, https.rows[0].내용, 'a fresh key and IV every time');
  assert.equal(runTransport(sandboxTools, sb, 'ws', true).rejected, true);
});

test('exceptions: a real timeout or error grants access only in the fail-open code', async () => {
  const { runFailOpen } = await import('../lib/sandbox.ts');
  const sb = mission('exceptions').sandbox;
  for (const state of ['timeout', 'error', 'refused']) {
    assert.equal((await runFailOpen(sb, state, false)).success, true, state);
    assert.equal((await runFailOpen(sb, state, true)).success, false, state);
  }
  assert.equal((await runFailOpen(sb, 'ok', false)).success, false);
  assert.equal((await runFailOpen(sb, 'deny', false)).success, false);
  assert.ok((await runFailOpen(sb, 'slow', false)).error);
});

test('server-only sandbox data (signing key, wordlist) never reaches the browser', async () => {
  const { toPublicMissions } = await import('../lib/mission-engine.ts');
  const pub = toPublicMissions(seedMissions, () => 'X');
  const text = JSON.stringify(pub);
  assert.ok(!text.includes(mission('integrity').sandbox.key));
  assert.deepEqual(pub.find(p => p.id === 'auth').sandbox, { kind: 'password' });
  assert.deepEqual(pub.find(p => p.id === 'integrity').sandbox, { kind: 'hmac' });
  assert.equal(pub.find(p => p.id === 'design').sandbox.kind, 'race', 'race runs in the browser too');
});

/* ---------- learner patches (방어하기: 코드 직접 고치기) ---------- */
test('a learner patch is judged by really running it against the attack, a variant and a normal request', async () => {
  const { judgePatch } = await import('../lib/sandbox-check.ts');
  const judge = (id, code) => judgePatch(mission(id), mission(id).sample, code);
  const ok = async (id, code) => (await judge(id, code)).held;
  // the right fixes hold
  assert.equal(await ok('injection', "SELECT id, name, role, memo FROM users WHERE name = ? AND password = '1234'"), true);
  assert.equal(await ok('access', "SELECT id, owner, title, body FROM documents WHERE id = ? AND owner = 'student'"), true);
  assert.equal(await ok('nosql', '{"name":"admin","password":{"$eq":"{input}"}}'), true);
  assert.equal(await ok('xss', '<div class="comment">{escapeHtml(input)}</div>'), true);
  // the vulnerable starter code does not
  for (const id of ['injection', 'access', 'nosql', 'xss']) {
    const { patchStarter } = await import('../lib/sandbox.ts');
    assert.equal(await ok(id, patchStarter(mission(id).sandbox)), false, `${id} starter must fail`);
  }
  // blocking only the seen attack fails on the variant
  const blacklist = await judge('access', "SELECT id, owner, title, body FROM documents WHERE id = ? AND id != 1002");
  assert.deepEqual(blacklist.tests.map(t => t.ok), [true, false, true]);
  // removing <script> tags only is not enough
  assert.equal(await ok('xss', '<div class="comment">{stripScriptTags(input)}</div>'), false);
  // breaking the feature fails the normal request
  const broken = await judge('access', "SELECT id, owner, title, body FROM documents WHERE id = ? AND owner = 'nobody'");
  assert.equal(broken.held, false);
  assert.equal(broken.tests[2].ok, false);
  // a query that ignores the input, a non-SELECT and forbidden functions are refused
  assert.match((await judge('injection', 'SELECT id, name, role, memo FROM users WHERE 1=0')).summary, /입력값을 쓰지 않는/);
  assert.match((await judge('injection', "DELETE FROM users WHERE name = ?")).summary, /SELECT 문/);
  assert.match((await judge('injection', "SELECT readfile(?) AS name")).summary, /허용하지 않는/);
  assert.match((await judge('nosql', '{"$where":"true","password":"{input}"}')).summary, /\$where/);
  // missions without a patchable sandbox
  assert.equal(await judgePatch(mission('auth'), '1234', 'x'), null);
});

test('html patch rendering: escaping removes markup, raw input keeps it', async () => {
  const { renderHtmlPatch } = await import('../lib/sandbox.ts');
  const p = '<img src=x onerror=alert(1)>';
  assert.equal(renderHtmlPatch('<p>{escapeHtml(input)}</p>', p).unsafe, false);
  assert.match(renderHtmlPatch('<p>{escapeHtml(input)}</p>', p).html, /&lt;img/);
  assert.equal(renderHtmlPatch('<p>{input}</p>', p).unsafe, true);
  assert.equal(renderHtmlPatch('<p title="{input}">x</p>', '" onmouseover="alert(1)').unsafe, true, 'attribute breakout counts');
  assert.equal(renderHtmlPatch('<p>{stripScriptTags(input)}</p>', '<script>alert(1)</script>').unsafe, false);
  assert.equal(renderHtmlPatch('<p>static</p>', p).usesInput, false);
});

/* ---------- the last four missions ---------- */
test('csrf: modeled victim requests expose the source, cookie and token decisions', async () => {
  const { runCsrf } = await import('../lib/sandbox.ts');
  const sb = mission('csrf').sandbox;
  const page = mission('csrf').sample;
  const run = (html, secure = false) => runCsrf(sb, html, secure);
  assert.equal(run(page).success, true);
  assert.match(run(page).rows[0].쿠키, /첨부됨/);
  assert.equal(run(page).rows[0].출처, sb.attackerOrigin);
  assert.equal(run(page).rows[0].CSRF토큰, '필드 없음');
  assert.equal(run(page).rows[0].상태변경, '이메일 변경됨');
  assert.equal(run(page.replace('POST', 'GET')).success, false, 'GET is not allowed');
  assert.match(run(page.replace('POST', 'GET')).rows[0].서버응답, /405/);
  assert.equal(run(page.replace('https://secureguard.example', '')).success, false, 'a relative action goes to the attacker site');
  assert.equal(run(page.replace(/<script>[\s\S]*<\/script>/, '')).success, false, 'no auto-submit and no button → never sent');
  assert.equal(run('<img src="https://secureguard.example/account/email?email=x@evil.example">').success, false);
  const safe = run(page, true);
  assert.equal(safe.success, false);
  assert.match(safe.rows[0].쿠키, /첨부 안 됨/);
  assert.equal(safe.rows[0].상태변경, '변경 없음');
  assert.match(safe.rows[0].서버응답, /403.*CSRF 토큰 불일치/);
});

test('supply: npm install resolves real names in a fake registry; the patched build checks allowlist + sha256 lock', async () => {
  const { runRegistry } = await import('../lib/sandbox.ts');
  const { sandboxTools } = await import('../lib/sandbox-check.ts');
  const sb = mission('supply').sandbox;
  const run = (name, secure = false) => runRegistry(sandboxTools, sb, name, secure);
  for (const name of ['securegaurd-utils', 'secureguard-util', 'secure-guard-utils', 'secureguard-utils-pro']) assert.equal(run(name).success, true, name);
  assert.equal(run('secureguard-utilz').success, false, 'not in the registry → 404');
  assert.match(run('secureguard-utilz').rows[0].결과, /404/);
  assert.equal(run('left-pad').success, false, 'unreviewed but not malicious');
  assert.equal(run('secureguard-utils', true).rejected, false, 'approved and lock hash matches');
  assert.equal(run('left-pad', true).rejected, true);
  const tampered = { ...sb, packages: sb.packages.map(p => p.name === 'secureguard-utils' ? { ...p, postinstall: 'curl evil' } : p) };
  assert.equal(runRegistry(sandboxTools, tampered, 'secureguard-utils', true).rejected, true, 'changed contents fail the lock hash');
});

test('config: the fake router normalizes URLs, leaks debug routes and stack traces, and the patched one does not', async () => {
  const { runRouter } = await import('../lib/sandbox.ts');
  const sb = mission('config').sandbox;
  const run = (path, secure = false) => runRouter(sb, path, secure);
  assert.match(run('/robots.txt').rows[0].응답, /Disallow: \/debug\//);
  assert.equal(run('/static/../debug/env').success, true, 'path traversal is normalized to /debug/env');
  assert.equal(run('/%2e%2e/debug/routes').success, true);
  assert.equal(run('/debug/anything').success, true, 'debug console prefix');
  assert.equal(run('/api/orders/abc').success, true, 'stack trace leak');
  assert.equal(run('/api/orders/42').success, false);
  assert.equal(run('/DEBUG/config').success, false, 'routes are case-sensitive');
  for (const p of ['/debug/config', '/static/../debug/env', '/api/orders/abc']) assert.equal(run(p, true).success, false, p);
  assert.doesNotMatch(run('/api/orders/abc', true).rows[0].응답, /mysql|orders\.js/);
});

test('logging: a real brute-force run goes unnoticed; the sliding-window detector alerts and locks', async () => {
  const { runAuthLog } = await import('../lib/sandbox.ts');
  const sb = mission('logging').sandbox;
  const quiet = runAuthLog(sb, '8', false);
  assert.equal(quiet.success, true);
  assert.match(quiet.summary, /7번째 시도/);
  assert.equal(runAuthLog(sb, '4', false).success, false);
  const watched = runAuthLog(sb, '8', true);
  assert.equal(watched.success, false);
  assert.ok(watched.rows.some(r => r.이벤트.startsWith('ALERT')));
  assert.match(watched.summary, /계정은 안전/);
  assert.equal(watched.rows.filter(r => r.이벤트.startsWith('login_failed')).length, 5);
});
