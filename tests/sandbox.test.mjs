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
  assert.deepEqual(withSandbox.map(m => m.missionId).sort(), ['injection', 'nosql', 'xss']);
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
  assert.equal(maskName('박다혜'), '박*혜');
  assert.equal(maskName('이수'), '이*');
  assert.equal(maskName('Christopher'), 'C*****r');
  assert.equal(maskName(''), '학*자');
  const ranking = rankingPipeline(5);
  assert.deepEqual(ranking.find(s => s.$limit), { $limit: 5 });
  assert.ok(ranking.some(s => s.$lookup?.from === 'users'));
  // only the masked name, score and counts leave the database (no email)
  assert.ok(!JSON.stringify(ranking).includes('email'));
  assert.ok(missionStatsPipeline()[0].$group.solvers);
});
