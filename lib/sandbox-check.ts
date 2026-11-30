// Real-execution checks for a mission's sandbox, loadable outside Next.js (seed script,
// tests). Route Handlers use lib/sandbox-server.ts, which runs the same functions.
import { createCipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import initSqlJs from 'sql.js/dist/sql-wasm-inline.js';
import { isPatchable, PATCH_ERROR, runHtmlPatch, runLive, runNoSql, runNoSqlPatch, runSql, runSqlPatch, sandboxBehaviorErrors, type SandboxRun, type SandboxTools, type Sandbox, type SqlEngine } from './sandbox.ts';
import type { DefenseReport, DefenseTest, MissionData } from './mission-engine.ts';

let engine: Promise<SqlEngine> | null = null;
export function loadSqlEngine() {
  if (!engine) engine = initSqlJs() as Promise<SqlEngine>;
  return engine;
}
/** Hashing and encryption for the live sandboxes (real algorithms, throwaway keys). */
export const sandboxTools: SandboxTools = {
  sha256: text => createHash('sha256').update(text, 'utf8').digest('hex'),
  hmac: (key, text) => createHmac('sha256', key).update(text, 'utf8').digest('hex'),
  encrypt: text => {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', randomBytes(32), iv);
    return Buffer.concat([iv, cipher.update(text, 'utf8'), cipher.final(), cipher.getAuthTag()]).toString('hex');
  },
};
/** Runs any sandbox kind except html (browser only). */
export async function runAnySandbox(sb: Sandbox, input: string, secure: boolean): Promise<SandboxRun | null> {
  if (sb.kind === 'html') return null;
  if (sb.kind === 'sql') return runSql(await loadSqlEngine(), sb, input, secure);
  if (sb.kind === 'nosql') return runNoSql(sb, input, secure);
  return runLive(sandboxTools, sb, input, secure);
}
export async function sandboxErrorsFor(mission: MissionData): Promise<string[]> {
  const sb = mission.sandbox;
  if (!sb || sb.kind === 'html') return [];
  const runs = new Map<string, SandboxRun>();
  const inputs = [mission.sample, mission.normal, mission.defenseLab.variant.input];
  for (const input of inputs) for (const secure of [false, true]) runs.set(`${secure}:${input}`, (await runAnySandbox(sb, input, secure))!);
  return sandboxBehaviorErrors((input, secure) => runs.get(`${secure}:${input}`)!, { sample: mission.sample, normal: mission.normal, variant: mission.defenseLab.variant.input });
}

/**
 * Judges a learner's own patch: the patched code really runs against the learner's attack,
 * the mission's attack variant and the normal request. It holds when both attacks fail and
 * the normal request behaves exactly as before the patch.
 */
export async function judgePatch(mission: MissionData, attackInput: string, code: string): Promise<DefenseReport | null> {
  const sb = mission.sandbox;
  if (!isPatchable(sb)) return null;
  const SQL = sb.kind === 'sql' ? await loadSqlEngine() : null;
  const patched = (input: string) => sb.kind === 'sql' ? runSqlPatch(SQL!, sb, code, input) : sb.kind === 'nosql' ? runNoSqlPatch(sb, code, input) : runHtmlPatch(sb, code, input);
  const runs = { mine: patched(attackInput), variant: patched(mission.defenseLab.variant.input), normal: patched(mission.normal) };
  const setupError = [runs.mine, runs.variant, runs.normal].map(r => r.error).find(e => e?.startsWith(PATCH_ERROR))?.slice(PATCH_ERROR.length);
  // What the original (vulnerable) code does for the normal request: the patch must keep it.
  let normalOk: boolean;
  if (sb.kind === 'html') normalOk = !runs.normal.error && !runs.normal.success && runs.normal.query.includes(mission.normal);
  else {
    const before = sb.kind === 'sql' ? runSql(SQL!, sb, mission.normal, false) : runNoSql(sb, mission.normal, false);
    normalOk = !runs.normal.error && JSON.stringify(runs.normal.rows) === JSON.stringify(before.rows);
  }
  const attack = (kind: 'mine' | 'variant', label: string, input: string, note: string): DefenseTest => {
    const r = runs[kind];
    return { kind, label, input, note, expected: 'blocked', outcome: r.success ? 'allowed' : 'blocked', ok: !r.success && !setupError, output: r.error ? `${r.summary} (오류: ${r.error})` : r.summary };
  };
  const tests: DefenseTest[] = [
    attack('mine', '내 공격 다시 보내기', attackInput, '실습하기에서 공격에 성공한 입력'),
    attack('variant', '변형된 공격', mission.defenseLab.variant.input, mission.defenseLab.variant.note),
    { kind: 'normal', label: '정상 사용자 요청', input: mission.normal, note: '패치 전과 똑같이 동작해야 함', expected: 'allowed', outcome: normalOk ? 'allowed' : 'blocked', ok: normalOk && !setupError,
      output: runs.normal.error ? `${runs.normal.summary} (오류: ${runs.normal.error})` : normalOk ? `패치 전과 같은 결과: ${runs.normal.summary}` : `패치 전과 결과가 달라졌습니다: ${runs.normal.summary}` },
  ];
  const held = tests.every(t => t.ok);
  const summary = setupError ? `패치한 코드를 실행할 수 없습니다: ${setupError}`
    : held ? '내가 고친 코드로 모든 테스트를 통과했습니다. 공격은 막히고 정상 요청은 그대로 처리됩니다.'
      : !tests[0].ok ? '내 공격이 고친 코드에서도 그대로 통했습니다. 입력이 아직 코드(명령)로 해석되는 자리가 남아 있습니다.'
        : !tests[1].ok ? '내 공격은 막았지만 변형된 공격이 통과했습니다. 특정 입력만 막는 방식이 아닌지 확인하세요.'
          : '공격은 막았지만 정상 요청의 결과가 패치 전과 달라졌습니다. 기능은 그대로 두고 취약한 부분만 고치세요.';
  return { held, inDepth: false, summary, tests, feedback: [] };
}
