import { logServerError } from '@/lib/server-log';
import { missionsConfigured } from '@/lib/db';
import { evaluate, type MissionData, type Simulation } from '@/lib/mission-engine';
import { fillEvidence, flagForOwner, ownerForGuest, ownerForUser } from '@/lib/missions';
import { logAttempt } from '@/lib/attempt-log';
import { runSandbox } from '@/lib/sandbox-server';
import type { SandboxRun } from '@/lib/sandbox';
import { clientKey, emptyGuestMission, guestCookieHeader, readGuestState } from '@/lib/wargame-server';
import { limitDurable } from '@/lib/rate-limit';
import { findMission, json, markVerified, parseJsonBody, sameOrigin, sessionUserId } from '@/lib/wargame-store';

/** For sandbox missions the real execution decides; the result text describes what actually ran. */
function judge(mission: MissionData, input: string, run: SandboxRun | null): Simulation {
  const ruled = evaluate(mission.rule, input, false);
  if (!run) return ruled;
  if (run.success) return { attacked: true, blocked: false, title: '취약한 동작을 재현했습니다', detail: '가짜 데이터만 있는 일회용 실습 환경에서 실제로 실행한 결과입니다. 실제 서비스 데이터에는 닿지 않습니다.', output: run.summary };
  return { attacked: false, blocked: false, title: '정상 입력을 처리했습니다', detail: '가짜 데이터만 있는 일회용 실습 환경에서 실제로 실행한 결과입니다.', output: run.error ? `${run.summary} (오류: ${run.error})` : run.summary };
}

// Attack mode only: judges the input against the vulnerable server with the mission's
// rule from MongoDB. Missions with a sql/nosql sandbox really execute the vulnerable query
// on throwaway fake data, and that execution decides success. A successful attack returns
// the leaked "evidence", which contains THIS user's own random flag (issued on first success).
// The defense is verified separately by /api/wargame/defend. Checks are recorded server-side:
// MongoDB for signed-in users, a signed cookie for guests. Every attempt is logged.
export async function POST(request: Request) {
  if (!sameOrigin(request)) return json({ error: '허용되지 않은 요청입니다.' }, 403);
  if (!missionsConfigured()) return json({ error: '미션 데이터베이스가 설정되지 않았습니다.' }, 503);
  const parsed = await parseJsonBody(request);
  if ('error' in parsed) return parsed.error;
  const { input, defense } = parsed.body;
  if (typeof input !== 'string' || !input.trim() || input.length > 2000 || (defense !== undefined && defense !== false)) return json({ error: '입력값은 1~2000자 문자열이어야 합니다.' }, 400);

  let userId: string | null;
  // An auth failure must not silently downgrade a signed-in user to the guest path.
  try { userId = await sessionUserId(); } catch { return json({ error: '인증 상태를 확인하지 못했습니다.' }, 503); }
  const limit = await limitDurable(`sim:${clientKey(request, userId ?? undefined)}`, 60, 60_000);
  if (!limit.ok) return json({ error: `요청이 너무 많습니다. ${limit.retryAfter}초 후 다시 시도하세요.` }, 429, { 'Retry-After': String(limit.retryAfter) });

  try {
    const mission = await findMission(parsed.body.missionId);
    if (!mission) return json({ error: '미션 번호가 올바르지 않습니다.' }, 400);
    const sandbox = await runSandbox(mission, input, false);
    const result = judge(mission, input, sandbox);
    const attackSucceeded = result.attacked;

    if (userId) {
      const owner = ownerForUser(userId);
      const evidence = attackSucceeded ? fillEvidence(mission, await flagForOwner(owner, mission), input, sandbox) : null;
      const record = await markVerified(userId, mission.missionId, attackSucceeded, false);
      await logAttempt(owner, mission.missionId, 'attack', attackSucceeded, input);
      return json({ result, evidence, sandbox, attackSucceeded, verified: { attack: record.attackVerified, defense: record.defenseVerified } });
    }
    const state = readGuestState(request);
    const m = state.m[mission.missionId] ?? emptyGuestMission();
    if (attackSucceeded) m.a = true;
    state.m[mission.missionId] = m;
    const owner = ownerForGuest(state.id);
    const evidence = attackSucceeded ? fillEvidence(mission, await flagForOwner(owner, mission), input, sandbox) : null;
    await logAttempt(owner, mission.missionId, 'attack', attackSucceeded, input);
    return json({ result, evidence, sandbox, attackSucceeded, verified: { attack: m.a, defense: m.d } }, 200, { 'Set-Cookie': guestCookieHeader(request, state) });
  } catch (error) { logServerError('wargame/simulate', error); return json({ error: '실습 기록을 처리하지 못했습니다.' }, 503); }
}
