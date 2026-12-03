import { logServerError } from '@/lib/server-log';
import { missionsConfigured } from '@/lib/db';
import { evaluate, judgeDefense } from '@/lib/mission-engine';
import { clientKey } from '@/lib/wargame-server';
import { limitDurable } from '@/lib/rate-limit';
import { findMission, json, parseJsonBody, sameOrigin, sessionUserId } from '@/lib/wargame-store';
import { attackSucceeds, runSandbox } from '@/lib/sandbox-server';
import { recordDefenseCheck } from '@/lib/defense-record';

// Defense lab: the learner chooses defense measures. The server applies them to the
// vulnerable server and replays three tests (the learner's own attack, an attack
// variant, a normal request). The effect of each option and the variant are stored in
// MongoDB and are never sent to the browser before this check. The defense is verified
// only when every required fix is chosen and nothing breaks normal users.
export async function POST(request: Request) {
  if (!sameOrigin(request)) return json({ error: '허용되지 않은 요청입니다.' }, 403);
  if (!missionsConfigured()) return json({ error: '미션 데이터베이스가 설정되지 않았습니다.' }, 503);
  const parsed = await parseJsonBody(request);
  if ('error' in parsed) return parsed.error;
  const { input, measures } = parsed.body;
  if (typeof input !== 'string' || !input.trim() || input.length > 2000) return json({ error: '공격 입력은 1~2000자 문자열이어야 합니다.' }, 400);
  if (!Array.isArray(measures) || measures.length > 10 || !measures.every(x => typeof x === 'string' && x.length <= 30) || new Set(measures).size !== measures.length) return json({ error: '방어책 목록이 올바르지 않습니다.' }, 400);

  let userId: string | null;
  try { userId = await sessionUserId(); } catch { return json({ error: '인증 상태를 확인하지 못했습니다.' }, 503); }
  const limit = await limitDurable(`sim:${clientKey(request, userId ?? undefined)}`, 60, 60_000);
  if (!limit.ok) return json({ error: `요청이 너무 많습니다. ${limit.retryAfter}초 후 다시 시도하세요.` }, 429, { 'Retry-After': String(limit.retryAfter) });

  try {
    const mission = await findMission(parsed.body.missionId);
    if (!mission) return json({ error: '미션 번호가 올바르지 않습니다.' }, 400);
    const known = new Set(mission.defenseLab.options.map(o => o.id));
    if (!(measures as string[]).every(id => known.has(id))) return json({ error: '이 미션에 없는 방어책입니다.' }, 400);
    if (!await attackSucceeds(mission, input, evaluate(mission.rule, input, false).attacked)) return json({ error: '실습하기에서 공격에 성공한 입력으로 방어를 검증하세요.' }, 400);

    const report = judgeDefense(mission, input, measures as string[]);
    // Sandbox missions: once the defense holds, the patched (secure) code really runs the same input.
    const patched = report.held ? await runSandbox(mission, input, true) : null;
    return recordDefenseCheck(request, userId, mission.missionId, input, report, patched);
  } catch (error) { logServerError('wargame/defend', error); return json({ error: '방어 검증을 처리하지 못했습니다.' }, 503); }
}
