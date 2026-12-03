import { logServerError } from '@/lib/server-log';
import { missionsConfigured } from '@/lib/db';
import { evaluate } from '@/lib/mission-engine';
import { MAX_PATCH } from '@/lib/sandbox';
import { judgePatch } from '@/lib/sandbox-check';
import { attackSucceeds } from '@/lib/sandbox-server';
import { recordDefenseCheck } from '@/lib/defense-record';
import { clientKey } from '@/lib/wargame-server';
import { limitDurable } from '@/lib/rate-limit';
import { findMission, json, parseJsonBody, sameOrigin, sessionUserId } from '@/lib/wargame-store';

// Defense by writing code: on sql / nosql / html missions the learner rewrites the
// vulnerable query, filter or output template. The server really runs that code (fake data
// only) against the learner's attack, an attack variant and a normal request. Passing all
// three verifies the defense, exactly like choosing the right measures in /defend.
export async function POST(request: Request) {
  if (!sameOrigin(request)) return json({ error: '허용되지 않은 요청입니다.' }, 403);
  if (!missionsConfigured()) return json({ error: '미션 데이터베이스가 설정되지 않았습니다.' }, 503);
  const parsed = await parseJsonBody(request);
  if ('error' in parsed) return parsed.error;
  const { input, code } = parsed.body;
  if (typeof input !== 'string' || !input.trim() || input.length > 2000) return json({ error: '공격 입력은 1~2000자 문자열이어야 합니다.' }, 400);
  if (typeof code !== 'string' || !code.trim() || code.length > MAX_PATCH) return json({ error: `코드는 1~${MAX_PATCH}자여야 합니다.` }, 400);

  let userId: string | null;
  try { userId = await sessionUserId(); } catch { return json({ error: '인증 상태를 확인하지 못했습니다.' }, 503); }
  const limit = await limitDurable(`sim:${clientKey(request, userId ?? undefined)}`, 60, 60_000);
  if (!limit.ok) return json({ error: `요청이 너무 많습니다. ${limit.retryAfter}초 후 다시 시도하세요.` }, 429, { 'Retry-After': String(limit.retryAfter) });

  try {
    const mission = await findMission(parsed.body.missionId);
    if (!mission) return json({ error: '미션 번호가 올바르지 않습니다.' }, 400);
    if (!await attackSucceeds(mission, input, evaluate(mission.rule, input, false).attacked)) return json({ error: '실습하기에서 공격에 성공한 입력으로 방어를 검증하세요.' }, 400);
    const report = await judgePatch(mission, input, code);
    if (!report) return json({ error: '이 미션은 코드 직접 수정을 지원하지 않습니다. 방어책을 골라 검증하세요.' }, 400);
    return recordDefenseCheck(request, userId, mission.missionId, input, report, null);
  } catch (error) { logServerError('wargame/patch', error); return json({ error: '패치 검증을 처리하지 못했습니다.' }, 503); }
}
