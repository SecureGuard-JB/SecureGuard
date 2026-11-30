// SERVER-ONLY: records one defense check (chosen measures or the learner's own patch).
// Signed-in users: MongoDB record; guests: the signed cookie. The bonus conditions
// (first try, defense in depth) are recorded once, by the check that first verifies it.
import { logAttempt } from '@/lib/attempt-log';
import type { DefenseReport } from '@/lib/mission-engine';
import { ownerForGuest, ownerForUser } from '@/lib/missions';
import type { SandboxRun } from '@/lib/sandbox';
import { emptyGuestMission, guestCookieHeader, readGuestState } from '@/lib/wargame-server';
import { json, markVerified, recordDefense } from '@/lib/wargame-store';

export async function recordDefenseCheck(request: Request, userId: string | null, missionId: string, input: string, report: DefenseReport, patched: SandboxRun | null) {
  if (userId) {
    const before = await markVerified(userId, missionId, false, false);
    if (!before.attackVerified) return json({ error: '먼저 공격 모드에서 공격을 성공시켜야 합니다.' }, 409);
    const record = await recordDefense(userId, missionId, report.held, report.inDepth);
    await logAttempt(ownerForUser(userId), missionId, 'defense', report.held, input);
    const stats = { defenseTries: record.defenseTries, defenseFirstTry: record.defenseFirstTry, defenseDepth: record.defenseDepth };
    return json({ report, patched, stats, verified: { attack: record.attackVerified, defense: record.defenseVerified } });
  }
  const state = readGuestState(request);
  const m = state.m[missionId] ?? emptyGuestMission();
  if (!m.a) return json({ error: '먼저 공격 모드에서 공격을 성공시켜야 합니다.' }, 409);
  if (!m.d) {
    const firstTry = !m.t;
    m.t = (m.t ?? 0) + 1;
    if (report.held) { m.d = true; m.b = (firstTry ? 1 : 0) | (report.inDepth ? 2 : 0); }
  }
  state.m[missionId] = m;
  await logAttempt(ownerForGuest(state.id), missionId, 'defense', report.held, input);
  const stats = { defenseTries: m.t ?? 0, defenseFirstTry: ((m.b ?? 0) & 1) === 1, defenseDepth: ((m.b ?? 0) & 2) === 2 };
  return json({ report, patched, stats, verified: { attack: m.a, defense: m.d } }, 200, { 'Set-Cookie': guestCookieHeader(request, state) });
}
