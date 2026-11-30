import { connection } from 'next/server';
import { missionsConfigured } from '@/lib/db';
import { leaderboard } from '@/lib/attempt-log';
import { json, sessionUserId } from '@/lib/wargame-store';

// Public leaderboard: masked names and scores of signed-in learners, plus per-mission
// attempt statistics from the last 30 days. No emails, ids or inputs are returned.
export async function GET() {
  await connection(); // always per request (never prerendered at build time)
  if (!missionsConfigured()) return json({ error: '미션 데이터베이스가 설정되지 않았습니다.' }, 503);
  let userId: string | null = null;
  try { userId = await sessionUserId(); } catch { /* ranking is public */ }
  try { return json(await leaderboard(userId)); }
  catch { return json({ error: '랭킹을 불러오지 못했습니다.' }, 503); }
}
