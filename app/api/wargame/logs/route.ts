import { logServerError } from '@/lib/server-log';
import { connection } from 'next/server';
import { missionsConfigured } from '@/lib/db';
import { recentAttempts } from '@/lib/attempt-log';
import { ownerForGuest, ownerForUser } from '@/lib/missions';
import { readGuestState } from '@/lib/wargame-server';
import { json, sessionUserId } from '@/lib/wargame-store';

// The caller's own recent attempts only: signed-in users by session, guests by their signed
// guest cookie (Path=/api/wargame). A guest without a valid cookie simply has no history.
export async function GET(request: Request) {
  await connection(); // always per request (never prerendered at build time)
  if (!missionsConfigured()) return json({ error: '미션 데이터베이스가 설정되지 않았습니다.' }, 503);
  let userId: string | null;
  try { userId = await sessionUserId(); } catch { return json({ error: '인증 상태를 확인하지 못했습니다.' }, 503); }
  const hasGuestCookie = (request.headers.get('cookie') ?? '').includes('sg_guest=');
  if (!userId && !hasGuestCookie) return json({ logs: [] });
  try {
    const owner = userId ? ownerForUser(userId) : ownerForGuest(readGuestState(request).id);
    return json({ logs: await recentAttempts(owner) });
  } catch (error) { logServerError('wargame/logs', error); return json({ error: '시도 기록을 불러오지 못했습니다.' }, 503); }
}
