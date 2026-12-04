import { ADMIN_COOKIE, ADMIN_TTL_SECONDS, adminConfigured, checkAdminPassword, makeAdminToken } from '@/lib/admin';
import { parseJsonBody, sameOrigin } from '@/lib/http';
import { limitDurable } from '@/lib/rate-limit';
import { clientIp } from '@/lib/wargame-server';

// Admin sign-in with the shared admin password. Attempts are limited per IP (5 / 10 min)
// and overall (40 / 10 min), the comparison is constant-time, and the cookie is httpOnly + SameSite=Strict.
const json = (body: unknown, status = 200, headers?: Record<string, string>) => Response.json(body, { status, headers });
const cookie = (value: string, maxAge: number) =>
  `${ADMIN_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`;

export async function POST(request: Request) {
  if (!sameOrigin(request)) return json({ error: '허용되지 않은 요청입니다.' }, 403);
  if (!adminConfigured()) return json({ error: '관리자 비밀번호가 설정되지 않았습니다.' }, 503);
  const perIp = await limitDurable(`admin-login:${clientIp(request)}`, 5, 10 * 60_000);
  const overall = await limitDurable('admin-login:all', 40, 10 * 60_000);
  if (!perIp.ok || !overall.ok) return json({ error: '시도 횟수가 너무 많습니다. 잠시 후 다시 시도하세요.' }, 429, { 'Retry-After': String(Math.max(perIp.retryAfter, overall.retryAfter)) });
  const parsed = await parseJsonBody(request, 1024);
  if ('error' in parsed) return parsed.error;
  if (!checkAdminPassword(parsed.body.password)) return json({ error: '비밀번호가 올바르지 않습니다.' }, 401);
  return json({ ok: true }, 200, { 'Set-Cookie': cookie(makeAdminToken(), ADMIN_TTL_SECONDS) });
}

export async function DELETE(request: Request) {
  if (!sameOrigin(request)) return json({ error: '허용되지 않은 요청입니다.' }, 403);
  return json({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) });
}
