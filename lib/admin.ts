// SERVER-ONLY: who may manage missions. Admin access is separate from normal learner
// accounts: one shared admin password (ADMIN_PASSWORD) is exchanged for a signed,
// httpOnly, 8-hour cookie. No database role or e-mail list is involved.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { cookies } from 'next/headers';

export const ADMIN_COOKIE = 'sg_admin';
export const ADMIN_TTL_SECONDS = 8 * 60 * 60;
const MIN_PASSWORD = 10;

/** The admin gate is closed unless a long enough password and a signing secret are configured. */
export function adminConfigured() {
  return (process.env.ADMIN_PASSWORD ?? '').length >= MIN_PASSWORD && Boolean(process.env.AUTH_SECRET);
}

// The key depends on the password, so changing ADMIN_PASSWORD signs every admin out.
function key() { return createHmac('sha256', process.env.AUTH_SECRET ?? '').update(`admin:${process.env.ADMIN_PASSWORD ?? ''}`).digest(); }
function sign(payload: string) { return createHmac('sha256', key()).update(payload).digest('hex'); }
const sha = (s: string) => createHash('sha256').update(s).digest();

/** Constant-time password comparison. */
export function checkAdminPassword(input: unknown) {
  if (!adminConfigured() || typeof input !== 'string' || input.length > 200) return false;
  return timingSafeEqual(sha(input), sha(process.env.ADMIN_PASSWORD ?? ''));
}

export function makeAdminToken(now = Date.now()) {
  const exp = String(Math.floor(now / 1000) + ADMIN_TTL_SECONDS);
  return `${exp}.${sign(exp)}`;
}

export function verifyAdminToken(token: string | undefined, now = Date.now()) {
  if (!token || !adminConfigured()) return false;
  const [exp, mac] = token.split('.');
  if (!exp || !mac || !/^\d{1,12}$/.test(exp) || !/^[0-9a-f]{64}$/.test(mac)) return false;
  if (Number(exp) * 1000 < now) return false;
  return timingSafeEqual(Buffer.from(sign(exp), 'hex'), Buffer.from(mac, 'hex'));
}

/** True when the current request carries a valid admin cookie. */
export async function isAdmin() {
  return verifyAdminToken((await cookies()).get(ADMIN_COOKIE)?.value);
}

/** Returns the admin identity, or null when the request is not signed in as admin. */
export async function adminSession() {
  return (await isAdmin()) ? { id: 'admin', email: 'admin' } : null;
}
