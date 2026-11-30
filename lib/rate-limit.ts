// SERVER-ONLY: rate limit that all server instances share (MongoDB), on top of the fast
// in-memory window in wargame-server.ts. The in-memory window alone is per instance, so
// requests spread across instances could exceed the limit; the shared counter closes that.
// Fixed windows: a counter per (key, window), removed automatically by a TTL index.
import { connectDB, RateBucket } from '@/lib/db';
import { rateLimit } from '@/lib/wargame-server';

export type LimitResult = { ok: boolean; retryAfter: number };

export async function limitDurable(key: string, limit: number, windowMs: number, now = Date.now()): Promise<LimitResult> {
  const local = rateLimit(key, now, limit, windowMs);
  if (!local.ok) return local;
  const bucket = Math.floor(now / windowMs);
  const id = `${key}:${bucket}`;
  try {
    await connectDB();
    const bump = () => RateBucket.findOneAndUpdate(
      { key: id },
      { $inc: { count: 1 }, $setOnInsert: { expiresAt: new Date((bucket + 2) * windowMs) } },
      { upsert: true, new: true },
    ).lean<{ count: number }>();
    let doc;
    // Two first requests can race on the upsert; the loser retries once as a plain increment.
    try { doc = await bump(); } catch (error) { if ((error as { code?: number })?.code !== 11000) throw error; doc = await bump(); }
    if (doc && doc.count > limit) return { ok: false, retryAfter: Math.max(1, Math.ceil(((bucket + 1) * windowMs - now) / 1000)) };
  } catch { /* database trouble: the in-memory limit above still applies */ }
  return { ok: true, retryAfter: 0 };
}
