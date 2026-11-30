// SERVER-ONLY: attempt log (attack / defense / FLAG submit), ranking and mission statistics.
// Logging never breaks the request it belongs to: a failed write is ignored.
import type { PipelineStage } from 'mongoose';
import { AttemptLog, connectDB, Progress } from '@/lib/db';
import { maskName, missionStatsPipeline, rankingPipeline } from '@/lib/stats-pipelines';

const LOG_TTL_MS = 30 * 24 * 3600 * 1000;
const MAX_LOGGED_INPUT = 120;
export type AttemptKind = 'attack' | 'defense' | 'submit';
export type AttemptEntry = { missionId: string; kind: AttemptKind; success: boolean; input: string; createdAt: string };

export async function logAttempt(ownerKey: string, missionId: string, kind: AttemptKind, success: boolean, input: string) {
  try {
    await connectDB();
    await AttemptLog.create({ ownerKey, missionId, kind, success, input: input.slice(0, MAX_LOGGED_INPUT), expiresAt: new Date(Date.now() + LOG_TTL_MS) });
  } catch { /* logging is best-effort */ }
}

/** The owner's own most recent attempts (never anyone else's). */
export async function recentAttempts(ownerKey: string, limit = 20): Promise<AttemptEntry[]> {
  await connectDB();
  const docs = await AttemptLog.find({ ownerKey }, { _id: 0, missionId: 1, kind: 1, success: 1, input: 1, createdAt: 1 }).sort({ createdAt: -1 }).limit(limit).lean<{ missionId: string; kind: AttemptKind; success: boolean; input: string; createdAt: Date }[]>();
  return docs.map(d => ({ missionId: d.missionId, kind: d.kind, success: d.success, input: d.input, createdAt: new Date(d.createdAt).toISOString() }));
}

export type RankingRow = { rank: number; name: string; score: number; solved: number; me: boolean };
export type MissionStat = { missionId: string; attacks: number; attackSuccess: number; defenses: number; defenseSuccess: number; submits: number; solves: number; players: number; solvers: number };

const CACHE_MS = 30_000;
let cache: { at: number; ranking: (Omit<RankingRow, 'rank' | 'me'> & { userId: string })[]; stats: MissionStat[] } | null = null;

/** Public leaderboard (masked names) and per-mission statistics, cached briefly. */
export async function leaderboard(currentUserId: string | null) {
  if (!cache || Date.now() - cache.at > CACHE_MS) {
    await connectDB();
    const [ranking, stats] = await Promise.all([
      Progress.aggregate(rankingPipeline(10) as PipelineStage[]) as Promise<{ userId: string; name: string; score: number; solved: number }[]>,
      AttemptLog.aggregate(missionStatsPipeline() as PipelineStage[]) as Promise<MissionStat[]>,
    ]);
    cache = { at: Date.now(), ranking: ranking.map(r => ({ userId: r.userId, name: maskName(r.name), score: r.score, solved: r.solved })), stats };
  }
  return {
    ranking: cache.ranking.map((r, i) => ({ rank: i + 1, name: r.name, score: r.score, solved: r.solved, me: r.userId === currentUserId })),
    stats: cache.stats,
  };
}
