// Real-execution checks for a mission's sandbox, loadable outside Next.js (seed script,
// tests). Route Handlers use lib/sandbox-server.ts, which runs the same functions.
import initSqlJs from 'sql.js/dist/sql-wasm-inline.js';
import { runNoSql, runSql, sandboxBehaviorErrors, type SqlEngine } from './sandbox.ts';
import type { MissionData } from './mission-engine.ts';

let engine: Promise<SqlEngine> | null = null;
export function loadSqlEngine() {
  if (!engine) engine = initSqlJs() as Promise<SqlEngine>;
  return engine;
}
export async function sandboxErrorsFor(mission: MissionData): Promise<string[]> {
  const sb = mission.sandbox;
  if (!sb || sb.kind === 'html') return [];
  const SQL = sb.kind === 'sql' ? await loadSqlEngine() : null;
  const run = (input: string, secure: boolean) => sb.kind === 'sql' ? runSql(SQL!, sb, input, secure) : runNoSql(sb, input, secure);
  return sandboxBehaviorErrors(run, { sample: mission.sample, normal: mission.normal, variant: mission.defenseLab.variant.input });
}
