// Real-execution checks for a mission's sandbox, loadable outside Next.js (seed script,
// tests). Route Handlers use lib/sandbox-server.ts, which runs the same functions.
import { createCipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import initSqlJs from 'sql.js/dist/sql-wasm-inline.js';
import { runLive, runNoSql, runSql, sandboxBehaviorErrors, type SandboxRun, type SandboxTools, type Sandbox, type SqlEngine } from './sandbox.ts';
import type { MissionData } from './mission-engine.ts';

let engine: Promise<SqlEngine> | null = null;
export function loadSqlEngine() {
  if (!engine) engine = initSqlJs() as Promise<SqlEngine>;
  return engine;
}
/** Hashing and encryption for the live sandboxes (real algorithms, throwaway keys). */
export const sandboxTools: SandboxTools = {
  sha256: text => createHash('sha256').update(text, 'utf8').digest('hex'),
  hmac: (key, text) => createHmac('sha256', key).update(text, 'utf8').digest('hex'),
  encrypt: text => {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', randomBytes(32), iv);
    return Buffer.concat([iv, cipher.update(text, 'utf8'), cipher.final(), cipher.getAuthTag()]).toString('hex');
  },
};
/** Runs any sandbox kind except html (browser only). */
export async function runAnySandbox(sb: Sandbox, input: string, secure: boolean): Promise<SandboxRun | null> {
  if (sb.kind === 'html') return null;
  if (sb.kind === 'sql') return runSql(await loadSqlEngine(), sb, input, secure);
  if (sb.kind === 'nosql') return runNoSql(sb, input, secure);
  return runLive(sandboxTools, sb, input, secure);
}
export async function sandboxErrorsFor(mission: MissionData): Promise<string[]> {
  const sb = mission.sandbox;
  if (!sb || sb.kind === 'html') return [];
  const runs = new Map<string, SandboxRun>();
  const inputs = [mission.sample, mission.normal, mission.defenseLab.variant.input];
  for (const input of inputs) for (const secure of [false, true]) runs.set(`${secure}:${input}`, (await runAnySandbox(sb, input, secure))!);
  return sandboxBehaviorErrors((input, secure) => runs.get(`${secure}:${input}`)!, { sample: mission.sample, normal: mission.normal, variant: mission.defenseLab.variant.input });
}
