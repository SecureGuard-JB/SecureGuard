// SERVER-SIDE real execution for sql/nosql missions (the browser runs the same code for
// live practice). The server's run is the one that decides attack success, so the result
// cannot be faked by the browser. Every run uses fresh fake data in memory only.
import type { SandboxRun } from '@/lib/sandbox';
import { runAnySandbox, sandboxErrorsFor } from '@/lib/sandbox-check';
import type { MissionData } from '@/lib/mission-engine';

/** Runs the mission's sandbox, or returns null when the mission has none (or it is browser-only html). */
export async function runSandbox(mission: Pick<MissionData, 'sandbox'>, input: string, secure: boolean): Promise<SandboxRun | null> {
  const sb = mission.sandbox;
  return sb ? runAnySandbox(sb, input, secure) : null;
}

/** Whether the input is a successful attack: the real execution decides when the mission has one. */
export async function attackSucceeds(mission: MissionData, input: string, ruleAttacked: boolean) {
  const run = await runSandbox(mission, input, false);
  return run ? run.success : ruleAttacked;
}

/** Async part of mission validation (sql runs on WebAssembly): sample/normal/variant must behave as described. */
export const sandboxErrors = sandboxErrorsFor;
