// SERVER-ONLY: one line per unexpected server error, so problems show up in the hosting logs
// (Vercel → Logs). Only the scope, error name, a short message and a code are written: never
// request bodies, inputs, cookies or stack traces.
export function logServerError(scope: string, error: unknown) {
  const e = error as { name?: unknown; message?: unknown; code?: unknown } | null;
  const name = typeof e?.name === 'string' ? e.name : 'Error';
  const message = typeof e?.message === 'string' ? e.message.replace(/\s+/g, ' ').slice(0, 160) : '';
  const code = e?.code !== undefined ? ` code=${String(e.code).slice(0, 30)}` : '';
  console.error(`[secureguard] ${scope}: ${name}${code} ${message}`.trim());
}
