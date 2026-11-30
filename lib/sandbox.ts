// Real-execution sandboxes for missions ("method A"). The attack really runs, but only
// against throwaway fake data:
//   sql   → an in-memory SQLite database (sql.js, WebAssembly) created fresh for every run
//   nosql → MongoDB query operators evaluated by mingo on an in-memory array of fake documents
//   html  → the comment rendered in a sandboxed <iframe> (no same-origin access) in the browser
// The same functions run in the browser (live practice) and on the server (authoritative
// judgement for sql/nosql), so what the learner sees is exactly what the server decides.
// This module has no Node or DOM imports; the sql.js engine is passed in by the caller.
import { Query } from 'mingo';

export type SqlSandbox = {
  kind: 'sql';
  /** CREATE TABLE / INSERT statements for the fake data. */
  setup: string;
  /** Vulnerable query: the input is pasted into the SQL text at {input}. */
  query: string;
  /** Patched query with ? placeholders. */
  safeQuery: string;
  /** Values bound to the ? placeholders, in order; "{input}" is the learner's input. */
  safeParams: string[];
  /** Optional: the vulnerable query also binds values (no string pasting), e.g. an IDOR lookup. */
  params?: string[];
  /** Optional: success only when a returned row has row[column] !== notEquals (e.g. a document someone else owns). */
  successIf?: { column: string; notEquals: string };
  /** Optional result sentences; {count} = rows, {first.<column>} = first row value. */
  text?: { success: string; none: string; secureNone: string };
};
export type NoSqlSandbox = {
  kind: 'nosql';
  /** Collection name shown in the query, e.g. "users". */
  collection: string;
  /** Fake documents (string / number / boolean values only). */
  docs: Record<string, string | number | boolean>[];
  /** findOne() filter; the string "{input}" marks where the request value is placed. */
  filter: Record<string, unknown>;
  /** Fields shown for returned documents (secrets such as passwords stay hidden). */
  fields: string[];
};
export type HtmlSandbox = {
  kind: 'html';
  /** How the vulnerable page renders the input, e.g. <div class="comment">{input}</div>. */
  template: string;
  /** Fake cookie visible to scripts inside the victim's sandboxed page. */
  cookie: string;
};
export type Sandbox = SqlSandbox | NoSqlSandbox | HtmlSandbox | LiveSandbox;

/** Result of one real execution. `success` = the vulnerable code returned data it should not have. */
export type SandboxRun = {
  mode: 'vulnerable' | 'secure';
  /** The statement that was actually executed (or would have been, for rejected input). */
  query: string;
  rows: Record<string, string>[];
  error: string | null;
  /** The secure code refused the input before querying (e.g. not a string). */
  rejected: boolean;
  success: boolean;
  /** One-line explanation for the learner. */
  summary: string;
};

/** Minimal surface of the sql.js module used here (kept local so this file has no sql.js import). */
export type SqlStatement = { bind(values: unknown[]): boolean; step(): boolean; getAsObject(): Record<string, unknown>; free(): void };
export type SqlDatabase = { run(sql: string): unknown; exec(sql: string): { columns: string[]; values: unknown[][] }[]; prepare(sql: string): SqlStatement; close(): void };
export type SqlEngine = { Database: new () => SqlDatabase };

export const MAX_SANDBOX_INPUT = 300;
const MAX_ROWS = 20;
const MAX_SCANS = 3;
/** Functions that can allocate huge values or touch files; never needed for these missions. */
const SQL_FORBIDDEN = /\b(zeroblob|randomblob|printf|format|replace|load_extension|readfile|writefile|edit|fts3_tokenizer)\s*\(/i;
const NOSQL_OPERATORS = new Set(['$eq', '$ne', '$gt', '$gte', '$lt', '$lte', '$in', '$nin', '$regex', '$options', '$exists', '$not']);

const fill = (template: string, input: string) => template.split('{input}').join(input);
const text = (v: unknown) => v === null || v === undefined ? 'NULL' : typeof v === 'object' ? JSON.stringify(v) : String(v);

// ---------------------------------------------------------------------------
// SQL (sql.js)
// ---------------------------------------------------------------------------
/** Runs the vulnerable or the patched query once on a fresh in-memory database. */
export function runSql(engine: SqlEngine, sb: SqlSandbox, input: string, secure: boolean): SandboxRun {
  const mode = secure ? 'secure' : 'vulnerable';
  const bind = (list: string[]) => list.map(p => p === '{input}' ? input : p);
  const params = bind(secure ? sb.safeParams : sb.params ?? []);
  const bound = secure || sb.params !== undefined;
  const query = bound ? `${secure ? sb.safeQuery : sb.query}\n-- 바인딩된 값: ${params.map(p => JSON.stringify(p)).join(', ')}` : fill(sb.query, input);
  const fail = (error: string, summary: string): SandboxRun => ({ mode, query, rows: [], error, rejected: false, success: false, summary });
  if (input.length > MAX_SANDBOX_INPUT) return fail(`입력이 너무 깁니다 (${MAX_SANDBOX_INPUT}자 이하).`, '실습 DB를 보호하기 위해 실행하지 않았습니다.');
  if (!secure && SQL_FORBIDDEN.test(input)) return fail('이 실습에서 허용하지 않는 SQL 함수가 들어 있습니다.', '실습 DB를 보호하기 위해 실행하지 않았습니다.');
  const db = new engine.Database();
  try {
    db.run(sb.setup);
    const sql = secure ? sb.safeQuery : bound ? sb.query : query;
    if (!secure) {
      // Cost guard: refuse recursive queries and large joins before running anything.
      // prepare() compiles only the first statement, like a DB driver without multi-statement
      // support: anything after a ; is ignored instead of being executed.
      const plan: string[] = [];
      try {
        const explain = db.prepare(`EXPLAIN QUERY PLAN ${sql}`);
        try { while (plan.length < 50 && explain.step()) plan.push(String(explain.getAsObject().detail ?? '')); } finally { explain.free(); }
      } catch (error) { return fail(sqlError(error), 'SQL 문법 오류로 쿼리가 실행되지 않았습니다. 입력이 SQL 문장을 어떻게 바꿨는지 확인하세요.'); }
      if (plan.some(p => /RECURSIVE/i.test(p)) || plan.filter(p => /^(SCAN|SEARCH)\b/.test(p)).length > MAX_SCANS) return fail('실습 DB를 보호하기 위해 재귀 쿼리나 큰 조인은 실행하지 않습니다.', '실행하지 않았습니다.');
    }
    const stmt = db.prepare(sql);
    const rows: Record<string, string>[] = [];
    try {
      if (bound) stmt.bind(params);
      while (rows.length < MAX_ROWS && stmt.step()) rows.push(Object.fromEntries(Object.entries(stmt.getAsObject()).map(([k, v]) => [k, text(v)])));
    } finally { stmt.free(); }
    const success = !secure && (sb.successIf ? rows.some(r => r[sb.successIf!.column] !== sb.successIf!.notEquals) : rows.length > 0);
    if (sb.text) {
      const say = (t: string) => t.replaceAll('{count}', String(rows.length)).replace(/\{first\.([A-Za-z0-9_]+)\}/g, (_, c: string) => rows[0]?.[c] ?? '');
      return { mode, query, rows, error: null, rejected: false, success, summary: say(success ? sb.text.success : secure ? sb.text.secureNone : rows.length ? sb.text.none : sb.text.secureNone) };
    }
    const who = rows[0]?.name ? ` (첫 번째 계정: ${rows[0].name}${rows[0].role ? `, 권한 ${rows[0].role}` : ''})` : '';
    return { mode, query, rows, error: null, rejected: false, success, summary: rows.length
      ? `${rows.length}개 행이 반환되어 비밀번호 없이 로그인되었습니다${who}.`
      : secure ? '입력이 데이터로만 비교되어 일치하는 사용자가 없습니다. 로그인 실패.' : '일치하는 사용자가 없어 로그인에 실패했습니다.' };
  } catch (error) {
    return fail(sqlError(error), 'SQL 문법 오류로 쿼리가 실행되지 않았습니다. 입력이 SQL 문장을 어떻게 바꿨는지 확인하세요.');
  } finally { db.close(); }
}
function sqlError(error: unknown) {
  return (error instanceof Error ? error.message : String(error)).slice(0, 200);
}

// ---------------------------------------------------------------------------
// NoSQL (mingo — MongoDB query language on an in-memory array)
// ---------------------------------------------------------------------------
/** The request value as an API would receive it from a JSON body: valid JSON is parsed, anything else stays a string. */
export function parseRequestValue(input: string): unknown {
  const t = input.trim();
  if (/^[{["\d-]|^(true|false|null)$/.test(t)) { try { return JSON.parse(t); } catch { /* plain text */ } }
  return input;
}
/** Only plain query operators are allowed; anything that could run code ($where, $function, $expr …) is refused. */
export function nosqlValueError(value: unknown, depth = 0): string | null {
  if (depth > 4) return '조건이 너무 깊게 중첩되어 있습니다.';
  if (Array.isArray(value)) {
    if (value.length > 10) return '배열 값이 너무 깁니다.';
    for (const v of value) { const e = nosqlValueError(v, depth + 1); if (e) return e; }
    return null;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (k.startsWith('$') && !NOSQL_OPERATORS.has(k)) return `이 실습에서 허용하지 않는 연산자입니다: ${k}`;
      if (k === '$regex' && (typeof v !== 'string' || v.length > 60)) return '$regex 값은 60자 이하 문자열이어야 합니다.';
      const e = nosqlValueError(v, depth + 1);
      if (e) return e;
    }
  }
  return null;
}
function placeInput(filter: unknown, value: unknown): unknown {
  if (filter === '{input}') return value;
  if (Array.isArray(filter)) return filter.map(f => placeInput(f, value));
  if (filter && typeof filter === 'object') return Object.fromEntries(Object.entries(filter).map(([k, v]) => [k, placeInput(v, value)]));
  return filter;
}
export function runNoSql(sb: NoSqlSandbox, input: string, secure: boolean): SandboxRun {
  const mode = secure ? 'secure' : 'vulnerable';
  const value = parseRequestValue(input);
  const filter = placeInput(sb.filter, value) as Record<string, unknown>;
  const query = `db.${sb.collection}.findOne(${JSON.stringify(filter)})`;
  const base = { mode, query, rows: [] as Record<string, string>[], error: null as string | null, rejected: false, success: false } as const;
  if (input.length > MAX_SANDBOX_INPUT) return { ...base, error: `입력이 너무 깁니다 (${MAX_SANDBOX_INPUT}자 이하).`, summary: '실행하지 않았습니다.' };
  if (secure && typeof value !== 'string') {
    return { ...base, query: `typeof password === '${value === null ? 'object' : typeof value}' → 문자열이 아니므로 400 Bad Request`, rejected: true, summary: '문자열이 아닌 값이라 쿼리를 실행하기 전에 요청을 거부했습니다.' };
  }
  const bad = nosqlValueError(value);
  if (bad) return { ...base, error: bad, summary: '실행하지 않았습니다.' };
  try {
    const found = new Query(filter).find(sb.docs).limit(1).all() as Record<string, unknown>[];
    const rows = found.map(d => Object.fromEntries(sb.fields.map(f => [f, text(d[f])])));
    const success = !secure && rows.length > 0;
    return { ...base, rows, success, summary: rows.length
      ? `문서가 반환되어 비밀번호 없이 로그인되었습니다 (계정: ${rows[0].name ?? '?'}${rows[0].role ? `, 권한 ${rows[0].role}` : ''}).`
      : '조건에 맞는 문서가 없어 로그인에 실패했습니다.' };
  } catch (error) {
    return { ...base, error: sqlError(error), summary: '쿼리 조건이 올바르지 않아 실행되지 않았습니다.' };
  }
}

// ---------------------------------------------------------------------------
// HTML (browser only): the victim's page inside <iframe sandbox="allow-scripts" srcdoc>.
// Without allow-same-origin the frame has an opaque origin: scripts run, but cannot read
// this site's cookies or storage. A small prelude reports what the payload did.
// ---------------------------------------------------------------------------
export const escapeHtml = (v: string) => v.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
export function htmlDocument(sb: HtmlSandbox, input: string, secure: boolean, token: string) {
  const report = `function r(k,d){try{parent.postMessage({sg:'xss',t:${JSON.stringify(token)},k:k,d:String(d).slice(0,200)},'*')}catch(e){}}`;
  const prelude = `<script>(function(){${report}
try{Object.defineProperty(document,'cookie',{get:function(){r('cookie','');return ${JSON.stringify(sb.cookie)};},set:function(){}})}catch(e){}
['alert','confirm','prompt','print'].forEach(function(n){window[n]=function(m){r(n,m===undefined?'':m)}});
window.fetch=function(u){r('fetch',u);return new Promise(function(){})};
window.addEventListener('load',function(){setTimeout(function(){r('done','')},150)});
})();</script>`;
  const body = fill(sb.template, secure ? escapeHtml(input) : input);
  return `<!doctype html><html><head><meta charset="utf-8">${prelude}<style>body{font:14px/1.5 system-ui,sans-serif;margin:12px;color:#1d1f24}.comment{padding:8px 10px;border:1px solid #d6d9de;border-radius:6px;background:#fafbfc}</style></head><body><p style="margin:0 0 6px;color:#667">피해자 화면 · 게시판 댓글</p>${body}</body></html>`;
}

// ---------------------------------------------------------------------------
// Validation (admin edits and seed data)
// ---------------------------------------------------------------------------
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown, max: number) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;
export function sandboxShapeErrors(sb: unknown): string[] {
  if (!isObj(sb)) return ['sandbox는 객체여야 합니다.'];
  const e: string[] = [];
  if (sb.kind === 'sql') {
    if (!str(sb.setup, 4000)) e.push('sandbox.setup은 1~4000자 SQL이어야 합니다.');
    const vp = sb.params;
    if (vp !== undefined) {
      if (!Array.isArray(vp) || !vp.every(p => typeof p === 'string' && p.length <= 200) || !vp.includes('{input}') || typeof sb.query !== 'string' || (sb.query.match(/\?/g) ?? []).length !== vp.length) e.push('sandbox.params는 "{input}"을 포함하고 query의 ? 개수와 같아야 합니다.');
    } else if (!str(sb.query, 500) || !(sb.query as string).includes('{input}')) e.push('sandbox.query는 {input}을 포함한 500자 이하 SQL이어야 합니다.');
    if (!str(sb.safeQuery, 500) || (sb.safeQuery as string).includes('{input}')) e.push('sandbox.safeQuery는 ? 자리표시자를 쓰는 500자 이하 SQL이어야 합니다({input} 금지).');
    const params = sb.safeParams;
    if (!Array.isArray(params) || params.length > 10 || !params.every(p => typeof p === 'string' && p.length <= 200) || !params.includes('{input}')) e.push('sandbox.safeParams는 "{input}"을 포함한 문자열 배열이어야 합니다.');
    else if (typeof sb.safeQuery === 'string' && (sb.safeQuery.match(/\?/g) ?? []).length !== params.length) e.push('sandbox.safeQuery의 ? 개수와 safeParams 개수가 같아야 합니다.');
  } else if (sb.kind === 'nosql') {
    if (typeof sb.collection !== 'string' || !/^[a-z][a-z0-9_]{0,30}$/.test(sb.collection)) e.push('sandbox.collection은 영문 소문자 컬렉션 이름이어야 합니다.');
    const docs = sb.docs;
    if (!Array.isArray(docs) || !docs.length || docs.length > 50 || !docs.every(d => isObj(d) && Object.values(d).every(v => ['string', 'number', 'boolean'].includes(typeof v) && String(v).length <= 300))) e.push('sandbox.docs는 문자열·숫자·불리언 값만 가진 문서 1~50개여야 합니다.');
    if (!isObj(sb.filter) || !JSON.stringify(sb.filter).includes('"{input}"')) e.push('sandbox.filter는 "{input}" 자리를 가진 객체여야 합니다.');
    if (!Array.isArray(sb.fields) || !sb.fields.length || !sb.fields.every(f => typeof f === 'string' && /^[A-Za-z0-9_]{1,40}$/.test(f))) e.push('sandbox.fields는 보여 줄 필드 이름 배열이어야 합니다.');
  } else if (sb.kind === 'html') {
    if (!str(sb.template, 500) || !(sb.template as string).includes('{input}')) e.push('sandbox.template은 {input}을 포함한 500자 이하 HTML이어야 합니다.');
    if (!str(sb.cookie, 200)) e.push('sandbox.cookie는 1~200자 문자열이어야 합니다.');
  } else {
    const live = liveShapeErrors(sb);
    if (live) e.push(...live);
    else e.push("sandbox.kind는 'sql', 'nosql', 'html', 'password', 'hmac', 'race', 'transport', 'failopen' 중 하나여야 합니다.");
  }
  return e;
}
/** Real-execution checks shared by sync (nosql) and async (sql) validators. */
export function sandboxBehaviorErrors(run: (input: string, secure: boolean) => SandboxRun, m: { sample: string; normal: string; variant: string }): string[] {
  const e: string[] = [];
  if (!run(m.sample, false).success) e.push('sandbox: 공격 예제(sample)가 실제 실행에서 성공하지 않습니다.');
  if (run(m.sample, true).success) e.push('sandbox: 공격 예제(sample)가 안전한 코드에서도 성공합니다.');
  if (run(m.normal, false).success) e.push('sandbox: 정상 입력(normal)이 실제 실행에서 공격으로 성공합니다.');
  if (!run(m.variant, false).success) e.push('sandbox: 방어 실습의 변형 공격(variant)이 실제 실행에서 성공하지 않습니다.');
  return e;
}

// ---------------------------------------------------------------------------
// More real-execution sandboxes. Each one runs the vulnerable (or patched) code for real on
// throwaway fake data. Server-only kinds get hashing/crypto from the caller (node:crypto),
// so this module still has no Node or DOM imports.
//   password  → a real dictionary + brute-force attack against the SHA-256 hash of the password
//   hmac      → the learner edits a signed order; the patched code really verifies HMAC-SHA256
//   race      → N real concurrent requests against check-then-act coupon code
//   transport → the payment request is really encrypted (AES-256-GCM) or sent as plaintext
//   failopen  → a real permission-service call with a real timeout, fail-open vs fail-closed
// ---------------------------------------------------------------------------
export type SandboxTools = {
  sha256(text: string): string;
  hmac(key: string, text: string): string;
  /** AES-256-GCM with a fresh random key; returns hex. */
  encrypt(text: string): string;
};
export type PasswordSandbox = { kind: 'password'; minLength: number; wordlist: string[] };
export type HmacSandbox = { kind: 'hmac'; endpoint: string; original: string; key: string };
export type RaceSandbox = { kind: 'race'; coupon: string; maxRequests: number; delayMs: number };
export type TransportSandbox = { kind: 'transport'; host: string; body: string; encrypted: string[] };
export type FailOpenSandbox = { kind: 'failopen'; resource: string; timeoutMs: number };
export type LiveSandbox = PasswordSandbox | HmacSandbox | RaceSandbox | TransportSandbox | FailOpenSandbox;
/** Kinds the server runs with SandboxTools (the browser never needs their data). */
export const SERVER_KINDS = ['password', 'hmac', 'transport', 'failopen'] as const;

const result = (mode: 'vulnerable' | 'secure', query: string, extra: Partial<SandboxRun> & { summary: string }): SandboxRun =>
  ({ mode, query, rows: [], error: null, rejected: false, success: false, ...extra });
const short = (hex: string) => `${hex.slice(0, 16)}…`;

/* ---------- password: real cracking ---------- */
const PASSWORD_BUDGET = 150_000;
function* passwordGuesses(wordlist: string[]): Generator<[string, string]> {
  const suffixes = ['', '1', '12', '123', '1234', '!', '!!', '01', '2024', '2025', '2026', '@', '#'];
  for (const w of wordlist) for (const base of new Set([w, w[0] ? w[0].toUpperCase() + w.slice(1) : w])) for (const s of suffixes) yield [base + s, '사전 대입 (흔한 비밀번호 + 변형)'];
  for (let len = 1; len <= 5; len++) for (let n = 0; n < 10 ** len; n++) yield [String(n).padStart(len, '0'), `숫자 ${len}자리 전수 대입`];
  const a = 'abcdefghijklmnopqrstuvwxyz';
  for (const x of a) yield [x, '소문자 1~3자리 전수 대입'];
  for (const x of a) for (const y of a) yield [x + y, '소문자 1~3자리 전수 대입'];
  for (const x of a) for (const y of a) for (const z of a) yield [x + y + z, '소문자 1~3자리 전수 대입'];
}
export function runPassword(tools: SandboxTools, sb: PasswordSandbox, input: string, secure: boolean): SandboxRun {
  const mode = secure ? 'secure' : 'vulnerable';
  const len = [...input].length;
  if (len > 64) return result(mode, '가입 요청', { error: '64자 이하로 입력하세요.', summary: '실행하지 않았습니다.' });
  const lower = input.toLowerCase();
  const leaked = sb.wordlist.some(w => lower === w || lower.startsWith(w) && /^[0-9!@#]*$/.test(lower.slice(w.length)));
  if (secure) {
    const reasons = [len < sb.minLength ? `길이 ${len}자 < ${sb.minLength}자` : '', leaked ? '유출·흔한 비밀번호 목록에 있음' : ''].filter(Boolean);
    const query = `가입 정책 검사: 길이 ${len}자 (최소 ${sb.minLength}자) · 흔한 비밀번호 목록 ${sb.wordlist.length}개와 비교`;
    return reasons.length
      ? result(mode, query, { rejected: true, summary: `가입 거부: ${reasons.join(', ')}` })
      : result(mode, query, { summary: '정책을 통과해 가입되었습니다. 저장 시에는 bcrypt 같은 느린 해시를 씁니다.' });
  }
  const stored = tools.sha256(input);
  const query = `POST /signup  → 정책 검사 없이 가입됨\n저장된 비밀번호 해시: sha256 = ${short(stored)}\n공격자: 흔한 비밀번호 사전(${sb.wordlist.length}개 × 변형) → 숫자 1~5자리 → 소문자 1~3자리 순서로 해시를 계산해 비교 (최대 ${PASSWORD_BUDGET.toLocaleString('ko-KR')}회)`;
  const started = Date.now();
  let tries = 0;
  let stage = '';
  for (const [guess, how] of passwordGuesses(sb.wordlist)) {
    if (++tries > PASSWORD_BUDGET) { tries = PASSWORD_BUDGET; break; }
    stage = how;
    if (tools.sha256(guess) === stored) {
      const ms = Date.now() - started;
      return result(mode, query, { success: true, rows: [{ 방법: how, 시도: tries.toLocaleString('ko-KR'), 걸린시간: `${ms}ms`, 찾은비밀번호: guess }],
        summary: `${tries.toLocaleString('ko-KR')}번째 시도(${ms}ms)에 비밀번호가 뚫려 계정이 탈취되었습니다. 방법: ${how}` });
    }
  }
  const ms = Date.now() - started;
  return result(mode, query, { rows: [{ 방법: stage || '-', 시도: tries.toLocaleString('ko-KR'), 걸린시간: `${ms}ms`, 찾은비밀번호: '(못 찾음)' }],
    summary: `${tries.toLocaleString('ko-KR')}번 대입했지만 뚫리지 않았습니다. 정책이 없어 가입은 되었지만, 이 비밀번호는 이번 공격 범위 밖입니다.` });
}

/* ---------- hmac: real signature verification ---------- */
const canonical = (v: unknown): string => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
  : v && typeof v === 'object' ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`).join(',')}}` : JSON.stringify(v);
export function runHmac(tools: SandboxTools, sb: HmacSandbox, input: string, secure: boolean): SandboxRun {
  const mode = secure ? 'secure' : 'vulnerable';
  const signature = tools.hmac(sb.key, sb.original);
  const head = `POST ${sb.endpoint}\nX-Signature: ${short(signature)}   (원래 주문에 서버가 붙여 준 HMAC-SHA256 서명)\n${input}`;
  if (input.length > 300) return result(mode, head, { error: '300자 이하로 입력하세요.', summary: '실행하지 않았습니다.' });
  let order: unknown;
  try { order = JSON.parse(input); } catch { return result(mode, head, { error: 'JSON 형식이 아닙니다.', summary: '주문 본문을 해석하지 못해 처리하지 않았습니다. 원래 주문의 JSON에서 값만 바꿔 보세요.' }); }
  if (!order || typeof order !== 'object' || Array.isArray(order)) return result(mode, head, { error: '주문은 JSON 객체여야 합니다.', summary: '처리하지 않았습니다.' });
  const original = JSON.parse(sb.original) as Record<string, unknown>;
  const o = order as Record<string, unknown>;
  const keys = [...new Set([...Object.keys(original), ...Object.keys(o)])];
  const changed = keys.filter(k => canonical(original[k]) !== canonical(o[k]));
  const rows = keys.map(k => ({ 필드: k, 원래값: k in original ? canonical(original[k]) : '(없음)', 받은값: k in o ? canonical(o[k]) : '(없음)', 변경: changed.includes(k) ? '변조됨' : '' }));
  if (secure) {
    const actual = tools.hmac(sb.key, input);
    const query = `${head}\n→ verifySignature: HMAC-SHA256(서버 키, 받은 본문) = ${short(actual)}\n   받은 서명 = ${short(signature)}  → ${actual === signature ? '일치' : '불일치'}`;
    return actual === signature
      ? result(mode, query, { rows, summary: '서명이 일치해 원래 주문을 처리했습니다.' })
      : result(mode, query, { rejected: true, rows, summary: '받은 본문으로 계산한 서명이 원래 서명과 달라 주문을 거부했습니다. 한 글자만 바뀌어도 서명이 완전히 달라집니다.' });
  }
  const query = `${head}\n→ processOrder(JSON.parse(body))   // 서명 확인 없음`;
  return changed.length
    ? result(mode, query, { success: true, rows, summary: `서명 확인 없이 변조된 주문이 처리되었습니다: ${changed.map(k => `${k} ${k in original ? canonical(original[k]) : '(없음)'} → ${k in o ? canonical(o[k]) : '(삭제)'}`).join(', ')}` })
    : result(mode, query, { rows, summary: '바뀐 값이 없어 원래 주문 그대로 처리되었습니다. 금액 같은 값을 바꿔 보세요.' });
}

/* ---------- race: real concurrent requests ---------- */
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
export async function runRace(sb: RaceSandbox, input: string, secure: boolean): Promise<SandboxRun> {
  const mode = secure ? 'secure' : 'vulnerable';
  const n = /^\s*\d{1,3}\s*$/.test(input) ? Number(input) : NaN;
  const query = secure
    ? `동시 요청 ${Number.isNaN(n) ? '?' : n}개 → claimCouponOnce(user, "${sb.coupon}")  // (user, coupon) 고유 제약으로 먼저 기록 → 할인`
    : `동시 요청 ${Number.isNaN(n) ? '?' : n}개 → if (!used("${sb.coupon}")) { await db 지연 ${sb.delayMs}ms; markUsed(); applyDiscount(); }`;
  if (Number.isNaN(n) || n < 1 || n > sb.maxRequests) return result(mode, query, { error: `1~${sb.maxRequests} 사이의 정수를 입력하세요.`, summary: '실행하지 않았습니다.' });
  const db = { used: false, discounts: 0 };
  const started = Date.now();
  const request = async (i: number) => {
    if (secure) {
      // Atomic claim: check-and-set happens in one step (like an insert with a unique index).
      if (db.used) return { 요청: `#${i}`, 확인시점: '이미 사용됨', 결과: '거부 (고유 제약 위반)' };
      db.used = true;
      await sleep(sb.delayMs);
      db.discounts++;
      return { 요청: `#${i}`, 확인시점: '미사용 → 즉시 사용 기록', 결과: '할인 적용' };
    }
    const seen = db.used;
    await sleep(sb.delayMs); // the gap between "check" and "act"
    if (seen) return { 요청: `#${i}`, 확인시점: '이미 사용됨', 결과: '거부' };
    db.used = true;
    db.discounts++;
    return { 요청: `#${i}`, 확인시점: '미사용', 결과: '할인 적용' };
  };
  const rows = await Promise.all(Array.from({ length: n }, (_, i) => request(i + 1)));
  const ms = Date.now() - started;
  const success = !secure && db.discounts > 1;
  return result(mode, query, { rows: rows.slice(0, 20), success,
    summary: success ? `${n}개 요청이 ${ms}ms 안에 동시에 처리되어 1회용 쿠폰(${sb.coupon}) 할인이 ${db.discounts}번 적용되었습니다.`
      : `${n}개 요청 중 쿠폰 할인은 ${db.discounts}번만 적용되었습니다.` });
}

/* ---------- transport: real encryption vs plaintext ---------- */
export function runTransport(tools: SandboxTools, sb: TransportSandbox, input: string, secure: boolean): SandboxRun {
  const mode = secure ? 'secure' : 'vulnerable';
  const proto = input.trim().toLowerCase();
  const query = `${proto || '?'}://${sb.host}/charge\n${sb.body}`;
  if (!/^[a-z][a-z0-9+.-]{0,15}$/.test(proto)) return result(mode, query, { error: '프로토콜 이름(예: http, https)을 입력하세요.', summary: '전송하지 않았습니다.' });
  const encrypted = sb.encrypted.includes(proto);
  if (secure && proto !== 'https') return result(mode, query, { rejected: true, summary: `${proto}는 허용되지 않아 전송 전에 거부했습니다 (HTTPS만 허용).` });
  const captured = encrypted ? tools.encrypt(sb.body) : sb.body;
  const rows = [{ 구간: '공용 Wi-Fi에서 가로챈 데이터', 내용: encrypted ? `${captured.slice(0, 96)}…` : captured }];
  return encrypted
    ? result(mode, query, { rows, summary: `${proto}는 TLS로 암호화되어 가로챈 데이터가 의미 없는 바이트(AES-256-GCM 암호문)입니다.` })
    : result(mode, query, { rows, success: true, summary: `${proto}는 암호화되지 않아 결제 정보가 평문 그대로 가로채졌습니다.` });
}

/* ---------- failopen: real timeout / error handling ---------- */
export async function runFailOpen(sb: FailOpenSandbox, input: string, secure: boolean): Promise<SandboxRun> {
  const mode = secure ? 'secure' : 'vulnerable';
  const state = input.trim().toLowerCase();
  const states = ['ok', 'deny', 'timeout', 'error', 'refused'];
  const code = secure ? 'try { return await checkPermission(); } catch (e) { logOnServer(e); return false; }' : 'try { return await checkPermission(); } catch { return true; }';
  const query = `GET ${sb.resource}  (요청자: ${state === 'ok' ? 'student, 권한 있음' : 'guest01, 권한 없음'})\n권한 서비스 상태: ${state || '?'}\n${code}`;
  if (!states.includes(state)) return result(mode, query, { error: `${states.join(', ')} 중 하나를 입력하세요.`, summary: '실행하지 않았습니다.' });
  const started = Date.now();
  const checkPermission = () => new Promise<boolean>((resolve, reject) => {
    if (state === 'ok') return void setTimeout(() => resolve(true), 5); // service says: allowed (this request is authorized)
    if (state === 'deny') return void setTimeout(() => resolve(false), 5);
    if (state === 'error') return void setTimeout(() => reject(new Error('authz-service: 500 Internal Server Error')), 5);
    if (state === 'refused') return void reject(new Error('authz-service: ECONNREFUSED'));
    // timeout: the service never answers; the client gives up after timeoutMs
  });
  const withTimeout = <T,>(p: Promise<T>) => Promise.race([p, new Promise<T>((_, reject) => setTimeout(() => reject(new Error(`authz-service: ${sb.timeoutMs}ms 시간 초과`)), sb.timeoutMs))]);
  let granted: boolean;
  let caught = '';
  try { granted = await withTimeout(checkPermission()); }
  catch (error) { caught = error instanceof Error ? error.message : String(error); granted = !secure; }
  const ms = Date.now() - started;
  const rows = [{ 단계: 'checkPermission()', 결과: caught ? `예외: ${caught}` : granted ? '허용 응답' : '거부 응답', 걸린시간: `${ms}ms` }, { 단계: '최종 결정', 결과: granted ? '접근 허용' : '접근 거부', 걸린시간: '' }];
  const success = !secure && granted && state !== 'ok';
  return result(mode, query, { rows, success, rejected: secure && !granted && Boolean(caught),
    summary: success ? `권한 확인이 실패(${caught})했는데 catch가 true를 돌려줘 ${sb.resource} 접근이 허용되었습니다.`
      : caught ? `권한 확인 실패(${caught}) → 접근 거부 (fail closed)` : granted ? '권한 서비스가 허용해 정상 처리되었습니다.' : '권한 서비스가 거부해 접근이 막혔습니다.' });
}

/** Runs any live sandbox. */
export async function runLive(tools: SandboxTools, sb: LiveSandbox, input: string, secure: boolean): Promise<SandboxRun> {
  switch (sb.kind) {
    case 'password': return runPassword(tools, sb, input, secure);
    case 'hmac': return runHmac(tools, sb, input, secure);
    case 'race': return runRace(sb, input, secure);
    case 'transport': return runTransport(tools, sb, input, secure);
    case 'failopen': return runFailOpen(sb, input, secure);
  }
}
export function liveShapeErrors(sb: Record<string, unknown>): string[] | null {
  const e: string[] = [];
  const s = (v: unknown, max: number) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;
  const int = (v: unknown, min: number, max: number) => typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;
  if (sb.kind === 'password') {
    if (!int(sb.minLength, 4, 64)) e.push('sandbox.minLength는 4~64 정수여야 합니다.');
    if (!Array.isArray(sb.wordlist) || !sb.wordlist.length || sb.wordlist.length > 300 || !sb.wordlist.every(w => typeof w === 'string' && /^[a-z0-9!@#._-]{1,30}$/.test(w))) e.push('sandbox.wordlist는 소문자 비밀번호 1~300개 배열이어야 합니다.');
  } else if (sb.kind === 'hmac') {
    if (!s(sb.endpoint, 100)) e.push('sandbox.endpoint가 필요합니다.');
    if (!s(sb.key, 200)) e.push('sandbox.key가 필요합니다.');
    let ok = false; try { const o = JSON.parse(String(sb.original)); ok = !!o && typeof o === 'object' && !Array.isArray(o); } catch { /* invalid */ }
    if (!ok || !s(sb.original, 300)) e.push('sandbox.original은 300자 이하 JSON 객체 문자열이어야 합니다.');
  } else if (sb.kind === 'race') {
    if (!s(sb.coupon, 40)) e.push('sandbox.coupon이 필요합니다.');
    if (!int(sb.maxRequests, 2, 50)) e.push('sandbox.maxRequests는 2~50 정수여야 합니다.');
    if (!int(sb.delayMs, 1, 200)) e.push('sandbox.delayMs는 1~200 정수여야 합니다.');
  } else if (sb.kind === 'transport') {
    if (!s(sb.host, 100) || !s(sb.body, 300)) e.push('sandbox.host와 body가 필요합니다.');
    if (!Array.isArray(sb.encrypted) || !sb.encrypted.includes('https') || !sb.encrypted.every(p => typeof p === 'string')) e.push("sandbox.encrypted는 'https'를 포함한 프로토콜 배열이어야 합니다.");
  } else if (sb.kind === 'failopen') {
    if (!s(sb.resource, 100)) e.push('sandbox.resource가 필요합니다.');
    if (!int(sb.timeoutMs, 10, 2000)) e.push('sandbox.timeoutMs는 10~2000 정수여야 합니다.');
  } else return null;
  return e;
}
/** What the browser may see of a sandbox: server-only kinds keep their data (keys, wordlists) on the server. */
export function publicSandbox(sb: Sandbox): Sandbox | { kind: LiveSandbox['kind'] } {
  if (sb.kind === 'sql' || sb.kind === 'nosql' || sb.kind === 'html' || sb.kind === 'race') return sb;
  return { kind: sb.kind };
}

// ---------------------------------------------------------------------------
// Learner patches: on sql / nosql / html missions the learner rewrites the vulnerable code
// itself, and the server really runs that code against the attack, a variant and a normal
// request. The same pure functions render the browser preview.
// ---------------------------------------------------------------------------
export const PATCH_KINDS = ['sql', 'nosql', 'html'] as const;
export type PatchableSandbox = SqlSandbox | NoSqlSandbox | HtmlSandbox;
export const MAX_PATCH = 600;
/** Prefix of errors in the patch itself (not in running it). */
export const PATCH_ERROR = '패치 오류: ';
export const isPatchable = (sb: { kind: string } | null | undefined): sb is PatchableSandbox => !!sb && (PATCH_KINDS as readonly string[]).includes(sb.kind);

/** The code the editor starts with: the vulnerable version, written in the patch syntax. */
export function patchStarter(sb: PatchableSandbox): string {
  if (sb.kind === 'sql') return sb.query;
  if (sb.kind === 'nosql') return JSON.stringify(sb.filter);
  return sb.template;
}

/** SQL patch: `?` binds the input as a value, '{input}' pastes it into the SQL text. One SELECT only. */
export function runSqlPatch(engine: SqlEngine, sb: SqlSandbox, code: string, input: string): SandboxRun {
  const fail = (error: string): SandboxRun => ({ mode: 'secure', query: code, rows: [], error: `${PATCH_ERROR}${error}`, rejected: false, success: false, summary: '패치한 코드를 실행하지 않았습니다.' });
  if (code.length > MAX_PATCH) return fail(`코드는 ${MAX_PATCH}자 이하여야 합니다.`);
  if (!/^\s*select\b/i.test(code)) return fail('SELECT 문 하나만 실행할 수 있습니다.');
  if (SQL_FORBIDDEN.test(code)) return fail('이 실습에서 허용하지 않는 SQL 함수가 들어 있습니다.');
  const binds = (code.match(/\?/g) ?? []).length;
  if (!binds && !code.includes('{input}')) return fail('입력값을 쓰지 않는 쿼리입니다. ? 또는 {input} 자리를 넣으세요.');
  const run = runSql(engine, { ...sb, query: fill(code, input), params: Array(binds).fill('{input}') }, input, false);
  return { ...run, mode: 'secure' };
}

/** NoSQL patch: the learner's findOne() filter as JSON; "{input}" marks where the request value goes. */
export function runNoSqlPatch(sb: NoSqlSandbox, code: string, input: string): SandboxRun {
  const fail = (error: string): SandboxRun => ({ mode: 'secure', query: code, rows: [], error: `${PATCH_ERROR}${error}`, rejected: false, success: false, summary: '패치한 코드를 실행하지 않았습니다.' });
  if (code.length > MAX_PATCH) return fail(`코드는 ${MAX_PATCH}자 이하여야 합니다.`);
  let filter: unknown;
  try { filter = JSON.parse(code); } catch { return fail('필터가 올바른 JSON이 아닙니다.'); }
  if (!filter || typeof filter !== 'object' || Array.isArray(filter)) return fail('필터는 JSON 객체여야 합니다.');
  if (!code.includes('"{input}"')) return fail('요청 값이 들어갈 "{input}" 자리가 없습니다.');
  const bad = nosqlValueError(filter);
  if (bad) return fail(bad);
  return { ...runNoSql({ ...sb, filter: filter as Record<string, unknown> }, input, false), mode: 'secure' };
}

/** HTML patch tokens: {input} raw · {escapeHtml(input)} special characters as text · {stripScriptTags(input)} removes <script> tags only. */
const HTML_TOKEN = /\{(input|escapeHtml\(input\)|stripScriptTags\(input\))\}/g;
export function renderHtmlPatch(template: string, input: string) {
  const parts: string[] = [];
  const html = template.replace(HTML_TOKEN, (_, token: string) => {
    const v = token === 'input' ? input : token === 'escapeHtml(input)' ? escapeHtml(input) : input.replace(/<\/?\s*script\b[^>]*>/gi, '');
    parts.push(v);
    return v;
  });
  // Markup characters that come from the input can create tags or break out of an attribute.
  return { html, usesInput: parts.length > 0, unsafe: parts.some(v => /[<>"']/.test(v)) };
}
export function runHtmlPatch(sb: HtmlSandbox, code: string, input: string): SandboxRun {
  const base = { mode: 'secure' as const, query: code, rows: [] as Record<string, string>[], rejected: false };
  if (code.length > MAX_PATCH) return { ...base, error: `${PATCH_ERROR}코드는 ${MAX_PATCH}자 이하여야 합니다.`, success: false, summary: '실행하지 않았습니다.' };
  const r = renderHtmlPatch(code, input);
  if (!r.usesInput) return { ...base, error: `${PATCH_ERROR}댓글이 들어갈 자리({input}, {escapeHtml(input)}, {stripScriptTags(input)})가 없습니다.`, success: false, summary: '실행하지 않았습니다.' };
  return { ...base, query: r.html, error: null, success: r.unsafe,
    summary: r.unsafe ? '입력의 <, >, 따옴표가 그대로 HTML에 들어가 태그나 속성을 만들 수 있습니다. 스크립트가 실행될 수 있습니다.' : '입력의 특수문자가 글자로 바뀌어 태그가 만들어지지 않습니다.' };
}
