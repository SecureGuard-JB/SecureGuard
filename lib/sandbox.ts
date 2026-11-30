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
export type Sandbox = SqlSandbox | NoSqlSandbox | HtmlSandbox;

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
  const params = sb.safeParams.map(p => p === '{input}' ? input : p);
  const query = secure ? `${sb.safeQuery}\n-- 바인딩된 값: ${params.map(p => JSON.stringify(p)).join(', ')}` : fill(sb.query, input);
  const fail = (error: string, summary: string): SandboxRun => ({ mode, query, rows: [], error, rejected: false, success: false, summary });
  if (input.length > MAX_SANDBOX_INPUT) return fail(`입력이 너무 깁니다 (${MAX_SANDBOX_INPUT}자 이하).`, '실습 DB를 보호하기 위해 실행하지 않았습니다.');
  if (!secure && SQL_FORBIDDEN.test(input)) return fail('이 실습에서 허용하지 않는 SQL 함수가 들어 있습니다.', '실습 DB를 보호하기 위해 실행하지 않았습니다.');
  const db = new engine.Database();
  try {
    db.run(sb.setup);
    const sql = secure ? sb.safeQuery : query;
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
      if (secure) stmt.bind(params);
      while (rows.length < MAX_ROWS && stmt.step()) rows.push(Object.fromEntries(Object.entries(stmt.getAsObject()).map(([k, v]) => [k, text(v)])));
    } finally { stmt.free(); }
    const success = !secure && rows.length > 0;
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
    if (!str(sb.query, 500) || !(sb.query as string).includes('{input}')) e.push('sandbox.query는 {input}을 포함한 500자 이하 SQL이어야 합니다.');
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
  } else e.push("sandbox.kind는 'sql', 'nosql', 'html' 중 하나여야 합니다.");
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
