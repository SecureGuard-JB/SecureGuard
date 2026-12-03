'use client';
// Real-execution views for sandbox missions (lib/sandbox.ts):
//   SandboxPreview  – 실습하기: run the vulnerable code in this browser before sending it to the server
//   SandboxResult   – show a run (the server's authoritative run, or the patched code's run)
//   XssFrame        – the victim's page in <iframe sandbox="allow-scripts">: scripts really run,
//                     but in an opaque origin with no access to this site's cookies or storage
import { useEffect, useId, useRef, useState } from 'react';
import { htmlDocument, runNoSql, runRace, runSql, type HtmlSandbox, type NoSqlSandbox, type RaceSandbox, type Sandbox, type SandboxRun, type SqlEngine, type SqlSandbox } from '@/lib/sandbox';
import { StatusTag } from '@/components/ui';

let browserSql: Promise<SqlEngine> | null = null;
/** sql.js (SQLite compiled to WebAssembly), loaded only when a SQL mission is opened. */
function loadBrowserSql() {
  if (!browserSql) browserSql = import('sql.js/dist/sql-wasm-inline.js')
    .then(m => (m.default as () => Promise<unknown>)() as Promise<SqlEngine>)
    .catch(error => { browserSql = null; throw error; });
  return browserSql;
}

export function SandboxResult({ run, title, note }: { run: SandboxRun; title: string; note?: string }) {
  const columns = run.rows.length ? Object.keys(run.rows[0]) : [];
  const state = run.success ? 'danger' : run.rejected ? 'done' : run.error ? 'warn' : 'idle';
  const label = run.success ? '공격 성공' : run.rejected ? '요청 거부' : run.error ? '실행 오류' : '공격 실패';
  return <section className="gm-sbx" aria-label={title}>
    <header className="gm-sbx-head"><h3>{title}</h3><StatusTag state={state}>{label}</StatusTag></header>
    <p className="gm-label">실제로 실행된 {run.mode === 'secure' ? '안전한 코드' : '요청과 코드'}</p>
    <pre className="gm-trace mono gm-sbx-query">{run.query}</pre>
    {run.error && <p className="gm-sbx-error mono">{run.error}</p>}
    {run.rows.length > 0 && <div className="table-wrap"><table className="data-table gm-sbx-rows">
      <thead><tr>{columns.map(c => <th key={c} scope="col">{c}</th>)}</tr></thead>
      <tbody>{run.rows.map((r, i) => <tr key={i}>{columns.map(c => <td key={c} className="mono">{r[c]}</td>)}</tr>)}</tbody>
    </table></div>}
    <p className="gm-sbx-summary">{run.summary}</p>
    {note && <p className="gm-small">{note}</p>}
  </section>;
}

/** 실습하기: lets the learner try the input on fake data in this browser first (no score, no FLAG). */
const PREVIEW: Record<string, { what: string; place: string }> = {
  sql: { what: '가짜 데이터가 든 SQLite', place: 'DB' },
  nosql: { what: '가짜 문서가 든 컬렉션', place: '컬렉션' },
  race: { what: '가짜 쿠폰 DB에 동시 요청', place: '쿠폰 DB' },
};
export function SandboxPreview({ sandbox, input, serverUrl }: { sandbox: Sandbox; input: string; serverUrl?: string }) {
  // Server-only kinds (password, hmac, transport, failopen) run only on the server.
  if (sandbox.kind !== 'html' && !PREVIEW[sandbox.kind]) return null;
  return <SandboxPreviewInner sandbox={sandbox as SqlSandbox | NoSqlSandbox | RaceSandbox | HtmlSandbox} input={input} serverUrl={serverUrl} />;
}
function SandboxPreviewInner({ sandbox, input, serverUrl }: { sandbox: SqlSandbox | NoSqlSandbox | RaceSandbox | HtmlSandbox; input: string; serverUrl?: string }) {
  const [run, setRun] = useState<{ input: string; result: SandboxRun } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [serverRun, setServerRun] = useState<{ input: string; status: number; result: SandboxRun } | null>(null);
  const [serverBusy, setServerBusy] = useState(false);
  const [serverError, setServerError] = useState('');
  const [frame, setFrame] = useState<string | null>(null);
  if (sandbox.kind === 'html') return <section className="gm-sbx gm-sbx-preview" aria-label="피해자 브라우저 미리보기">
    <header className="gm-sbx-head"><h3>피해자 브라우저 미리보기 <span className="gm-small">격리된 iframe에서 실제 실행</span></h3>
      <button type="button" className="btn btn-secondary btn-sm" disabled={!input.trim()} onClick={() => setFrame(input)}>이 댓글을 피해자 화면에 그려 보기</button></header>
    <p className="gm-small">취약한 페이지처럼 댓글을 HTML로 그립니다. 스크립트는 실제로 실행되지만, 이 사이트와 분리된 출처라서 진짜 쿠키·저장소에는 접근할 수 없고 가짜 쿠키만 보입니다. 판정과 FLAG는 ‘공격 시뮬레이션 실행’을 눌러야 받습니다.</p>
    {frame !== null && <XssFrame key={frame} sandbox={sandbox} input={frame} secure={false} />}
  </section>;

  const sb = sandbox;
  async function tryIt() {
    if (!input.trim() || busy) return;
    setBusy(true); setError('');
    try {
      const result = sb.kind === 'sql' ? runSql(await loadBrowserSql(), sb, input, false) : sb.kind === 'race' ? await runRace(sb, input, false) : runNoSql(sb, input, false);
      setRun({ input, result });
    } catch { setError('브라우저에서 실습 DB를 준비하지 못했습니다. 아래 ‘공격 시뮬레이션 실행’으로 서버에서 실행할 수 있습니다.'); }
    finally { setBusy(false); }
  }
  async function tryServer() {
    if (!serverUrl || !input.trim() || serverBusy) return;
    setServerBusy(true); setServerError(''); setServerRun(null);
    try {
      let response: Response;
      try {
        const base = serverUrl.endsWith('/') ? serverUrl : `${serverUrl}/`;
        response = await fetch(new URL('login', base), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: input }),
          credentials: 'omit',
          cache: 'no-store',
        });
      } catch { throw new Error('실습 서버에 연결하지 못했습니다. 서버 실행 상태와 허용 출처 설정을 확인해 주세요.'); }
      const body = await response.json() as Partial<SandboxRun> & { error?: string };
      if (typeof body.query !== 'string' || !Array.isArray(body.rows) || typeof body.success !== 'boolean' || typeof body.summary !== 'string' || body.mode !== 'vulnerable') {
        throw new Error(body.error ?? '실습 서버의 응답 형식이 올바르지 않습니다.');
      }
      setServerRun({ input, status: response.status, result: body as SandboxRun });
    } catch (cause) {
      setServerError(cause instanceof Error ? cause.message : '실습 서버 요청을 처리하지 못했습니다.');
    } finally { setServerBusy(false); }
  }
  const stale = run && run.input !== input;
  const serverStale = serverRun && serverRun.input !== input;
  const comparison = run && serverRun && !stale && !serverStale
    ? run.result.success === serverRun.result.success && JSON.stringify(run.result.rows) === JSON.stringify(serverRun.result.rows)
    : null;
  return <section className="gm-sbx gm-sbx-preview" aria-label="브라우저에서 먼저 실행해 보기">
    <header className="gm-sbx-head"><h3>브라우저에서 먼저 실행해 보기 <span className="gm-small">{PREVIEW[sandbox.kind].what} · 감점·기록 없음</span></h3>
      <div className="gm-sbx-actions">
        <button type="button" className="btn btn-secondary btn-sm" disabled={!input.trim() || busy} onClick={() => { void tryIt(); }}>{busy ? '준비 중…' : '브라우저에서 실행'}</button>
        {sb.kind === 'sql' && serverUrl && <button type="button" className="btn btn-secondary btn-sm" disabled={!input.trim() || input.length > 300 || serverBusy} onClick={() => { void tryServer(); }}>{serverBusy ? '서버 요청 중…' : '실습 서버에서 실행'}</button>}
      </div></header>
    <p className="gm-small">취약한 코드를 이 브라우저 안의 일회용 {PREVIEW[sandbox.kind].place}에 그대로 실행합니다. 실제 서비스 DB에는 닿지 않습니다. 판정과 FLAG는 ‘공격 시뮬레이션 실행’을 누르면 서버가 같은 코드로 다시 실행해 결정합니다.</p>
    {sb.kind === 'sql' && serverUrl && <p className="gm-small">실습 서버에서 실행하면 같은 아이디를 별도 LABDESK 서버의 POST /login으로 직접 보내 HTTP 응답을 확인합니다. 이 요청은 점수와 FLAG에 반영되지 않습니다.</p>}
    {sb.kind === 'sql' && serverUrl && input.length > 300 && <p className="form-error">실습 서버에는 300자 이하의 아이디만 보낼 수 있습니다.</p>}
    {error && <p className="form-error" role="alert">{error}</p>}
    {run && <div className={stale ? 'gm-sbx-stale' : undefined}>
      {stale && <p className="gm-small">입력이 바뀌었습니다. 다시 실행하면 결과가 갱신됩니다.</p>}
      <SandboxResult run={run.result} title="브라우저 실행 결과" />
    </div>}
    {serverError && <p className="form-error" role="alert">{serverError}</p>}
    {serverRun && <div className={serverStale ? 'gm-sbx-stale' : undefined}>
      {serverStale && <p className="gm-small">입력이 바뀌었습니다. 실습 서버에서 다시 실행하면 결과가 갱신됩니다.</p>}
      <p className="gm-sbx-http" role="status">LABDESK 서버 응답 · HTTP {serverRun.status}</p>
      <SandboxResult run={serverRun.result} title="실습 서버 실행 결과" />
    </div>}
    {comparison !== null && <p className="gm-sbx-compare" role="status">{comparison ? '브라우저와 실습 서버의 결과가 일치합니다.' : '브라우저와 실습 서버의 결과가 다릅니다. 미션 설정과 실습 서버 설정을 확인해 주세요.'}</p>}
  </section>;
}

type FrameEvent = { k: string; d: string };
const EVENT_LABEL: Record<string, string> = { alert: 'alert() 호출', confirm: 'confirm() 호출', prompt: 'prompt() 호출', print: 'print() 호출', cookie: 'document.cookie 읽기', fetch: '외부로 요청 시도' };

/** The victim's page. Reports what the payload did (alert, cookie read, outbound request). */
export function XssFrame({ sandbox, input, secure, quietNote }: { sandbox: HtmlSandbox; input: string; secure: boolean; quietNote?: string }) {
  const ref = useRef<HTMLIFrameElement>(null);
  const token = useId();
  const [events, setEvents] = useState<FrameEvent[]>([]);
  const [loaded, setLoaded] = useState(false);
  useEffect(() => {
    function onMessage(e: MessageEvent) {
      if (e.source !== ref.current?.contentWindow) return;
      const data = e.data as { sg?: string; t?: string; k?: string; d?: string };
      if (data?.sg !== 'xss' || data.t !== token || typeof data.k !== 'string') return;
      if (data.k === 'done') { setLoaded(true); return; }
      setEvents(list => list.length >= 20 ? list : [...list, { k: data.k!, d: String(data.d ?? '') }]);
    }
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [token]);
  const ran = events.length > 0;
  return <div className="gm-xss">
    <iframe ref={ref} title={secure ? '패치된 피해자 화면' : '피해자 화면'} className="gm-xss-frame" sandbox="allow-scripts" srcDoc={htmlDocument(sandbox, input, secure, token)} />
    <div className="gm-xss-log" role="status" aria-live="polite">
      <StatusTag state={ran ? 'danger' : loaded ? 'done' : 'idle'}>{ran ? '스크립트 실행됨' : loaded ? '스크립트 실행 없음' : '그리는 중…'}</StatusTag>
      {ran ? <ul>{events.map((ev, i) => <li key={i}><b>{EVENT_LABEL[ev.k] ?? ev.k}</b>{ev.k === 'cookie' ? ` → "${sandbox.cookie}"` : ev.d ? ` · ${ev.d}` : ''}</li>)}</ul>
        : loaded && <p className="gm-small">{quietNote ?? (secure ? '댓글이 글자로만 표시되어 아무 코드도 실행되지 않았습니다.' : '이 댓글에서는 스크립트가 실행되지 않았습니다. 태그나 이벤트 속성을 넣어 보세요.')}</p>}
    </div>
  </div>;
}
