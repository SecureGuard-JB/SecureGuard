import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import initSqlJs from 'sql.js/dist/sql-wasm-inline.js';
import { runSql } from '../lib/sandbox.ts';

const stylesheet = readFileSync(new URL('./sql-lab.css', import.meta.url), 'utf8');
const mission = JSON.parse(readFileSync(new URL('../data/missions.seed.json', import.meta.url), 'utf8'))
  .missions.find(item => item.missionId === 'injection');
if (mission?.sandbox?.kind !== 'sql') throw new Error('SQL Injection 실습 설정을 찾을 수 없습니다.');
const engine = initSqlJs();

const escapeHtml = value => String(value).replace(/[&<>"']/g, character => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[character]);

function page(result = null, username = '') {
  const status = result?.error ? 'SQL 오류' : result?.rows.length ? '로그인 성공' : '로그인 실패';
  const profile = result?.rows[0];
  return `<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>관리자 로그인 | SQL LAB</title><link rel="stylesheet" href="/style.css"></head>
<body><div class="app-shell"><aside class="sidebar"><a class="brand" href="/"><strong>SecureGuard</strong><span>OWASP WARGAME · SQL LAB</span></a>
<div class="sidebar-foot"><strong>SQL Injection</strong><span>독립 실행 실습 서버</span></div></aside>
<div class="main"><header class="topbar"><div class="crumbs"><span>SecureGuard</span><span aria-hidden="true">/</span><span>SQL LAB</span><span aria-hidden="true">/</span><strong>관리자 로그인</strong></div><span class="topbar-note">REAL HTTP · ISOLATED LAB</span></header>
<main class="content"><div class="page-header"><p class="eyebrow">OWASP · INJECTION · SQL LAB</p><h1>관리자 로그인</h1><p>가짜 내부 포털에 아이디를 입력하고 서버가 실행한 SQL과 응답을 확인하세요.</p></div>
<div class="lab-grid"><section class="panel"><h2>내부 포털 로그인</h2><p>계정 아이디를 입력해 내부 포털에 접속하세요.</p>
<form action="/login" method="post"><label for="username">아이디</label><input id="username" name="username" value="${escapeHtml(username)}" maxlength="300" required autocomplete="off" spellcheck="false">
<label for="password">비밀번호</label><input id="password" type="password" value="1234" readonly><p class="muted">이 실습에서는 비밀번호가 1234로 고정되어 있습니다.</p><button>로그인</button></form>
${result ? `<div class="result${profile ? '' : ' failed'}" role="status"><div class="result-head"><div><p class="eyebrow">SERVER RESPONSE</p><strong>${status}</strong></div><code>HTTP ${result.httpStatus}</code></div>${result.error ? `<p>${escapeHtml(result.error)}</p>` : profile ? `<p>${escapeHtml(profile.name ?? '사용자')} 계정으로 접속이 허용되었습니다.</p><dl><dt>계정</dt><dd>${escapeHtml(profile.name ?? '')}</dd><dt>권한</dt><dd>${escapeHtml(profile.role ?? '')}</dd><dt>메모</dt><dd>${escapeHtml(profile.memo ?? '')}</dd></dl>` : '<p>일치하는 계정이 없습니다.</p>'}<details><summary>서버가 실행한 SQL 보기</summary><pre>${escapeHtml(result.query)}</pre></details></div>` : ''}
</section><aside class="panel"><p class="eyebrow">SECUREGUARD LAB</p><h2>실습용 공격 대상 서버</h2><p>이 페이지는 SecureGuard 사이트와 별도로 실행되는 실습 서버입니다. 로그인 요청은 여기서 직접 처리합니다.</p><p>데이터베이스는 요청마다 새로 만드는 가짜 SQLite 데이터입니다. 실제 계정이나 MongoDB에는 접근하지 않습니다.</p><p>로그인에 성공했다면 원래 미션 탭에서 같은 아이디로 판정을 받아 보세요.</p></aside></div>
<footer class="site-footer"><span>SecureGuard · SQL Injection 실습 서버</span><span>실제 계정과 데이터베이스는 사용하지 않습니다.</span></footer></main></div></div></body></html>`;
}

function send(response, status, contentType, body) {
  response.writeHead(status, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'",
  });
  response.end(body);
}

async function readBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 4096) throw new Error('요청 본문이 너무 깁니다.');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export function createSqlLabServer() {
  const allowedOrigins = new Set((process.env.SQL_LAB_ALLOWED_ORIGINS ?? 'http://localhost:3000,http://127.0.0.1:3000')
    .split(',').map(value => value.trim()).filter(Boolean));
  return createServer(async (request, response) => {
    const pathname = new URL(request.url ?? '/', 'http://localhost').pathname;
    const origin = request.headers.origin;
    const allowedOrigin = typeof origin === 'string' && allowedOrigins.has(origin);
    response.setHeader('Vary', 'Origin');
    if (allowedOrigin) response.setHeader('Access-Control-Allow-Origin', origin);
    if (request.method === 'OPTIONS' && pathname === '/login') {
      if (allowedOrigin) {
        response.setHeader('Access-Control-Allow-Methods', 'POST');
        response.setHeader('Access-Control-Allow-Headers', 'Content-Type');
        send(response, 204, 'text/plain; charset=utf-8', '');
      } else send(response, 403, 'text/plain; charset=utf-8', 'Origin not allowed');
      return;
    }
    if (request.method === 'GET' && pathname === '/health') {
      send(response, 200, 'application/json; charset=utf-8', JSON.stringify({ status: 'ok', service: 'sql-lab' }));
      return;
    }
    if (request.method === 'GET' && pathname === '/style.css') {
      send(response, 200, 'text/css; charset=utf-8', stylesheet);
      return;
    }
    if (request.method === 'GET' && pathname === '/') {
      send(response, 200, 'text/html; charset=utf-8', page());
      return;
    }
    if (request.method !== 'POST' || pathname !== '/login') {
      send(response, 404, 'text/plain; charset=utf-8', 'Not found');
      return;
    }
    const json = request.headers['content-type']?.startsWith('application/json');
    try {
      const body = await readBody(request);
      const username = json ? JSON.parse(body).username : new URLSearchParams(body).get('username');
      if (typeof username !== 'string' || username.length < 1 || username.length > 300) throw new Error('아이디를 1~300자로 입력해 주세요.');
      const run = runSql(await engine, mission.sandbox, username, false);
      const httpStatus = run.error ? 400 : run.rows.length ? 200 : 401;
      if (json) {
        send(response, httpStatus, 'application/json; charset=utf-8', JSON.stringify({ ...run, message: run.error ?? (run.rows.length ? 'Login succeeded.' : 'Login failed.') }));
      } else {
        send(response, httpStatus, 'text/html; charset=utf-8', page({ ...run, httpStatus }, username));
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : '요청을 처리하지 못했습니다.';
      if (json) send(response, 400, 'application/json; charset=utf-8', JSON.stringify({ error: message }));
      else send(response, 400, 'text/html; charset=utf-8', page({ error: message, query: '', rows: [], httpStatus: 400 }));
    }
  });
}

if (process.argv[1] && new URL(import.meta.url).pathname.toLowerCase().endsWith(process.argv[1].replaceAll('\\', '/').toLowerCase())) {
  const host = process.env.HOST || '127.0.0.1';
  const port = Number(process.env.PORT || 4000);
  createSqlLabServer().listen(port, host, () => console.log(`SQL lab server: http://${host}:${port}`));
}
