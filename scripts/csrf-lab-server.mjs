import { createServer } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const INITIAL_EMAIL = 'student@secureguard.example';
const COOKIE = 'csrf_lab_session';
const SESSION_TTL_MS = 20 * 60_000;
const MAX_SESSIONS = 200;
const escapeHtml = value => String(value).replace(/[&<>"']/g, ch => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[ch]);

function learningGuide() {
  return `<section class="walkthrough" aria-labelledby="lab-steps-title">
<div class="walkthrough-head"><p class="eyebrow">STEP BY STEP</p><h2 id="lab-steps-title">처음이라면 순서대로 따라 하세요</h2>
<p>개발자 도구 없이도 공격 성공과 차단 결과를 볼 수 있습니다. 아래의 브라우저 도구 설명은 실제 요청을 더 자세히 보고 싶을 때 따라 하세요.</p></div>
<ol class="walkthrough-steps">
<li><span class="step-number">01</span><div><strong>가짜 계정에 로그인</strong><p>피해 사이트에서 ‘데모 계정으로 로그인’을 누르세요. ‘현재 가짜 계정 이메일’이 보이면 준비가 끝났습니다.</p></div></li>
<li><span class="step-number">02</span><div><strong>취약한 경로 공격</strong><p>‘공격자 페이지 열기’를 누르고 ‘취약한 서버 공격’을 선택하세요. 화면에 ‘CSRF 성공’과 바뀐 이메일이 표시됩니다.</p></div></li>
<li><span class="step-number">03</span><div><strong>보호된 경로와 비교</strong><p>공격자 페이지로 돌아가 ‘보호된 서버 공격’을 선택하세요. ‘403 차단’이 표시되고 이메일은 그대로입니다.</p></div></li>
<li><span class="step-number">04</span><div><strong>정상 변경도 확인</strong><p>피해 사이트의 ‘보호된 폼 제출’은 통과합니다. 이 폼에는 서버가 발급한 CSRF 토큰이 들어 있습니다.</p></div></li>
</ol>
<details class="devtools-guide" open><summary>Chrome 개발자 도구로 실제 요청 확인하기</summary>
<ol>
<li>피해 사이트 탭에서 <kbd>F12</kbd> 또는 <kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>I</kbd>를 누르세요. 상단의 <strong>Network</strong> 탭을 선택합니다. 탭이 안 보이면 <strong>»</strong> 메뉴를 누르세요.</li>
<li>Network 탭에서 <strong>Preserve log</strong>를 체크하세요. 공격자 페이지에서 피해 사이트로 이동해도 요청 기록이 남습니다. 요청 목록의 기록 버튼이 빨간색인지도 확인하세요.</li>
<li>위의 취약한 경로 공격을 다시 해보세요. 요청 목록의 검색 칸에 <code>account/email</code>을 입력하고 <code>vulnerable/account/email</code> 요청을 클릭합니다.</li>
<li><strong>Headers</strong> 탭의 General에서 <code>Request Method: POST</code>와 <code>Status Code: 200</code>을 찾으세요. Request Headers의 <code>Origin</code>은 공격자 페이지 주소입니다.</li>
<li><strong>Cookies</strong> 탭에서 요청에 <code>csrf_lab_session</code> 이름의 쿠키가 실렸는지 확인하세요. 값은 복사하거나 공유할 필요가 없습니다. <strong>Payload</strong> 탭의 Form Data에는 <code>email</code>이 있고 <code>csrf_token</code>은 없습니다.</li>
<li>보호된 경로 공격을 다시 하면 같은 위치에서 <code>Status Code: 403</code>을 볼 수 있습니다. 피해 사이트의 정상 폼을 제출하면 <code>Status Code: 200</code>이며 Payload에 <code>csrf_token</code>이 포함됩니다.</li>
</ol>
<p class="guide-tip">요청이 안 보이면 검색어를 지우고 Preserve log와 빨간 기록 버튼을 확인한 뒤 공격을 다시 실행하세요.</p>
<p class="guide-source"><a href="https://developer.chrome.com/docs/devtools/network/reference" target="_blank" rel="noopener noreferrer">Chrome 공식 Network 안내 ↗</a></p>
</details></section>`;
}

function requestFlow() {
  return `<section class="request-flow" aria-labelledby="flow-title">
<div class="flow-head"><div><p class="eyebrow">REQUEST FLOW</p><h2 id="flow-title">요청 흐름</h2><p>공격자 페이지에서 시작한 POST가 피해 서버에 도착해 처리되는 순서입니다.</p></div><span class="flow-method">POST /account/email</span></div>
<ol class="flow-stages">
<li><span class="step-number">01</span><h3>공격자 페이지</h3><p>폼에 바꿀 이메일을 넣고 피해 서버 주소로 자동 제출합니다. 세션 쿠키와 CSRF 토큰 값은 알지 못합니다.</p></li>
<li><span class="step-number">02</span><h3>피해자 브라우저</h3><p>폼을 POST로 보내면서 로그인 세션 쿠키를 자동으로 붙입니다. 요청의 Origin은 공격자 페이지 주소입니다.</p></li>
<li><span class="step-number">03</span><h3>피해 서버</h3><p>세션 쿠키로 사용자를 찾은 다음, 어느 경로로 요청했는지에 따라 추가 검사를 하거나 바로 변경합니다.</p></li>
</ol>
<div class="flow-compare">
<article><p class="eyebrow">VULNERABLE</p><h3>취약한 경로 · HTTP 200</h3><p>세션 쿠키만 확인합니다. 공격자가 보낸 이메일로 가짜 계정 정보가 바뀝니다.</p><code>POST /vulnerable/account/email</code></article>
<article><p class="eyebrow">PROTECTED</p><h3>보호된 경로 · HTTP 403</h3><p>Origin과 세션별 CSRF 토큰을 확인합니다. 공격자 폼에는 올바른 토큰이 없어 변경을 거부합니다.</p><code>POST /protected/account/email</code></article>
</div>
<p class="flow-note">피해 사이트의 정상 폼은 같은 경로에 올바른 Origin과 토큰을 보내므로 HTTP 200으로 처리됩니다.</p>
</section>`;
}

function layout(title, body, { attacker = false } = {}) {
  return `<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)} | CSRF LAB</title>
<style>
:root{--bg:#111315;--bg-sunken:#0b0d0e;--surface:#171a1d;--surface-2:#1d2124;--line:#262a2e;--line-strong:#363b40;--text:#ecedee;--text-2:#a9afb5;--text-3:#858c93;--accent:#b9da7c;--accent-ink:#12160b;--ok:#7fd49a;--danger:#f07a72;--radius:4px;--sans:"Pretendard Variable","Pretendard",-apple-system,BlinkMacSystemFont,"Apple SD Gothic Neo","Noto Sans KR","Malgun Gothic","Segoe UI",system-ui,sans-serif;--mono:"JetBrains Mono","Cascadia Mono","SF Mono",Consolas,monospace;color-scheme:dark}
*,*::before,*::after{box-sizing:border-box}html{-webkit-text-size-adjust:100%}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.65 var(--sans);word-break:keep-all;overflow-wrap:anywhere}
a{color:inherit;text-decoration:none}button,input{font:inherit}button{cursor:pointer}h1,h2,h3,p{margin:0}:focus-visible{outline:2px solid #d7f0a6;outline-offset:2px}
.app-shell{min-height:100vh}.sidebar{position:fixed;inset:0 auto 0 0;width:232px;display:flex;flex-direction:column;padding:26px 16px 18px;border-right:1px solid var(--line);background:var(--bg-sunken)}
.brand{display:block;padding:0 10px}.brand strong{display:block;font-size:17px;letter-spacing:-.01em}.brand span{display:block;margin-top:2px;font:10.5px var(--mono);letter-spacing:.1em;color:var(--text-3)}
.sidebar-foot{margin-top:auto;padding:16px 10px 0;border-top:1px solid var(--line)}.sidebar-foot strong{display:block;font-size:13px}.sidebar-foot span{display:block;font-size:12px;color:var(--text-3)}
.main{margin-left:232px;min-width:0}.topbar{height:52px;display:flex;align-items:center;justify-content:space-between;gap:16px;padding:0 40px;border-bottom:1px solid var(--line);font-size:13px}.crumbs{display:flex;gap:8px;color:var(--text-3);white-space:nowrap;overflow:hidden}.crumbs strong{color:var(--text);font-weight:500}.topbar-note{font:11.5px var(--mono);color:var(--text-3);white-space:nowrap}
.content{max-width:1240px;margin:0 auto;padding:40px 40px 28px}.page-header{padding-bottom:28px;margin-bottom:32px;border-bottom:1px solid var(--line)}.eyebrow{font:11.5px var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--text-3)}
.page-header h1{margin-top:10px;font-size:30px;line-height:1.3;letter-spacing:-.02em}.page-header p:last-child{margin-top:10px;color:var(--text-2)}
.lab-grid{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(270px,.8fr);gap:24px;align-items:start}.lab-grid>*{min-width:0;padding:24px;border:1px solid var(--line);background:var(--surface);border-radius:var(--radius)}
.lab-grid section h1{font-size:22px;line-height:1.4;margin-bottom:14px}.lab-grid h2{font-size:16px;line-height:1.4;margin:28px 0 10px}.lab-grid aside h2{margin:0 0 14px}.lab-grid p{margin:8px 0 14px;color:var(--text-2)}.lab-grid strong{color:var(--text)}
.lab-grid aside p{padding-bottom:13px;border-bottom:1px solid var(--line);font-size:13.5px}.lab-grid aside p:last-child{padding-bottom:0;border-bottom:0}
label{display:block;margin:20px 0 7px;font-size:13.5px;font-weight:500}input{display:block;width:100%;height:38px;padding:0 12px;background:var(--bg-sunken);border:1px solid var(--line-strong);border-radius:var(--radius);color:var(--text);font-size:14px}input:focus-visible{outline-offset:0}
button,.button{display:inline-flex;align-items:center;justify-content:center;min-height:38px;margin:12px 8px 0 0;padding:0 16px;border:1px solid transparent;border-radius:var(--radius);background:var(--accent);color:var(--accent-ink);font-size:14px;font-weight:600}
button:hover,.button:hover{background:#c9e597}button.secondary,.button.secondary{border-color:var(--line-strong);background:var(--surface-2);color:var(--text);font-weight:500}button.secondary:hover,.button.secondary:hover{border-color:#4a5056}
button.danger{background:var(--danger);color:#25110f}button.danger:hover{background:#ffa098}
.status{margin:16px 0;padding:12px 14px;border-left:2px solid var(--ok);background:#7fd49a14;color:var(--text)}.status.blocked{border-left-color:var(--danger);background:#f07a7214}
.muted{font-size:13px;color:var(--text-3)!important}code{font-family:var(--mono);font-size:12px;color:var(--accent);overflow-wrap:anywhere}.site-footer{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-top:64px;padding-top:20px;border-top:1px solid var(--line);font-size:12.5px;color:var(--text-3)}
.mode-tag{font:11.5px var(--mono);color:var(--ok)}.is-attacker .mode-tag{color:var(--danger)}
.walkthrough{margin-top:32px;padding:24px;border:1px solid var(--line);border-radius:var(--radius);background:var(--surface)}.walkthrough-head h2{margin:8px 0;font-size:19px}.walkthrough-head>p:last-child{color:var(--text-2);font-size:14px}
.walkthrough-steps{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 24px;margin:24px 0;padding:0;list-style:none}.walkthrough-steps li{display:flex;gap:14px;padding:16px 0;border-top:1px solid var(--line)}.step-number{flex:none;font:12px var(--mono);color:var(--accent)}.walkthrough-steps strong{font-size:14px}.walkthrough-steps p{margin:6px 0 0;color:var(--text-2);font-size:13px}
.request-flow{margin-top:48px;padding:26px 24px;border:1px solid var(--line-strong);border-top:2px solid var(--accent);background:var(--bg-sunken);border-radius:var(--radius)}.flow-head{display:flex;justify-content:space-between;align-items:start;gap:20px}.flow-head h2{margin:8px 0;font-size:21px}.flow-head p:last-child{color:var(--text-2);font-size:14px}.flow-method{font:12px var(--mono);color:var(--text-3);white-space:nowrap}
.flow-stages{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:24px 0;padding:0;list-style:none}.flow-stages li{min-width:0;padding:17px;border:1px solid var(--line);background:var(--surface)}.flow-stages h3{margin:10px 0 6px;font-size:14px}.flow-stages p{color:var(--text-2);font-size:13px}.flow-compare{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.flow-compare article{min-width:0;padding:18px;border-left:2px solid var(--danger);background:var(--surface)}.flow-compare article:last-child{border-left-color:var(--ok)}.flow-compare h3{margin:8px 0;font-size:15px}.flow-compare p:not(.eyebrow){margin-bottom:10px;color:var(--text-2);font-size:13px}.flow-compare code{font-size:11.5px}.flow-note{margin:18px 0 0;color:var(--text-2);font-size:13px}
.devtools-guide{padding:16px 18px;border:1px solid var(--line-strong);background:var(--bg-sunken)}.devtools-guide summary{cursor:pointer;font-size:15px;font-weight:600}.devtools-guide ol{margin:18px 0 0;padding-left:22px}.devtools-guide li{padding:0 0 12px 4px;color:var(--text-2);font-size:13.5px}.devtools-guide li strong{color:var(--text)}.devtools-guide li::marker{color:var(--accent);font-family:var(--mono)}.devtools-guide kbd{padding:2px 5px;border:1px solid var(--line-strong);border-radius:3px;background:var(--surface-2);font:12px var(--mono);color:var(--text)}.guide-tip{margin:8px 0;padding:10px 12px;border-left:2px solid var(--accent);background:var(--surface);color:var(--text-2);font-size:13px}.guide-source{margin:12px 0 0;font-size:12px}.guide-source a{text-decoration:underline;text-underline-offset:3px;color:var(--accent)}
@media(max-width:900px){.lab-grid,.flow-compare{grid-template-columns:1fr}.flow-stages{grid-template-columns:1fr}.topbar{padding:0 24px}.content{padding:28px 24px}}
@media(max-width:620px){.sidebar{position:static;width:auto;padding:14px 18px;border-right:0;border-bottom:1px solid var(--line)}.sidebar-foot{display:none}.main{margin-left:0}.topbar{height:auto;min-height:46px;padding:8px 18px}.topbar-note{display:none}.content{padding:24px 18px}.page-header h1{font-size:25px}.lab-grid>*{padding:20px}.request-flow,.walkthrough{padding:20px}.flow-head{display:block}.flow-method{display:block;margin-top:12px}.walkthrough-steps{grid-template-columns:1fr}button,.button{max-width:100%}}
</style></head>
<body class="${attacker ? 'is-attacker' : ''}"><div class="app-shell">
<aside class="sidebar"><a class="brand" href="/"><strong>SecureGuard</strong><span>OWASP WARGAME · CSRF LAB</span></a>
<div class="sidebar-foot"><strong>${attacker ? '공격자 출처' : '가짜 계정 사이트'}</strong><span>독립 실행 실습 서버</span></div></aside>
<div class="main"><header class="topbar"><div class="crumbs"><span>SecureGuard</span><span aria-hidden="true">/</span><span>CSRF LAB</span><span aria-hidden="true">/</span><strong>${escapeHtml(title)}</strong></div><span class="topbar-note">REAL HTTP · LOCAL LAB</span></header>
<main class="content"><div class="page-header"><p class="eyebrow">OWASP · CSRF · BROWSER LAB</p><h1>브라우저로 검증하는 CSRF</h1><p><span class="mode-tag">${attacker ? '● 공격자 페이지' : '● 피해 사이트'}</span> · 실제 HTTP 요청과 가짜 계정으로 실습합니다.</p></div>
<div class="lab-grid">${body}</div>${learningGuide()}${requestFlow()}<footer class="site-footer"><span>SecureGuard · CSRF 실습 서버</span><span>실제 계정과 데이터베이스는 사용하지 않습니다.</span></footer></main></div></div></body></html>`;
}

function send(res, status, html, { formTarget = "'self'", script = false, cookie } = {}) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': `default-src 'none'; style-src 'unsafe-inline'; form-action ${formTarget}; base-uri 'none'; frame-ancestors 'none'${script ? "; script-src 'unsafe-inline'" : ''}`,
    ...(cookie ? { 'Set-Cookie': cookie } : {}),
  });
  res.end(html);
}

function getSession(req, sessions) {
  const token = (req.headers.cookie ?? '').split(';').map(s => s.trim()).find(s => s.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1);
  const session = token ? sessions.get(token) : undefined;
  if (session && Date.now() - session.createdAt > SESSION_TTL_MS) {
    sessions.delete(token);
    return undefined;
  }
  return session;
}

function sameToken(actual, expected) {
  const a = Buffer.from(actual ?? '');
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function formBody(req) {
  if (!req.headers['content-type']?.startsWith('application/x-www-form-urlencoded')) throw new Error('폼 요청만 허용합니다.');
  let body = '';
  for await (const chunk of req) {
    body += chunk.toString('utf8');
    if (body.length > 2048) throw new Error('요청이 너무 깁니다.');
  }
  return new URLSearchParams(body);
}

function emailField(value) {
  return typeof value === 'string' && value.length <= 100 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

export function createCsrfLabServers({
  host = '127.0.0.1',
  publicVictimOrigin = process.env.CSRF_LAB_VICTIM_ORIGIN,
  publicAttackerOrigin = process.env.CSRF_LAB_ATTACKER_ORIGIN,
} = {}) {
  const sessions = new Map();
  // Public HTTPS origins differ from the internal HTTP listeners behind a proxy.
  let victimOrigin = publicVictimOrigin ? new URL(publicVictimOrigin).origin : '';
  let attackerOrigin = publicAttackerOrigin ? new URL(publicAttackerOrigin).origin : '';
  let deploymentReady = true;
  const url = server => `http://${host}:${server.address().port}`;

  const victim = createServer(async (req, res) => {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname;
    if (req.method === 'GET' && path === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ status: 'ok', service: 'csrf-lab' }));
      return;
    }
    if (!deploymentReady) {
      send(res, 503, layout('배포 설정 중', '<section><h1>배포 설정 중</h1><p>피해 사이트와 공격자 사이트의 공개 HTTPS 주소를 환경변수에 설정해 주세요.</p></section><aside><p>CSRF_LAB_VICTIM_ORIGIN과 CSRF_LAB_ATTACKER_ORIGIN이 필요합니다.</p></aside>'));
      return;
    }
    const session = getSession(req, sessions);
    const account = (notice = '', status = 200) => send(res, status, layout('가짜 계정', `
<section><h1>계정 이메일 변경</h1>
${notice ? `<div class="status${status >= 400 ? ' blocked' : ''}" role="status">${escapeHtml(notice)}</div>` : ''}
${session ? `<p>현재 가짜 계정 이메일: <strong>${escapeHtml(session.email)}</strong></p>
<p class="muted">이 계정은 메모리에만 저장됩니다. 실제 서비스 계정이나 MongoDB를 사용하지 않습니다.</p>
<h2>보호된 정상 변경</h2><form method="post" action="/protected/account/email">
<label for="email">새 이메일</label><input id="email" name="email" type="email" value="student-new@secureguard.example" required>
<input type="hidden" name="csrf_token" value="${escapeHtml(session.csrfToken)}">
<button>보호된 폼 제출</button></form>
<a class="button secondary" href="${escapeHtml(attackerOrigin)}/">공격자 페이지 열기 →</a>`
: `<p>실습용 가짜 계정에 로그인하면 브라우저에 세션 쿠키가 설정됩니다.</p>
<form method="post" action="/login"><button>데모 계정으로 로그인</button></form>`}
</section><aside><h2>서버가 실제로 처리하는 요청</h2>
<p><code>POST /vulnerable/account/email</code>은 로그인 쿠키만 확인하고 이메일을 변경합니다.</p>
<p><code>POST /protected/account/email</code>은 요청의 Origin과 세션별 CSRF 토큰도 확인합니다.</p>
<p>공격 페이지는 별도 출처 ${escapeHtml(attackerOrigin || '(시작 중)')}에서 열립니다.</p></aside>`), {});
    if (req.method === 'GET' && path === '/') return account();
    if (req.method === 'POST' && path === '/login') {
      const token = randomBytes(32).toString('hex');
      const newSession = { email: INITIAL_EMAIL, csrfToken: randomBytes(32).toString('hex'), createdAt: Date.now() };
      for (const [key, value] of sessions) if (Date.now() - value.createdAt > SESSION_TTL_MS) sessions.delete(key);
      while (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value);
      sessions.set(token, newSession);
      send(res, 200, layout('로그인 완료', `<section><h1>로그인 완료</h1><p>가짜 계정 세션이 생성되었습니다.</p><a class="button" href="/">내 계정 보기</a><a class="button secondary" href="${escapeHtml(attackerOrigin)}/">공격자 페이지 열기</a></section><aside><p>브라우저 개발자 도구에서 요청과 쿠키를 확인해 보세요.</p></aside>`), {
        cookie: `${COOKIE}=${token}; HttpOnly; ${victimOrigin.startsWith('https:') ? 'SameSite=None; Secure' : 'SameSite=Lax'}; Path=/; Max-Age=${SESSION_TTL_MS / 1000}`,
      });
      return;
    }
    if (req.method === 'POST' && (path === '/vulnerable/account/email' || path === '/protected/account/email')) {
      if (!session) return account('로그인이 필요합니다. 먼저 데모 계정으로 로그인하세요.', 401);
      try {
        const fields = await formBody(req);
        const email = fields.get('email');
        if (!emailField(email)) return account('올바른 이메일을 입력하세요.', 400);
        const protectedRoute = path.startsWith('/protected/');
        if (protectedRoute && (req.headers.origin !== victimOrigin || !sameToken(fields.get('csrf_token'), session.csrfToken))) {
          return account('403 차단: Origin 또는 세션별 CSRF 토큰이 일치하지 않습니다. 이메일은 변경되지 않았습니다.', 403);
        }
        session.email = email;
        return account(`${protectedRoute ? '정상 요청' : 'CSRF 성공'}: 서버가 이메일을 ${email}(으)로 변경했습니다.`);
      } catch (error) {
        return account(error instanceof Error ? error.message : '요청을 처리할 수 없습니다.', 400);
      }
    }
    send(res, 404, layout('찾을 수 없음', '<section><h1>404</h1></section>'));
  });

  const attacker = createServer((req, res) => {
    const requestUrl = new URL(req.url ?? '/', 'http://localhost');
    if (req.method === 'GET' && requestUrl.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ status: 'ok', service: 'csrf-lab-attacker' }));
      return;
    }
    if (!deploymentReady) {
      send(res, 503, layout('배포 설정 중', '<section><h1>배포 설정 중</h1><p>피해 사이트와 공격자 사이트의 공개 HTTPS 주소를 환경변수에 설정해 주세요.</p></section><aside><p>CSRF_LAB_VICTIM_ORIGIN과 CSRF_LAB_ATTACKER_ORIGIN이 필요합니다.</p></aside>', { attacker: true }), { attacker: true });
      return;
    }
    if (req.method === 'GET' && requestUrl.pathname === '/') {
      send(res, 200, layout('공격자 페이지', `<section><h1>공격 페이지 만들기</h1>
<p>피해 사이트에서 먼저 데모 계정에 로그인하세요. 이 페이지는 피해 사이트와 다른 출처입니다.</p>
<form method="get" action="/attack"><label for="email">몰래 바꿀 이메일</label>
<input id="email" name="email" type="email" value="attacker@evil.example" required>
<button name="mode" value="vulnerable" class="danger">취약한 서버 공격</button>
<button name="mode" value="protected" class="secondary">보호된 서버 공격</button></form>
<a class="button secondary" href="${escapeHtml(victimOrigin)}/">피해 사이트의 현재 이메일 확인</a>
</section><aside><h2>실제 브라우저 요청</h2><p>공격 페이지로 이동하면 숨겨진 HTML 폼이 자동으로 제출됩니다. 브라우저는 세션 쿠키를 피해 서버에 보냅니다.</p><p>공격자 페이지는 피해 서버의 응답을 읽지 못합니다. 제출 뒤 피해 사이트 화면에서 결과를 확인하세요.</p><p>${victimOrigin.startsWith('https:') ? '공개 HTTPS 실습에서는 서로 다른 사이트에서도 쿠키를 보낼 수 있도록 SameSite=None; Secure로 설정합니다. 브라우저가 교차 사이트 쿠키를 차단하면 먼저 쿠키 허용 상태를 확인하세요.' : '같은 127.0.0.1의 다른 포트는 서로 다른 출처지만 같은 사이트입니다. 이 실습은 SameSite=Lax 쿠키만으로 방어가 충분하지 않은 경우를 보여줍니다.'}</p></aside>`, { attacker: true }), { attacker: true });
      return;
    }
    if (req.method === 'GET' && requestUrl.pathname === '/attack') {
      const email = requestUrl.searchParams.get('email') ?? '';
      const mode = requestUrl.searchParams.get('mode');
      if (!emailField(email) || !['vulnerable', 'protected'].includes(mode)) {
        send(res, 400, layout('잘못된 입력', '<section><h1>잘못된 입력</h1><a href="/">다시 입력</a></section>', { attacker: true }), { attacker: true });
        return;
      }
      const target = `${victimOrigin}/${mode}/account/email`;
      send(res, 200, layout('요청 전송 중', `<section><h1>공격 요청 전송 중</h1>
<p>공격자 페이지의 폼이 피해 서버로 POST됩니다.</p>
<form id="attack" method="post" action="${escapeHtml(target)}">
<input type="hidden" name="email" value="${escapeHtml(email)}"><button>자동 제출이 멈췄다면 클릭</button></form>
</section><aside><p>대상: <code>${escapeHtml(target)}</code></p><p>폼에는 CSRF 토큰이 없습니다.</p></aside>
<script>document.getElementById('attack').submit();</script>`, { attacker: true, script: true }), {
        attacker: true, script: true, formTarget: victimOrigin,
      });
      return;
    }
    send(res, 404, layout('찾을 수 없음', '<section><h1>404</h1></section>', { attacker: true }), { attacker: true });
  });

  return {
    victim, attacker,
    victimUrl: () => victimOrigin || (victim.listening ? url(victim) : ''),
    attackerUrl: () => attackerOrigin || (attacker.listening ? url(attacker) : ''),
    async listen({ victimPort = 4100, attackerPort = 4101, mode = 'both' } = {}) {
      if (!['both', 'victim', 'attacker'].includes(mode)) throw new Error('Invalid CSRF lab mode');
      deploymentReady = mode === 'both' || Boolean(victimOrigin && attackerOrigin);
      if (mode !== 'attacker') {
        await new Promise((resolve, reject) => victim.once('error', reject).listen(victimPort, host, resolve));
        if (!victimOrigin) victimOrigin = url(victim);
      }
      try {
        if (mode !== 'victim') {
          await new Promise((resolve, reject) => attacker.once('error', reject).listen(attackerPort, host, resolve));
          if (!attackerOrigin) attackerOrigin = url(attacker);
        }
      } catch (error) {
        if (victim.listening) await new Promise(resolve => victim.close(resolve));
        throw error;
      }
      return { victimUrl: victimOrigin, attackerUrl: attackerOrigin };
    },
    async close() {
      await Promise.all([victim, attacker].filter(s => s.listening).map(s => new Promise(resolve => s.close(resolve))));
    },
  };
}

if (process.argv[1] && fileURLToPath(import.meta.url).toLowerCase() === resolve(process.argv[1]).toLowerCase()) {
  const mode = process.env.CSRF_LAB_MODE || 'both';
  const lab = createCsrfLabServers({ host: process.env.HOST || '127.0.0.1' });
  lab.listen({
    victimPort: Number(process.env.CSRF_LAB_VICTIM_PORT || (mode === 'victim' ? process.env.PORT : '') || 4100),
    attackerPort: Number(process.env.CSRF_LAB_ATTACKER_PORT || (mode === 'attacker' ? process.env.PORT : '') || 4101),
    mode,
  }).then(({ victimUrl, attackerUrl }) => {
    console.log(`CSRF victim: ${victimUrl}`);
    console.log(`CSRF attacker: ${attackerUrl}`);
  }).catch(error => { console.error(error); process.exitCode = 1; });
}
