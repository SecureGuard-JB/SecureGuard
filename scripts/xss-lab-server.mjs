import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const stylesheet = readFileSync(new URL('./xss-lab.css', import.meta.url), 'utf8');
const clientScript = readFileSync(new URL('./xss-lab-client.js', import.meta.url), 'utf8');
const SAMPLE = '<img src=x onerror=alert("XSS")>';
const escapeHtml = value => String(value).replace(/[&<>"']/g, character => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[character]);

const parentCsp = "default-src 'none'; style-src 'self'; script-src 'self'; frame-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
const frameCsp = "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'";

function send(response, status, type, body, csp = parentCsp, extra = {}) {
  response.writeHead(status, {
    'Content-Type': type,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': csp,
    'Referrer-Policy': 'no-referrer',
    ...extra,
  });
  response.end(body);
}

async function readForm(request) {
  if (!request.headers['content-type']?.startsWith('application/x-www-form-urlencoded')) throw new Error('폼 요청만 허용합니다.');
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > 12000) throw new Error('댓글은 1000자 이하로 입력해 주세요.');
    chunks.push(chunk);
  }
  const comment = new URLSearchParams(Buffer.concat(chunks).toString('utf8')).get('comment');
  if (typeof comment !== 'string' || !comment.trim() || comment.length > 1000) throw new Error('댓글은 1~1000자로 입력해 주세요.');
  return comment;
}

function boardPage(comment, notice = '') {
  return [
    '<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
    '<title>댓글 게시판 | XSS LAB</title><link rel="stylesheet" href="/style.css"><script src="/client.js"></script></head><body>',
    '<header class="topbar"><a class="brand" href="/">SecureGuard<small>OWASP WARGAME · XSS LAB</small></a><span class="topnote">REAL HTTP · ISOLATED BROWSER FRAME</span></header>',
    '<main><div class="page-head"><p class="eyebrow">OWASP · INJECTION · XSS</p><h1>댓글 게시판 XSS 실습</h1>',
    '<p>가짜 게시판 서버에 댓글을 저장한 뒤, 같은 댓글을 취약한 출력과 안전한 출력으로 비교해 보세요.</p></div>',
    '<div class="intro"><section class="panel"><h2>댓글 작성</h2><p>입력값은 이 Node 서버의 메모리에 저장됩니다. 실제 서비스 계정이나 데이터베이스에는 접근하지 않습니다.</p>',
    notice ? '<p role="alert">' + escapeHtml(notice) + '</p>' : '',
    '<form method="post" action="/comments"><label for="comment">댓글 내용</label><textarea id="comment" name="comment" maxlength="1000" required spellcheck="false">',
    escapeHtml(comment), '</textarea><div class="actions"><button>댓글 저장 후 비교</button><button type="button" class="secondary" id="fill-example">XSS 예제 입력</button></div></form>',
    '<p class="hint">예제: <code>' + escapeHtml(SAMPLE) + '</code></p></section>',
    '<aside class="panel"><h2>실습 순서</h2><ol><li>‘XSS 예제 입력’을 눌러 HTML 댓글을 채웁니다.</li><li>‘댓글 저장 후 비교’를 눌러 서버에 보냅니다.</li>',
    '<li>아래 두 화면에서 스크립트 실행 여부를 비교합니다.</li><li>왜 결과가 다른지 먼저 생각한 뒤 맨 아래 정답을 펼칩니다.</li></ol></aside></div>',
    '<div class="compare-head"><p class="eyebrow">SERVER RESPONSE</p><h2>같은 댓글, 다른 출력</h2>',
    '<p>두 화면 모두 서버에서 받은 댓글을 보여줍니다. 프레임을 격리해 실습 코드가 다른 사이트의 쿠키나 저장소를 읽지 못하게 했습니다.</p></div>',
    '<div class="compare"><article class="result-card vulnerable"><header><h3>취약한 출력</h3><span class="path">GET /render/vulnerable</span></header>',
    '<div class="frame-wrap"><iframe id="vulnerable-frame" title="취약한 댓글 보기" sandbox="allow-scripts" src="/render/vulnerable"></iframe></div>',
    '<p class="result-note">예제 댓글을 저장한 뒤 화면과 실행 기록이 어떻게 바뀌는지 관찰하세요.</p>',
    '<p id="vulnerable-event" class="event" role="status" aria-live="polite">브라우저 실행 결과를 기다리는 중…</p></article>',
    '<article class="result-card secure"><header><h3>안전한 출력</h3><span class="path">GET /render/secure</span></header>',
    '<div class="frame-wrap"><iframe id="secure-frame" title="안전한 댓글 보기" sandbox="allow-scripts" src="/render/secure"></iframe></div>',
    '<p class="result-note">같은 댓글인데 첫 번째 화면과 무엇이 다른지 찾아보세요.</p>',
    '<p id="secure-event" class="event" role="status" aria-live="polite">브라우저 실행 결과를 기다리는 중…</p></article></div>',
    '<section class="source"><p class="eyebrow">THINK FIRST</p><h2>왜 두 결과가 달랐을까요?</h2>',
    '<p class="source-prompt">댓글의 &lt;img&gt;가 한쪽에서는 태그로 동작하고 다른 쪽에서는 글자로 보이는 이유를 생각해 보세요. 결과를 관찰한 다음 정답을 확인해도 됩니다.</p>',
    '<details class="source-answer"><summary>정답과 서버 코드 보기 <span>클릭해서 펼치기</span></summary><div class="answer-body">',
    '<p><strong>정답:</strong> 취약한 경로는 댓글을 HTML 문서에 그대로 넣어 브라우저가 태그와 이벤트 코드를 해석합니다. 안전한 경로는 출력할 때 특수 문자를 이스케이프해 댓글을 글자로 표시합니다.</p>',
    '<pre>취약: &lt;div class="comment"&gt;{comment}&lt;/div&gt;\n안전: &lt;div class="comment"&gt;{escapeHtml(comment)}&lt;/div&gt;</pre></div></details></section>',
    '<footer class="footer">SecureGuard · 가짜 댓글 한 개를 메모리에 저장하는 로컬 실습 서버</footer></main></body></html>',
  ].join('');
}

function commentFrame(comment, secure) {
  const report = '<script>window.alert=function(message){parent.postMessage({lab:"xss",kind:"alert",message:String(message).slice(0,120)},"*")};</script>';
  return '<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<style>body{margin:16px;color:#192620;font:14px/1.6 system-ui,sans-serif}.label{color:#687970;font-size:12px}.comment{margin-top:8px;padding:12px;border:1px solid #cbd7ce;border-radius:4px;overflow-wrap:anywhere}</style>' +
    report + '</head><body><p class="label">게시판에 저장된 댓글</p><div class="comment">' +
    (secure ? escapeHtml(comment) : comment) + '</div></body></html>';
}

export function createXssLabServer({ publicOrigin = process.env.XSS_LAB_ORIGIN } = {}) {
  // A reverse proxy terminates HTTPS before forwarding to this HTTP process.
  // Compare browser form requests with the public origin, not the internal port.
  const configuredOrigin = publicOrigin ? new URL(publicOrigin).origin : '';
  let comment = '보안 공부를 시작합니다!';
  const server = createServer(async (request, response) => {
    const pathname = new URL(request.url ?? '/', 'http://localhost').pathname;
    const origin = configuredOrigin || 'http://127.0.0.1:' + server.address().port;

    if (request.method === 'GET' && pathname === '/health') {
      send(response, 200, 'application/json; charset=utf-8', JSON.stringify({ status: 'ok', service: 'xss-lab' }));
      return;
    }
    if (request.method === 'GET' && pathname === '/style.css') {
      send(response, 200, 'text/css; charset=utf-8', stylesheet);
      return;
    }
    if (request.method === 'GET' && pathname === '/client.js') {
      send(response, 200, 'application/javascript; charset=utf-8', clientScript);
      return;
    }
    if (request.method === 'GET' && pathname === '/') {
      send(response, 200, 'text/html; charset=utf-8', boardPage(comment));
      return;
    }
    if (request.method === 'GET' && (pathname === '/render/vulnerable' || pathname === '/render/secure')) {
      send(response, 200, 'text/html; charset=utf-8', commentFrame(comment, pathname.endsWith('/secure')), frameCsp);
      return;
    }
    if (request.method === 'POST' && pathname === '/comments') {
      let source = request.headers.origin;
      if (!source && request.headers.referer) {
        try { source = new URL(request.headers.referer).origin; } catch { /* Reject below. */ }
      }
      if (source !== origin) {
        send(response, 403, 'text/plain; charset=utf-8', 'Origin not allowed');
        return;
      }
      try {
        comment = await readForm(request);
        send(response, 303, 'text/plain; charset=utf-8', 'See Other', parentCsp, { Location: '/' });
      } catch (error) {
        const message = error instanceof Error ? error.message : '댓글을 저장하지 못했습니다.';
        send(response, 400, 'text/html; charset=utf-8', boardPage(comment, message));
      }
      return;
    }
    send(response, 404, 'text/plain; charset=utf-8', 'Not found');
  });
  return server;
}

if (process.argv[1] && fileURLToPath(import.meta.url).toLowerCase() === resolve(process.argv[1]).toLowerCase()) {
  const port = Number(process.env.PORT || process.env.XSS_LAB_PORT || 4200);
  const host = process.env.HOST || '127.0.0.1';
  createXssLabServer().listen(port, host, () => {
    console.log('XSS lab server listening on ' + host + ':' + port);
  });
}
