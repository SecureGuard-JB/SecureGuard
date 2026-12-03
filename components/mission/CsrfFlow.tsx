'use client';

import { useState } from 'react';
import type { SandboxRun } from '@/lib/sandbox';

export function CsrfPrimer() {
  return <section className="gm-csrf-primer" aria-labelledby="gm-csrf-primer-title">
    <h3 id="gm-csrf-primer-title">이 공격에서 누가 무엇을 하나요?</h3>
    <ol>
      <li><b>공격자 페이지</b><span>폼의 전송 주소·방법·이메일 값을 작성합니다. 피해자의 로그인 쿠키 값은 알 수 없습니다.</span></li>
      <li><b>피해자 브라우저</b><span>로그인된 상태에서 페이지를 엽니다. 쿠키 설정에 따라 요청에 세션 쿠키를 자동으로 붙일 수 있습니다.</span></li>
      <li><b>대상 서버</b><span>쿠키만 믿으면 위조 요청도 처리합니다. 요청 출처와 세션에 묶인 CSRF 토큰을 확인해야 합니다.</span></li>
    </ol>
    <p>HTML을 실행한 뒤 요청이 어디로 갔는지, 쿠키가 붙었는지, 서버가 무엇을 검사했는지 순서대로 확인해 보세요.</p>
  </section>;
}

export function CsrfRequestFlow({ run, title, compareRun }: { run: SandboxRun; title: string; compareRun?: SandboxRun | null }) {
  const [selected, setSelected] = useState(0);
  const active = Math.min(selected, Math.max(run.rows.length - 1, 0));
  const request = run.rows[active];
  const previous = compareRun?.rows[active];
  const response = request?.서버응답 ?? '';
  const outcome = request?.상태변경 === '이메일 변경됨' ? '이메일 변경' : response.startsWith('403') ? '위조 요청 거부' : '이메일 변경 없음';

  return <section className="gm-csrf-flow" aria-label={title}>
    <div className="gm-csrf-flow-head"><h3>{title}</h3><strong>{outcome}</strong></div>
    <p className="gm-small">입력한 HTML을 서버에서 해석해 피해자 브라우저의 요청과 가짜 사이트의 응답을 재현합니다. 실제 외부 사이트에 요청하거나 실제 계정을 바꾸지 않습니다.</p>
    {run.rows.length > 1 && <div className="gm-csrf-requests" role="group" aria-label="재현한 요청 선택">
      {run.rows.map((row, index) => <button key={index} type="button" className="btn btn-ghost btn-sm" aria-pressed={active === index} onClick={() => setSelected(index)}>요청 {index + 1} · {row.전송}</button>)}
    </div>}
    {!request ? <p className="gm-csrf-empty">폼이나 이미지 요청이 만들어지지 않았습니다. HTML의 태그와 전송 방법을 확인해 보세요.</p> : <>
      <ol className="gm-csrf-stages">
        <li><span className="gm-csrf-num">1</span><div><h4>공격자 페이지</h4><p>시작 위치 <code>{request.출처 ?? '공격자 사이트'}</code></p><p>전송 방식 <b>{request.전송}</b></p></div></li>
        <li><span className="gm-csrf-num">2</span><div><h4>피해자 브라우저</h4><p>대상 사이트에 이미 로그인한 상태입니다. 공격자는 쿠키 값을 읽지 못하지만, 브라우저는 쿠키 설정에 따라 자동으로 첨부합니다.</p><p>세션 쿠키 <b>{request.쿠키}</b></p></div></li>
        <li><span className="gm-csrf-num">3</span><div><h4>대상으로 향하는 요청</h4><p><code>{request.요청}</code></p><p>본문 <code>{request.본문}</code></p><p>CSRF 토큰 <b>{request.CSRF토큰 ?? '확인할 수 없음'}</b></p></div></li>
        <li><span className="gm-csrf-num">4</span><div><h4>서버의 판단</h4><p><b>{response}</b></p><p>상태 변화: <b>{request.상태변경 ?? '확인할 수 없음'}</b></p><p>{response.startsWith('200') ? '취약한 서버가 로그인 쿠키만 확인하고 요청을 허용했습니다.' : response.startsWith('403') ? '방어된 서버가 출처·쿠키·토큰 검사를 적용해 상태 변경을 거부했습니다.' : '이 요청은 이메일 변경 조건을 충족하지 못했습니다. 위의 전송 방식·주소·메서드·본문을 확인하세요.'}</p></div></li>
      </ol>
      {previous && <div className="gm-csrf-compare" role="status"><b>같은 입력, 다른 서버 판단</b><span>취약한 서버: {previous.서버응답}</span><span>방어된 서버: {response}</span></div>}
    </>}
  </section>;
}
