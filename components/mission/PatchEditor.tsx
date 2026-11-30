'use client';
// 방어하기: the learner rewrites the vulnerable code itself (sql query, nosql filter, html
// template). The server runs the patched code against three requests and decides.
import { useState } from 'react';
import { MAX_PATCH, patchStarter, renderHtmlPatch, type PatchableSandbox } from '@/lib/sandbox';
import { XssFrame } from './Sandbox';

const GUIDE: Record<PatchableSandbox['kind'], { title: string; how: string[] }> = {
  sql: {
    title: '취약한 SQL 쿼리를 직접 고쳐 보세요',
    how: [
      "'{input}'처럼 쓰면 입력이 SQL 문장에 글자 그대로 붙습니다.",
      '?는 입력이 들어갈 자리입니다. 입력은 SQL과 따로 "값"으로 전달됩니다(바인딩).',
      'SELECT 문 하나만 실행됩니다. 가짜 데이터가 든 일회용 SQLite에서 실행되고, 결과 컬럼은 바꾸지 마세요.',
    ],
  },
  nosql: {
    title: 'findOne()에 넘기는 필터(JSON)를 직접 고쳐 보세요',
    how: [
      '"{input}" 자리에 요청 본문의 값이 그대로 들어갑니다. 값이 객체이면 MongoDB 연산자로 해석될 수 있습니다.',
      '허용 연산자: $eq, $ne, $gt, $gte, $lt, $lte, $in, $nin, $regex, $exists, $not',
    ],
  },
  html: {
    title: '댓글을 그리는 HTML 템플릿을 직접 고쳐 보세요',
    how: [
      '{input}: 댓글을 그대로 넣습니다.',
      '{escapeHtml(input)}: < > " \' & 를 화면에 보이는 글자로 바꿔서 넣습니다.',
      '{stripScriptTags(input)}: <script> 태그만 지우고 넣습니다.',
    ],
  },
};

export function PatchEditor({ sandbox, attackInput, busy, held, onSubmit }: { sandbox: PatchableSandbox; attackInput: string; busy: boolean; held: boolean; onSubmit: (code: string) => void }) {
  const starter = patchStarter(sandbox);
  const [code, setCode] = useState(starter);
  const [submitted, setSubmitted] = useState<string | null>(null);
  const g = GUIDE[sandbox.kind];
  const preview = sandbox.kind === 'html' && submitted !== null ? renderHtmlPatch(submitted, attackInput) : null;
  return <section className="gm-patch" aria-labelledby="gm-patch-title">
    <h3 id="gm-patch-title">또는 코드를 직접 고쳐서 막기 <span className="gm-small">{g.title}</span></h3>
    <ul className="gm-small gm-patch-how">{g.how.map(t => <li key={t}>{t}</li>)}</ul>
    <form onSubmit={e => { e.preventDefault(); setSubmitted(code); onSubmit(code); }}>
      <label className="gm-label" htmlFor="gm-patch-code">취약한 코드 (고쳐서 제출)</label>
      <textarea id="gm-patch-code" className="gm-input mono gm-patch-code" rows={sandbox.kind === 'html' ? 3 : 4} maxLength={MAX_PATCH} value={code} disabled={held} spellCheck={false} onChange={e => setCode(e.target.value)} />
      {!held && <div className="gm-bench-actions">
        <button className="btn btn-primary gm-cta" disabled={busy || !code.trim()}>{busy ? '검증 중…' : '내 패치로 재공격'}</button>
        <button type="button" className="btn btn-ghost btn-sm" disabled={busy} onClick={() => setCode(starter)}>처음 코드로 되돌리기</button>
      </div>}
      <p className="gm-small">서버가 고친 코드를 실제로 실행해 ① 내 공격 ② 변형된 공격 ③ 정상 요청을 보냅니다. 공격은 모두 막히고 정상 요청은 고치기 전과 똑같이 동작해야 성공입니다. 결과는 아래 검증 결과에 나옵니다.</p>
    </form>
    {preview && <div className="gm-patch-preview">
      <p className="gm-label">내 패치로 그린 피해자 화면 (격리된 iframe에서 실제 실행)</p>
      <XssFrame key={`patch-${submitted}-${attackInput}`} sandbox={{ kind: 'html', template: '{input}', cookie: sandbox.kind === 'html' ? sandbox.cookie : '' }} input={preview.html} secure={false} quietNote="내 패치에서는 공격 댓글이 글자로만 표시되어 아무 코드도 실행되지 않았습니다." />
    </div>}
  </section>;
}
