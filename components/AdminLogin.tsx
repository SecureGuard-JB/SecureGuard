'use client';
import { useState } from 'react';
import Link from 'next/link';

export default function AdminLogin({ configured }: { configured: boolean }) {
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError('');
    try {
      const res = await fetch('/api/admin/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password }) });
      if (res.ok) { window.location.reload(); return; }
      setError((await res.json().catch(() => ({}))).error ?? '로그인하지 못했습니다.');
    } catch { setError('서버에 연결하지 못했습니다.'); }
    setBusy(false);
  }
  return <main className="content">
    <header className="page-header"><div><p className="eyebrow">SecureGuard · Admin</p><h1>관리자 로그인</h1><p className="page-lede">미션 관리는 관리자 비밀번호로만 열립니다. 일반 학습자 계정과는 별개입니다.</p></div></header>
    {configured
      ? <form onSubmit={submit} style={{ display: 'grid', gap: 12, maxWidth: 360 }}>
          <label htmlFor="admin-password">관리자 비밀번호</label>
          <input id="admin-password" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} maxLength={200} required />
          {error && <p role="alert">{error}</p>}
          <div><button className="btn btn-primary" disabled={busy || !password}>로그인</button> <Link className="btn btn-ghost" href="/">홈으로</Link></div>
        </form>
      : <p>관리자 비밀번호(ADMIN_PASSWORD, 10자 이상)가 서버에 설정되지 않아 관리자 페이지가 닫혀 있습니다.</p>}
  </main>;
}
