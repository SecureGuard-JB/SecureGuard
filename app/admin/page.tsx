import { Suspense } from 'react';
import { connection } from 'next/server';
import { adminConfigured, adminSession } from '@/lib/admin';
import { missionsConfigured } from '@/lib/db';
import AdminMissions from '@/components/AdminMissions';
import AdminLogin from '@/components/AdminLogin';

export default function AdminPage() {
  return <Suspense fallback={<main className="content empty">관리자 페이지를 준비하고 있습니다…</main>}><AdminGate /></Suspense>;
}
async function AdminGate() {
  await connection();
  const admin = missionsConfigured() ? await adminSession().catch(() => null) : null;
  if (!admin) return <AdminLogin configured={adminConfigured()} />;
  return <AdminMissions adminEmail={admin.email} />;
}
