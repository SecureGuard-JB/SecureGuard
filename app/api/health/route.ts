import { connection } from 'next/server';
import mongoose from 'mongoose';
import { connectDB, databaseConfigured } from '@/lib/db';

// For uptime monitors (and a quick manual check): 200 when the app can reach its database, 503 otherwise.
// It returns no version, configuration or error details.
export async function GET() {
  await connection();
  const headers = { 'Cache-Control': 'no-store' };
  if (!databaseConfigured()) return Response.json({ ok: false }, { status: 503, headers });
  try {
    await connectDB();
    await mongoose.connection.db?.admin().ping();
    return Response.json({ ok: true }, { headers });
  } catch { return Response.json({ ok: false }, { status: 503, headers }); }
}
