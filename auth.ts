import NextAuth from 'next-auth';
import Credentials from 'next-auth/providers/credentials';
import bcrypt from 'bcryptjs';
import { createHash } from 'node:crypto';
import { connectDB, User } from '@/lib/db';
import { limitDurable } from '@/lib/rate-limit';
import { clientIp } from '@/lib/wargame-server';

// A throwaway bcrypt hash: unknown emails are compared against it so that a missing account
// takes as long to answer as a wrong password (no account enumeration by timing).
const DUMMY_HASH = '$2b$12$PUMJrPGf3eahAAV8iUF2YuucFsSoA.LNksWcriozNmMVJFMKioHlW';
const LOGIN_WINDOW_MS = 10 * 60_000;

export const { handlers, auth, signIn, signOut } = NextAuth({
  session: { strategy: 'jwt' },
  pages: { signIn: '/login' },
  providers: [Credentials({
    credentials: { email: {}, password: {} },
    async authorize(credentials, request) {
      if (typeof credentials.email !== 'string' || typeof credentials.password !== 'string' || credentials.email.length > 254 || Buffer.byteLength(credentials.password, 'utf8') > 72) return null;
      const email = credentials.email.trim().toLowerCase();
      // Guessing passwords: 8 tries per address+account and 60 per address in 10 minutes (shared across
      // servers). A blocked attempt looks like any other failed login. The email is stored hashed.
      const ip = request ? clientIp(request) : 'unknown';
      const account = createHash('sha256').update(email).digest('hex').slice(0, 16);
      const [perAccount, perAddress] = [await limitDurable(`login:${ip}:${account}`, 8, LOGIN_WINDOW_MS), await limitDurable(`login-ip:${ip}`, 60, LOGIN_WINDOW_MS)];
      if (!perAccount.ok || !perAddress.ok) return null;
      await connectDB();
      const user = await User.findOne({ email });
      const matches = await bcrypt.compare(credentials.password, user?.passwordHash ?? DUMMY_HASH);
      if (!user || !matches) return null;
      return { id: String(user._id), name: user.name, email: user.email };
    },
  })],
  callbacks: {
    jwt({ token, user }) { if (user) token.sub = user.id; return token; },
    session({ session, token }) { if (session.user && token.sub) session.user.id = token.sub; return session; },
  },
});
