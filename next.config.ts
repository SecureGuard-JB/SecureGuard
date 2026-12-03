import type { NextConfig } from "next";

// Security headers for every route (Next.js "CSP without nonces" pattern).
// 'unsafe-inline' is required for the inline scripts Next.js emits; 'unsafe-eval'
// only in `next dev` (React dev tooling). 'wasm-unsafe-eval' lets the SQL Injection mission
// compile SQLite (sql.js WebAssembly) in the browser; it does not allow eval() of JavaScript.
// upgrade-insecure-requests only on Vercel (HTTPS), so a local `next start` over http keeps working.
const isDev = process.env.NODE_ENV === "development";
const defaultSqlLabUrl = isDev ? "http://127.0.0.1:4000/" : "https://secureguard-jb-sql-lab.onrender.com/";
const sqlLabUrl = process.env.NEXT_PUBLIC_SQL_LAB_URL?.trim() || defaultSqlLabUrl;
let sqlLabOrigin = "";
try {
  const parsed = new URL(sqlLabUrl);
  const supported = parsed.protocol === "https:" || (isDev && parsed.protocol === "http:");
  const localOnly = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if (supported && (isDev || !localOnly)) sqlLabOrigin = parsed.origin;
} catch { /* Use the public lab when an override is malformed. */ }
if (!sqlLabOrigin && !isDev) sqlLabOrigin = new URL(defaultSqlLabUrl).origin;
const csp = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'${isDev ? " 'unsafe-eval'" : ""}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' blob: data:",
  "font-src 'self'",
  `connect-src 'self'${sqlLabOrigin ? ` ${sqlLabOrigin}` : ""}`,
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  ...(process.env.VERCEL ? ["upgrade-insecure-requests"] : []),
].join("; ");

const securityHeaders = [
  { key: "Content-Security-Policy", value: csp },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=()" },
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  async headers() {
    return [{ source: "/(.*)", headers: securityHeaders }];
  },
  cacheComponents: true,
  partialPrefetching: true,
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
