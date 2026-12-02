// Vercel Routing Middleware: only logged-in Ved3dCreations users get this site.
//
// The main site (www.ved3dcreations.com) sets an HttpOnly `ved3d_session` cookie on
// .ved3dcreations.com when someone logs in. It holds the same signed login token the
// API issues. We verify its signature and expiry here, before any page or file is
// served. Visitors without a valid cookie are sent to the login page and brought back
// here afterwards.
//
// Required Vercel environment variable:
//   JWT_SECRET  – exactly the same value as the backend's JWT_SECRET
// Optional:
//   LOGIN_URL   – defaults to https://www.ved3dcreations.com/login
import { next } from '@vercel/functions';

const COOKIE_NAME = 'ved3d_session';
const DEFAULT_LOGIN_URL = 'https://www.ved3dcreations.com/login';

const encoder = new TextEncoder();

function base64UrlToBytes(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function readCookie(header, name) {
  if (!header) return null;
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    if (part.slice(0, index).trim() === name) return decodeURIComponent(part.slice(index + 1).trim());
  }
  return null;
}

/** Returns the token payload if the HS256 signature and expiry are valid, else null. */
export async function verifyToken(token, secret) {
  if (!token || !secret) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerPart, payloadPart, signaturePart] = parts;
  try {
    const header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(headerPart)));
    if (header.alg !== 'HS256') return null;

    const key = await crypto.subtle.importKey(
      'raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify'],
    );
    const valid = await crypto.subtle.verify(
      'HMAC', key, base64UrlToBytes(signaturePart), encoder.encode(`${headerPart}.${payloadPart}`),
    );
    if (!valid) return null;

    const payload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payloadPart)));
    if (!payload.user_id) return null;
    if (typeof payload.exp !== 'number' || payload.exp * 1000 <= Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

export default async function middleware(request) {
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    // Fail closed: never serve the tool if the gate isn't configured.
    return new Response('Login check is not configured (JWT_SECRET missing).', { status: 503 });
  }

  const token = readCookie(request.headers.get('cookie'), COOKIE_NAME);
  if (await verifyToken(token, secret)) {
    return next();
  }

  const loginUrl = new URL(process.env.LOGIN_URL || DEFAULT_LOGIN_URL);
  loginUrl.searchParams.set('redirect', request.url);
  return new Response(null, {
    status: 307,
    headers: { Location: loginUrl.toString(), 'Cache-Control': 'no-store' },
  });
}
