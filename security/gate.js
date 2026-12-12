import { browserGateSource } from './browser.js';
import { checkoutNoticePage } from './notice.js';
import { browserSource } from '../vendor/fpscanner-browser.js';
import { cleanTalkPasses, ipSecurityPasses, udgerPasses, fingerprintPasses } from './policy.js';

const PREFIX = '/__checkout_security/';
const LINK_UNAVAILABLE_PATH = PREFIX + 'link-unavailable';
const VERIFICATION_FAILED_PATH = PREFIX + 'verification-failed';
const CHECKOUT_NOTICES = {
  [LINK_UNAVAILABLE_PATH]: {
    title: 'Checkout link unavailable',
    message: 'We couldn’t open this checkout link. Please contact support for help accessing checkout.'
  },
  [VERIFICATION_FAILED_PATH]: {
    title: 'Checkout verification unsuccessful',
    message: 'We couldn’t confirm that this request meets our checkout security requirements. Please contact support for help completing your purchase.'
  }
};
const TTL = 60000;
const API_TIMEOUT = 12000;
const MAX_BODY = 65536;
const encoder = new TextEncoder();

function response(body, type = 'application/json', status = 200) {
  return new Response(body, { status, headers: {
    'Content-Type': type + ';charset=UTF-8',
    'Cache-Control': 'no-cache, no-store, must-revalidate',
    'Pragma': 'no-cache',
    'Expires': '0',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'no-referrer'
  } });
}

function deny(location) {
  return new Response(null, { status: 303, headers: {
    'Location': location,
    'Cache-Control': 'no-cache, no-store'
  } });
}

function base64(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unbase64(value) {
  return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
}

async function signingKey(config) {
  if (![config.cleantalkKey, config.ipgeolocationKey, config.udgerKey].every(key => typeof key === 'string' && key.trim())) throw new Error('Configuration');
  const material = encoder.encode(JSON.stringify(['checkout-security-v1', config.cleantalkKey, config.ipgeolocationKey, config.udgerKey]));
  return crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', material), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function sign(value, config) {
  const payload = base64(encoder.encode(JSON.stringify(value)));
  const signature = await crypto.subtle.sign('HMAC', await signingKey(config), encoder.encode(payload));
  return payload + '.' + base64(new Uint8Array(signature));
}

async function verify(token, config) {
  if (typeof token !== 'string' || token.length > 16000) throw new Error('Token');
  const parts = token.split('.');
  if (parts.length !== 2 || !await crypto.subtle.verify('HMAC', await signingKey(config), unbase64(parts[1]), encoder.encode(parts[0]))) throw new Error('Signature');
  const value = JSON.parse(new TextDecoder().decode(unbase64(parts[0])));
  if (!Number.isFinite(value.expires) || value.expires <= Date.now() || value.expires > Date.now() + TTL) throw new Error('Expired');
  return value;
}

async function readJson(request) {
  if (!request.headers.get('content-type')?.startsWith('application/json')) throw new Error('Content type');
  if (Number(request.headers.get('content-length')) > MAX_BODY || !request.body) throw new Error('Size');
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY) throw new Error('Size');
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel();
    throw error;
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return JSON.parse(new TextDecoder().decode(bytes));
}

async function checkProviders(request, config, ip) {
  const cleanTalk = new URL('https://api.cleantalk.org/');
  cleanTalk.search = new URLSearchParams({ method_name: 'spam_check', auth_key: config.cleantalkKey, ip });
  const ipSecurity = new URL('https://api.ipgeolocation.io/v3/security');
  ipSecurity.search = new URLSearchParams({ apiKey: config.ipgeolocationKey, ip });
  const headers = [...request.headers].filter(([name]) => name === 'user-agent' || name.startsWith('sec-ch-ua'))
    .map(([name, value]) => `${name}: ${value}`).join('\r\n');
  const udger = new URL('https://api.udger.com/v4/parse');
  udger.search = new URLSearchParams({ accesskey: config.udgerKey, headers, ip });
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), API_TIMEOUT);
  try {
    await Promise.all([
      [cleanTalk, cleanTalkPasses], [ipSecurity, ipSecurityPasses], [udger, udgerPasses]
    ].map(async ([url, passes]) => {
      const result = await fetch(url, { signal: controller.signal, redirect: 'manual', headers: { Accept: 'application/json' } });
      if (!result.ok || !passes(await result.json(), ip)) throw new Error('Provider');
    }));
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}


function loadingPage(challenge) {
  const safe = value => JSON.stringify(value).replace(/</g, '\\u003c');
  return '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><meta name="robots" content="noindex, nofollow"><meta name="color-scheme" content="light only"><title>Loading</title><style>html,body{margin:0;min-height:100%;background:#fff}body{min-height:100vh;display:grid;place-items:center}.spinner{width:42px;height:42px;border:4px solid #eee;border-top-color:#666;border-radius:50%;animation:spin .8s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}</style><noscript><meta http-equiv="refresh" content="0;url=' + LINK_UNAVAILABLE_PATH + '"></noscript></head><body><div class="spinner" role="status" aria-label="Loading"></div><script>(' + browserGateSource + ')(' + safe(challenge) + ',' + safe(VERIFICATION_FAILED_PATH) + ',' + safe(PREFIX) + ');</script></body></html>';
}

function isStripeDestination(value) {
  const { protocol, hostname } = new URL(value);
  return protocol === 'https:' && (hostname === 'stripe.com' || hostname.endsWith('.stripe.com'));
}

// Check both destinations after decryption, before releasing any checkout HTML.
// Missing or malformed targets fail through the same gate as invalid proofs.
function hasStripeDestinations(html) {
  const manual = html.match(/<a class="manual-link" href="([^"]+)">/);
  const automatic = html.match(/^ +var redirectUrl = (.+);$/m);
  return manual && automatic && isStripeDestination(manual[1]) &&
    isStripeDestination(JSON.parse(automatic[1]));
}

export async function protectCheckout(request, config, checkoutHandler) {
  const url = new URL(request.url);
  if (url.pathname === '/robots.txt') return checkoutHandler(request);
  const notice = CHECKOUT_NOTICES[url.pathname];
  if (notice && (request.method === 'GET' || request.method === 'HEAD')) {
    const homeUrl = url.pathname === VERIFICATION_FAILED_PATH ? config.fallbackUrl : null;
    const html = request.method === 'HEAD' ? null : checkoutNoticePage(notice, homeUrl);
    return response(html, 'text/html', 403);
  }
  const country = request.cf?.country;
  if (typeof country !== 'string' || !/^[A-Z]{2}$/.test(country) || !Array.isArray(config.allowedCountries) || !config.allowedCountries.includes(country)) return deny(LINK_UNAVAILABLE_PATH);
  if (url.pathname === PREFIX + 'fpscanner.js' && request.method === 'GET') return response(browserSource, 'application/javascript');
  const isSecurityRoute = url.pathname.startsWith(PREFIX);
  try {
    const ip = request.headers.get('CF-Connecting-IP');
    const userAgent = request.headers.get('User-Agent');
    if (!ip || !userAgent || request.url.length > 8000) throw new Error('Identity');
    if (!isSecurityRoute) {
      if (request.method !== 'GET' || url.protocol !== 'https:') throw new Error('Method');
      const challenge = await sign({ kind: 'challenge', url: request.url, ip, userAgent,
        nonce: crypto.randomUUID(), expires: Date.now() + TTL }, config);
      return response(loadingPage(challenge), 'text/html');
    }
    if (request.method !== 'POST' || request.headers.get('Origin') !== url.origin) throw new Error('Origin');
    const body = await readJson(request);
    const challenge = await verify(body.challenge, config);
    if (challenge.kind !== 'challenge' || challenge.ip !== ip || challenge.userAgent !== userAgent || new URL(challenge.url).origin !== url.origin) throw new Error('Binding');
    const stage = url.pathname.slice(PREFIX.length);
    if (stage === 'apis' || stage === 'scan') {
      if (stage === 'apis') await checkProviders(request, config, ip);
      if (stage === 'scan' && !fingerprintPasses(body.fingerprint, userAgent)) throw new Error('Fingerprint');
      const proof = await sign({ kind: stage, challenge: body.challenge, expires: challenge.expires }, config);
      return response(JSON.stringify({ proof }));
    }
    if (stage === 'complete') {
      const [apiProof, scanProof] = await Promise.all([verify(body.apiProof, config), verify(body.scanProof, config)]);
      if (apiProof.kind !== 'apis' || scanProof.kind !== 'scan' || apiProof.challenge !== body.challenge || scanProof.challenge !== body.challenge) throw new Error('Proof');
      const checkout = await checkoutHandler(new Request(challenge.url, { method: 'GET', headers: request.headers }));
      if (!new URL(challenge.url).searchParams.get('id')) return checkout;
      const html = await checkout.text();
      if (!checkout.ok || !hasStripeDestinations(html)) return deny(VERIFICATION_FAILED_PATH);
      return new Response(html, checkout);
    }
    throw new Error('Route');
  } catch {
    return deny(isSecurityRoute ? VERIFICATION_FAILED_PATH : LINK_UNAVAILABLE_PATH);
  }
}
