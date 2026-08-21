/**
 * ORIQ BAZAAR — Admin Auth Worker
 * GitHub OAuth orqali FAQAT ruxsat etilgan GitHub username(lar) admin panelga kira oladi.
 *
 * Kerakli ENV o'zgaruvchilar (wrangler.toml [vars] yoki wrangler secret orqali):
 *  - GITHUB_CLIENT_ID       (secret emas, oddiy var bo'lsa ham bo'ladi)
 *  - GITHUB_CLIENT_SECRET   (MAJBURIY: wrangler secret orqali qo'shing, hech qachon kodga yozmang!)
 *  - SESSION_SECRET         (MAJBURIY: wrangler secret orqali, tasodifiy uzun matn)
 *  - SITE_URL               (masalan: https://username.github.io/repo/)
 *  - ALLOWED_GITHUB_USERNAME (bir yoki bir nechta, vergul bilan: "azizbek123,ikkinchiakkaunt")
 */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/login') return handleLogin(url, env);
    if (url.pathname === '/callback') return handleCallback(url, env);
    if (url.pathname === '/verify') return handleVerify(request, env);

    return new Response('ORIQ BAZAAR admin-auth worker ishlayapti.', { status: 200 });
  }
};

function handleLogin(url, env) {
  const redirectUri = `${url.origin}/callback`;
  const state = crypto.randomUUID();
  const authUrl =
    `https://github.com/login/oauth/authorize` +
    `?client_id=${encodeURIComponent(env.GITHUB_CLIENT_ID)}` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&scope=read:user` +
    `&state=${state}` +
    `&allow_signup=false`;
  return Response.redirect(authUrl, 302);
}

async function handleCallback(url, env) {
  const code = url.searchParams.get('code');
  if (!code) return redirectToSite(env, false);

  try {
    const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: `${url.origin}/callback`
      })
    });
    const tokenData = await tokenRes.json();
    if (!tokenData.access_token) return redirectToSite(env, false);

    const userRes = await fetch('https://api.github.com/user', {
      headers: {
        'Authorization': `Bearer ${tokenData.access_token}`,
        'User-Agent': 'oriq-bazaar-admin-auth'
      }
    });
    const userData = await userRes.json();
    const username = (userData.login || '').toLowerCase();

    const allowed = (env.ALLOWED_GITHUB_USERNAME || '')
      .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);

    if (!username || !allowed.includes(username)) {
      // Ruxsat etilmagan akkaunt — token BERILMAYDI
      return redirectToSite(env, false);
    }

    const token = await createSignedToken(username, env.SESSION_SECRET);
    return redirectToSite(env, true, token);
  } catch (e) {
    return redirectToSite(env, false);
  }
}

function redirectToSite(env, ok, token) {
  const base = env.SITE_URL.endsWith('/') ? env.SITE_URL : env.SITE_URL + '/';
  const adminHash = '#/boshqaruv-7f3k';
  const target = ok
    ? `${base}${adminHash}?auth=${encodeURIComponent(token)}`
    : `${base}${adminHash}?auth_error=1`;
  return Response.redirect(target, 302);
}

async function createSignedToken(username, secret) {
  const payload = JSON.stringify({ u: username, exp: Date.now() + 1000 * 60 * 60 * 8 }); // 8 soat amal qiladi
  const payloadB64 = base64url(payload);
  const sig = await hmacSign(payloadB64, secret);
  return `${payloadB64}.${sig}`;
}

async function hmacSign(data, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  return base64url(String.fromCharCode(...new Uint8Array(sigBuf)));
}

function base64url(str) {
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function base64urlDecode(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  return atob(str);
}

async function handleVerify(request, env) {
  const corsHeaders = {
    'Access-Control-Allow-Origin': env.SITE_URL.replace(/\/$/, ''),
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
  };
  if (request.method === 'OPTIONS') return new Response(null, { headers: corsHeaders });

  try {
    const body = await request.json();
    const token = body.token || '';
    const [payloadB64, sig] = token.split('.');
    if (!payloadB64 || !sig) return jsonResp({ ok: false }, corsHeaders);

    const expectedSig = await hmacSign(payloadB64, env.SESSION_SECRET);
    if (expectedSig !== sig) return jsonResp({ ok: false }, corsHeaders);

    const payload = JSON.parse(base64urlDecode(payloadB64));
    if (!payload.exp || Date.now() > payload.exp) return jsonResp({ ok: false }, corsHeaders);

    const allowed = (env.ALLOWED_GITHUB_USERNAME || '')
      .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
    if (!allowed.includes((payload.u || '').toLowerCase())) return jsonResp({ ok: false }, corsHeaders);

    return jsonResp({ ok: true, username: payload.u }, corsHeaders);
  } catch (e) {
    return jsonResp({ ok: false }, corsHeaders);
  }
}

function jsonResp(obj, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    headers: { 'Content-Type': 'application/json', ...extraHeaders }
  });
}
