// 校园热水机 Dt 网页版（wt.octest.top）
// 静态页面由 Pages 托管；/api/* 同源转发到阿里云 FC，避免跨域，
// 浏览器里密钥只存 wt.octest.top 的 cookie。
const FC_BASE = 'https://water-app-pfrawrtkqr.cn-shenzhen.fcapp.run';

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'unsafe-inline'; " +
    "style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
    "connect-src 'self'; base-uri 'none'; form-action 'self'; " +
    "frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

function jsonError(msg, status) {
  return new Response(JSON.stringify({ ok: false, msg }), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS,
    },
  });
}

async function proxyApi(request, url) {
  // 只转发客户端需要的两个公开接口，管理接口不经本站
  if (url.pathname === '/api/devices') {
    if (request.method !== 'GET') return jsonError('method not allowed', 405);
    const pn = url.searchParams.get('pn') || '';
    const upstream = await fetch(
      FC_BASE + '/api/devices?pn=' + encodeURIComponent(pn));
    return relay(upstream);
  }
  if (url.pathname === '/api/action') {
    if (request.method !== 'POST') return jsonError('method not allowed', 405);
    const body = await request.text();
    if (body.length > 4096) return jsonError('请求过大', 413);
    const upstream = await fetch(FC_BASE + '/api/action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
    });
    return relay(upstream);
  }
  return jsonError('not found', 404);
}

async function relay(upstream) {
  const body = await upstream.text();
  return new Response(body, {
    status: upstream.status,
    headers: {
      'Content-Type':
        upstream.headers.get('Content-Type') || 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS,
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      try {
        return await proxyApi(request, url);
      } catch (e) {
        return jsonError('服务器暂时不可用，请稍后再试', 502);
      }
    }
    const response = await env.ASSETS.fetch(request);
    const headers = new Headers(response.headers);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
    if (url.pathname === '/' || url.pathname.endsWith('.html')) {
      headers.set('Cache-Control', 'no-cache');
    }
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  },
};
