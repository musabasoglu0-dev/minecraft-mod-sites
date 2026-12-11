// McPusula — Cloudflare Turnstile doğrulaması (Vercel fonksiyonu)
// Vercel ortam değişkenleri: TURNSTILE_SITEKEY, TURNSTILE_SECRET
// İsteğe bağlı: TURNSTILE_HOSTNAMES (varsayılan: mcpusula.com,www.mcpusula.com)
module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  const sitekey = (process.env.TURNSTILE_SITEKEY || '').trim();
  const secret = (process.env.TURNSTILE_SECRET || '').trim();

  if (req.method === 'GET') {
    return res.status(200).json({ sitekey: sitekey && secret ? sitekey : null });
  }
  if (req.method !== 'POST') return res.status(405).json({ success: false });
  if (!secret) return res.status(503).json({ success: false, error: 'not-configured' });

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
  const token = body && body.token;
  if (typeof token !== 'string' || token.length === 0 || token.length > 2048) {
    return res.status(403).json({ success: false });
  }

  const hostnames = new Set((process.env.TURNSTILE_HOSTNAMES || 'mcpusula.com,www.mcpusula.com')
    .split(',').map((x) => x.trim()).filter(Boolean));
  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();

  let result;
  try {
    const params = new URLSearchParams({ secret, response: token });
    if (ip) params.set('remoteip', ip);
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params,
      signal: AbortSignal.timeout(10000)
    });
    if (!r.ok) throw new Error('siteverify ' + r.status);
    result = await r.json();
  } catch (e) {
    return res.status(403).json({ success: false });
  }

  if (!result || result.success !== true || result.action !== 'auth' || !hostnames.has(result.hostname)) {
    return res.status(403).json({ success: false });
  }
  return res.status(200).json({ success: true });
};
