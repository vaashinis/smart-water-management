const crypto = require('crypto');

const ROLES = ['SUPERADMIN', 'ADMIN', 'OPERATOR', 'VIEWER', 'SERVICE'];

function same(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Method not allowed.' });
    return;
  }
  const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
  const key = String(body.role || '').toUpperCase();
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');

  const okRole = ROLES.includes(key);
  const wantEmail = okRole ? (process.env['USER_' + key + '_EMAIL'] || '').trim().toLowerCase() : '';
  const wantPass = okRole ? (process.env['USER_' + key + '_PASSWORD'] || '') : '';

  const ok = okRole && wantEmail && wantPass && same(email, wantEmail) && same(password, wantPass);
  if (!ok) {
    await new Promise((r) => setTimeout(r, 500));
    res.status(401).json({ error: 'Email or password is incorrect for the selected user.' });
    return;
  }
  res.status(200).json({ ok: true, role: key.toLowerCase() });
};
