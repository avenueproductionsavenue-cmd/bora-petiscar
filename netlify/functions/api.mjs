import { getStore } from '@netlify/blobs';
import { createHmac, timingSafeEqual } from 'node:crypto';

const headers = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
};
const response = (statusCode, body) => ({ statusCode, headers, body: JSON.stringify(body) });
const secret = () => process.env.TOKEN_SECRET || process.env.ADMIN_PASSWORD;
function sign(value) {
  return createHmac('sha256', secret()).update(value).digest('hex');
}
function makeToken() {
  const payload = Buffer.from(JSON.stringify({ exp: Date.now() + 12 * 60 * 60 * 1000 })).toString('base64url');
  return `${payload}.${sign(payload)}`;
}
function validToken(event) {
  const auth = event.headers?.authorization || event.headers?.Authorization || '';
  const token = auth.replace(/^Bearer\s+/i, '');
  const [payload, signature] = token.split('.');
  if (!payload || !signature || !secret()) return false;
  const expected = sign(payload);
  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return false;
  try { return JSON.parse(Buffer.from(payload, 'base64url').toString()).exp > Date.now(); }
  catch { return false; }
}

export default async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 204, headers };
  const store = getStore('bora-petiscar');
  if (event.httpMethod === 'GET') {
    try {
      const menu = await store.get('cardapio', { type: 'json' });
      return response(200, { menu: menu || null });
    } catch (error) {
      return response(500, { error: 'Não foi possível carregar o cardápio.' });
    }
  }
  if (event.httpMethod !== 'POST') return response(405, { error: 'Método não permitido.' });
  let body;
  try { body = JSON.parse(event.body || '{}'); }
  catch { return response(400, { error: 'Dados inválidos.' }); }

  if (body.action === 'login') {
    const configured = process.env.ADMIN_PASSWORD;
    if (!configured) return response(503, { error: 'A senha administrativa ainda não foi configurada no Netlify.' });
    const provided = String(body.password || '');
    const a = Buffer.from(provided);
    const b = Buffer.from(configured);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return response(401, { error: 'Senha incorreta.' });
    return response(200, { token: makeToken() });
  }

  if (body.action === 'save') {
    if (!validToken(event)) return response(401, { error: 'Sessão expirada. Entre novamente na administração.' });
    const menu = body.menu;
    if (!menu || !Array.isArray(menu.items) || typeof menu.images !== 'object') return response(400, { error: 'Cardápio inválido.' });
    const serialized = JSON.stringify(menu);
    if (Buffer.byteLength(serialized, 'utf8') > 5 * 1024 * 1024) return response(413, { error: 'O cardápio está muito grande. Reduza o tamanho das fotos.' });
    await store.setJSON('cardapio', menu);
    return response(200, { ok: true, savedAt: new Date().toISOString() });
  }
  return response(400, { error: 'Ação desconhecida.' });
};
