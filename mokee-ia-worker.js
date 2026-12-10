/*
  MOKEE-ADMIN : service d'intelligence Claude (Cloudflare Worker)
  ---------------------------------------------------------------
  Ce petit service garde votre clé Claude en lieu sûr (jamais dans l'application)
  et répond à Mokee-Admin, quel que soit l'appareil ou la façon d'ouvrir l'application.

  INSTALLATION (une seule fois, environ 10 minutes, gratuit pour un usage normal) :
  1. Créez une clé API sur https://console.anthropic.com  (menu « API keys »).
  2. Créez un compte gratuit sur https://dash.cloudflare.com
  3. Workers & Pages > Create > Create Worker > nommez-le « mokee-ia » > Deploy
  4. Edit code : remplacez tout par CE fichier > Deploy
  5. Settings > Variables and Secrets > ajoutez deux SECRETS :
        ANTHROPIC_API_KEY = votre clé de l'étape 1
        ACCESS_CODE       = un code secret long de votre choix (ex : MokeeIA-7421-xyz-9930)
  6. Copiez l'adresse du Worker (https://mokee-ia.xxxx.workers.dev)
  7. Dans Mokee-Admin : Paramètres > Intelligence Claude > collez l'adresse et le code
     > « Tester la connexion » > « Enregistrer pour tous ».
  Tous vos utilisateurs bénéficient alors de la complétion intelligente, partout.
*/
const MODELS = { quick: 'claude-haiku-5-5', default: 'claude-sonnet-5-5', complex: 'claude-opus-5-5' };
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'content-type,x-mokee-key',
  'access-control-allow-methods': 'POST,OPTIONS',
};
const out = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { ...CORS, 'content-type': 'application/json' } });

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    if (req.method !== 'POST') return new Response('Mokee-Admin IA : service actif', { headers: CORS });
    if (!env.ACCESS_CODE || req.headers.get('x-mokee-key') !== env.ACCESS_CODE) return out({ error: 'code' }, 401);
    if (!env.ANTHROPIC_API_KEY) return out({ error: 'cle' }, 500);

    let b;
    try { b = await req.json(); } catch (e) { return out({ error: 'json' }, 400); }
    const msgs = Array.isArray(b.messages) ? b.messages.slice(-20) : [];
    if (!msgs.length) return out({ error: 'vide' }, 400);

    const messages = msgs.map((m) => ({ role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.content || '') }));
    const imgs = (Array.isArray(b.images) ? b.images : []).slice(0, 8);
    if (imgs.length) {
      const last = messages[messages.length - 1];
      last.content = [
        ...imgs.map((i) => ({ type: 'image', source: { type: 'base64', media_type: i.type || 'image/jpeg', data: i.data } })),
        { type: 'text', text: last.content },
      ];
    }

    const r = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
      body: JSON.stringify({ model: env.MODEL || MODELS[b.tier] || MODELS.default, max_tokens: 8000, messages }),
    });
    if (!r.ok) return out({ error: 'claude', status: r.status }, 502);
    const j = await r.json();
    const text = (j.content || []).filter((c) => c.type === 'text').map((c) => c.text).join('');
    return out({ text, truncated: j.stop_reason === 'max_tokens' });
  },
};
