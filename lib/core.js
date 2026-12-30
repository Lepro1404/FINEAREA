'use strict';
/* =====================================================================
   FINAREA – cœur du serveur (commun à Vercel et à un serveur classique)
   ---------------------------------------------------------------------
   • Base centrale PostgreSQL (Neon sur Vercel) : un seul endroit pour
     tous les comptes, entreprises, droits, pièces, paramètres.
   • Authentification vérifiée PAR LE SERVEUR avec les comptes existants
     (empreintes PBKDF2-SHA256 déjà enregistrées : aucun compte recréé).
   • Sessions : cookie HttpOnly, Secure, SameSite=Lax ; le jeton n’est
     conservé sur le serveur que sous forme d’empreinte SHA-256.
   • Mot de passe oublié : e-mail avec lien à usage unique valable 1 h.
   • Données d’entreprise : déjà chiffrées par le navigateur (AES-256).
   ===================================================================== */
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const pbkdf2 = promisify(crypto.pbkdf2);
const { createMessaging } = require('./messages');

const ROOT = 'compta/principal';
const SEG = /^[^\/\u0000-\u001f]{1,300}$/;            // tout identifiant existant est accepté (sauf « / » et caractères de contrôle)
const unSeg = x => x.replace(/%2F/gi, '/').replace(/%25/g, '%');
const PWD_ITER = 600000;
const COOKIE = 'fn_sess';
const SESS_DAYS = [1, 7, 30];
const RESET_MIN = 60;
const MAX_JSON = 4 * 1024 * 1024;           // limite des fonctions Vercel : 4,5 Mo par requête

const SCHEMA = `
CREATE TABLE IF NOT EXISTS docs (path TEXT PRIMARY KEY, parent TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, seq BIGINT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS docs_parent ON docs(parent);
CREATE INDEX IF NOT EXISTS docs_parent_id ON docs(parent, id);
CREATE TABLE IF NOT EXISTS changes (seq BIGSERIAL PRIMARY KEY, path TEXT NOT NULL, parent TEXT NOT NULL, client TEXT, at TIMESTAMPTZ NOT NULL DEFAULT now());
ALTER TABLE changes ADD COLUMN IF NOT EXISTS co TEXT;
CREATE TABLE IF NOT EXISTS history (hid BIGSERIAL PRIMARY KEY, path TEXT NOT NULL, data TEXT, replaced_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS assets (id TEXT PRIMARY KEY, type TEXT NOT NULL, data BYTEA NOT NULL, size INTEGER NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS locks (path TEXT PRIMARY KEY, holder TEXT NOT NULL, until TIMESTAMPTZ NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, remember BOOLEAN NOT NULL, epoch INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL, ip TEXT, ua TEXT);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS throttle (k TEXT PRIMARY KEY, n INTEGER NOT NULL, lv INTEGER NOT NULL DEFAULT 0, window_end TIMESTAMPTZ NOT NULL, blocked_until TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS reset_tokens (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS user_escrow (user_id TEXT PRIMARY KEY, k TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
`;

const sha = s => crypto.createHash('sha256').update(String(s), 'utf8').digest('hex');
const emailH = e => sha('email|' + String(e || '').trim().toLowerCase());
const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v);
const nowIso = () => new Date().toISOString();
const rid = () => crypto.randomBytes(16).toString('hex');
function httpErr(status, code, message, field) { const e = new Error(message); e.status = status; e.code = code; if (field) e.field = field; return e; }
function safeEq(a, b) { const x = Buffer.from(String(a || '')), y = Buffer.from(String(b || '')); return x.length === y.length && crypto.timingSafeEqual(x, y); }
const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
const COMMON_PWD = ['password','motdepasse','azerty','qwerty','123456','bienvenue','soleil','comptab','abidjan','entreprise','admin','ohada','bonjour'];
function pwdProblem(pwd, login) {                     // même politique que le navigateur
  pwd = String(pwd || '');
  if (pwd.length < 8) return 'Mot de passe : 8 caractères minimum.';
  if ([/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter(r => r.test(pwd)).length < 3) return 'Mot de passe : mélangez au moins 3 types de caractères parmi minuscules, majuscules, chiffres et symboles.';
  const n = norm(pwd).replace(/ /g, ''), l = norm(login || '').replace(/ /g, '');
  if (l.length >= 3 && n.includes(l)) return 'Le mot de passe ne doit pas contenir l’identifiant.';
  if (pwd.length < 16 && COMMON_PWD.some(w => n.includes(w))) return 'Mot de passe trop prévisible (mot courant) : choisissez une phrase plus personnelle.';
  if (/(.)\1{3,}/.test(pwd) || /(0123|1234|2345|3456|4567|5678|6789|abcd)/i.test(pwd)) return 'Mot de passe : évitez les suites et répétitions (1234, aaaa…).';
  return '';
}
async function pbkdf2Hex(pwd, salt, iter) { return (await pbkdf2(String(pwd), String(salt), iter, 32, 'sha256')).toString('hex'); }
async function checkPwd(u, pwd) {
  if (!u || !u.hash || !u.salt) { await pbkdf2Hex(pwd || '-', 'leurre', PWD_ITER); return false; }      // même durée, que le compte existe ou non
  if (u.kdf === 'pbkdf2-sha256') return safeEq(await pbkdf2Hex(pwd, u.salt, u.iter || PWD_ITER), u.hash);
  let h = u.salt + '|' + pwd; for (let i = 0; i < 3000; i++) h = sha(h + u.salt);                      // ancien format FINAREA
  return safeEq(h, u.hash);
}
async function newHash(pwd) { const salt = crypto.randomBytes(16).toString('base64'); return { salt, kdf: 'pbkdf2-sha256', iter: PWD_ITER, hash: await pbkdf2Hex(pwd, salt, PWD_ITER), pwdAt: nowIso() }; }
function splitDoc(p) {
  const s = String(p || '').split('/');
  if (s.length < 2 || s.length % 2 !== 0 || !s.every(x => SEG.test(x))) throw httpErr(400, 'invalid_argument', 'Chemin de document invalide : ' + String(p).slice(0, 120));
  return { parent: s.slice(0, -1).join('/'), id: unSeg(s[s.length - 1]) };
}
function checkColl(p) {
  const s = String(p || '').split('/');
  if (s.length < 3 || s.length % 2 !== 1 || !s.every(x => SEG.test(x))) throw httpErr(400, 'invalid_argument', 'Chemin de collection invalide : ' + String(p).slice(0, 120));
  return s.join('/');
}
function deepMerge(a, b) { const o = { ...a }; for (const [k, v] of Object.entries(b)) o[k] = isObj(v) && isObj(o[k]) ? deepMerge(o[k], v) : v; return o; }
function parseCookies(h) { const o = {}; String(h || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); }); return o; }
const hasAdmin = meta => !!(meta && Array.isArray(meta.users) && meta.users.some(u => u && u.hash));

/**
 * @param {{ db:{query:Function, tx:Function}, mail?:{configured:boolean, send:Function}, appUrl?:string, html?:Function }} cfg
 *   db.query(text, params) → { rows } ; db.tx(async q => …) où q(text, params) → { rows }
 */
function createCore(cfg) {
  const db = cfg.db, mail = cfg.mail || { configured: false };
  let ready = null, initialized = false;
  const msgApi = createMessaging({ db, readMeta: () => readMeta() });   // messagerie interne (lib/messages.js)
  /* tables créées si besoin, une fois par démarrage du serveur : tout le schéma en un seul envoi à la base
     (une attente au lieu d’une trentaine), puis instruction par instruction si la base refuse l’envoi groupé */
  const ensure = () => ready || (ready = (async () => {
    const all = (SCHEMA + msgApi.SCHEMA).split(';').map(x => x.trim()).filter(Boolean);
    try { await db.query(all.join(';\n')); }
    catch (e) { for (const s of all) await db.query(s); }
  })().catch(e => { ready = null; throw e; }));

  /* ---------- documents ---------- */
  async function writeDoc(q, p, data, client) {
    const { parent, id } = splitDoc(p);
    await q('SELECT pg_advisory_xact_lock(7342001)');               // écritures en série : l’ordre des numéros = l’ordre réel
    if (p === ROOT) {
      const o = await q('SELECT data FROM docs WHERE path = $1', [p]);
      if (o.rows[0]) await q('INSERT INTO history (path, data) VALUES ($1, $2)', [p, o.rows[0].data]);
    }
    /* entreprise du document, notée avec le changement : le flux /api/changes ne montre à un compte que les documents
       de ses entreprises (document supprimé ou sans entreprise : celle de la version précédente) */
    let co = p === ROOT ? '' : coOf(data);
    if (p !== ROOT && !co) { const o = await q('SELECT data FROM docs WHERE path = $1', [p]); co = o.rows[0] ? coOf(JSON.parse(o.rows[0].data)) : ''; }
    const seq = Number((await q('INSERT INTO changes (path, parent, client, co) VALUES ($1, $2, $3, $4) RETURNING seq', [p, parent, client || null, co])).rows[0].seq);
    if (data === null) await q('DELETE FROM docs WHERE path = $1', [p]);
    else await q(`INSERT INTO docs (path, parent, id, data, seq, updated_at) VALUES ($1, $2, $3, $4, $5, now())
                  ON CONFLICT (path) DO UPDATE SET data = EXCLUDED.data, seq = EXCLUDED.seq, updated_at = now()`, [p, parent, id, JSON.stringify(data), seq]);
    return seq;
  }
  async function readMeta(q = db.query) { const r = await q('SELECT data FROM docs WHERE path = $1', [ROOT]); return r.rows[0] ? JSON.parse(r.rows[0].data) : null; }
  /* modification du document des comptes par le serveur (verrouillée, historisée) */
  async function withMeta(fn) {
    return db.tx(async q => {
      await q('SELECT pg_advisory_xact_lock(7342001)');
      const meta = await readMeta(q); if (!meta) throw httpErr(409, 'not_initialized', 'FINAREA n’est pas encore initialisé sur ce serveur.');
      const out = await fn(meta, q);
      if (out !== false) { meta._rev = 'srv-' + rid(); await writeDoc(q, ROOT, meta, 'serveur'); }
      return out;
    });
  }
  async function isInitialized() { if (initialized) return true; initialized = hasAdmin(await readMeta()); return initialized; }
  async function curSeq() { return Number((await db.query('SELECT COALESCE(MAX(seq), 0) AS s FROM changes')).rows[0].s); }

  /* ---------- limites (tentatives de connexion, inscriptions, e-mails) ---------- */
  async function throttleWait(keys) {
    const r = await db.query('SELECT EXTRACT(EPOCH FROM (MAX(blocked_until) - now())) * 1000 AS ms FROM throttle WHERE k = ANY($1) AND blocked_until > now()', [keys]);
    return Math.max(0, Math.ceil(+r.rows[0].ms || 0));
  }
  async function throttleHit(k, limit, windowMin) {             // au-delà de « limit » essais : blocage progressif (1, 2, 4 … 64 min)
    await db.query(`INSERT INTO throttle (k, n, lv, window_end) VALUES ($1, 1, 0, now() + make_interval(mins => $2))
      ON CONFLICT (k) DO UPDATE SET n = CASE WHEN throttle.window_end < now() THEN 1 ELSE throttle.n + 1 END,
                                    window_end = CASE WHEN throttle.window_end < now() THEN now() + make_interval(mins => $2) ELSE throttle.window_end END`, [k, windowMin]);
    await db.query(`UPDATE throttle SET lv = LEAST(lv + 1, 7), n = 0, blocked_until = now() + make_interval(mins => power(2, LEAST(lv + 1, 7) - 1)::int) WHERE k = $1 AND n >= $2`, [k, limit]);
  }
  async function throttleCount(k, limit, windowMin, msg) {      // simple quota (inscriptions, e-mails)
    const r = await db.query(`INSERT INTO throttle (k, n, lv, window_end) VALUES ($1, 1, 0, now() + make_interval(mins => $2))
      ON CONFLICT (k) DO UPDATE SET n = CASE WHEN throttle.window_end < now() THEN 1 ELSE throttle.n + 1 END,
                                    window_end = CASE WHEN throttle.window_end < now() THEN now() + make_interval(mins => $2) ELSE throttle.window_end END RETURNING n`, [k, windowMin]);
    if (r.rows[0].n > limit) throw httpErr(429, 'too_many', msg);
  }
  const throttleClear = k => db.query('DELETE FROM throttle WHERE k = $1', [k]);

  /* ---------- sessions ---------- */
  const isHttps = req => new URL(req.url).protocol === 'https:' || String(req.headers.get('x-forwarded-proto') || '').split(',')[0].trim() === 'https';
  const cookie = (req, token, maxAge) => `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax${isHttps(req) ? '; Secure' : ''}${maxAge !== undefined ? `; Max-Age=${maxAge}` : ''}`;
  async function getSession(req) {
    const t = parseCookies(req.headers.get('cookie'))[COOKIE]; if (!t || t.length > 100) return null;
    const r = await db.query('SELECT user_id, remember, epoch, EXTRACT(EPOCH FROM (expires_at - now())) AS left_s FROM sessions WHERE token_hash = $1 AND expires_at > now()', [sha(t)]);
    const s = r.rows[0]; if (!s) return null;
    if (!s.remember && +s.left_s < 6 * 3600) await db.query(`UPDATE sessions SET expires_at = now() + interval '12 hours' WHERE token_hash = $1`, [sha(t)]);   // session d’onglet glissante
    return { userId: s.user_id, remember: s.remember, epoch: s.epoch, token: t };
  }
  async function openSession(req, u, remember, meta, ip) {
    const token = crypto.randomBytes(32).toString('base64url');
    const d = SESS_DAYS.includes(+((meta.securite || {}).sessionJours)) ? +meta.securite.sessionJours : 7;
    await db.query(`INSERT INTO sessions (token_hash, user_id, remember, epoch, expires_at, ip, ua) VALUES ($1, $2, $3, $4, now() + make_interval(hours => $5), $6, $7)`,
      [sha(token), u.id, !!remember, u.epoch || 0, remember ? d * 24 : 12, ip, String(req.headers.get('user-agent') || '').slice(0, 200)]);
    if (Math.random() < 0.05) { await db.query('DELETE FROM sessions WHERE expires_at < now()'); await db.query(`DELETE FROM reset_tokens WHERE expires_at < now() - interval '1 day'`); }
    return cookie(req, token, remember ? d * 86400 : undefined);
  }
  async function escrowKey(userId) {
    const r = await db.query('SELECT k FROM user_escrow WHERE user_id = $1', [userId]); if (r.rows[0]) return r.rows[0].k;
    const k = crypto.randomBytes(32).toString('base64');
    await db.query('INSERT INTO user_escrow (user_id, k) VALUES ($1, $2) ON CONFLICT (user_id) DO NOTHING', [userId, k]);
    return (await db.query('SELECT k FROM user_escrow WHERE user_id = $1', [userId])).rows[0].k;
  }
  function publicInfo(meta, vaultOn) {
    const sec = (meta && meta.securite) || {};
    return { vaultOn: !!(sec.chiffrement || vaultOn), recoveryPub: (meta && meta.recovery && meta.recovery.pub) || null,
      inscriptions: !(meta && meta.platform && meta.platform.defaults && meta.platform.defaults.inscriptions === false),
      sessionJours: SESS_DAYS.includes(+sec.sessionJours) ? +sec.sessionJours : 7, mail: !!mail.configured };
  }
  const findUser = (meta, ident) => {
    ident = String(ident || '').trim().toLowerCase(); const us = (meta && meta.users) || [];
    if (ident.includes('@')) { const eh = emailH(ident); return us.find(x => x.emailH === eh && x.actif) || us.find(x => x.emailH === eh) || null; }
    return us.find(x => x.login === ident && x.actif) || us.find(x => x.login === ident) || null;
  };
  function baseUrl(req) {
    if (cfg.appUrl) return cfg.appUrl.replace(/\/+$/, '');
    const u = new URL(req.url), host = req.headers.get('x-forwarded-host') || req.headers.get('host') || u.host;
    return `${isHttps(req) ? 'https' : u.protocol.replace(':', '')}://${host}`;
  }

  /* compte désactivé ou bloqué, « déconnecter tous les appareils », accès réinitialisé : sessions serveur fermées */
  async function sweepSessions(q, oldMeta, newMeta, sess) {
    const before = new Map(((oldMeta && oldMeta.users) || []).map(u => [u.id, u]));
    for (const u of (newMeta.users || [])) {
      const o = before.get(u.id) || {};
      if (!u.actif || (u.bloque && !o.bloque)) { await q('DELETE FROM sessions WHERE user_id = $1', [u.id]); continue; }
      const e = u.epoch || 0;
      if (e > (o.epoch || 0)) {
        if (sess && sess.userId === u.id) await q('UPDATE sessions SET epoch = $1 WHERE token_hash = $2', [e, sha(sess.token)]);
        await q('DELETE FROM sessions WHERE user_id = $1 AND epoch < $2', [u.id, e]);
      }
    }
  }
  /* ---------- cloisonnement serveur par entreprise ----------
     Chaque document porte en clair l’identifiant de son entreprise (companyId).
     Un compte ne lit et n’écrit que les documents des entreprises auxquelles il a accès
     (accès enregistré dans son compte ou clé d’entreprise qui lui est remise),
     même en appelant l’API directement. Le super administrateur garde la vue complète. */
  async function scopeOf(sess){
    if (!sess) return null;                                       // première installation (aucun compte) : pas de restriction
    const meta = await readMeta(); if (!meta) return null;
    const u = (meta.users || []).find(x=>x.id === sess.userId); if (!u) return { set:new Set(), mods:new Map() };
    if (u.role === 'admin') return null;
    const set = new Set(Object.keys(isObj(u.acces) ? u.acces : {}));
    for (const [cid, kr] of Object.entries(isObj(meta.keyring) ? meta.keyring : {})) if (isObj(kr) && kr[u.id]) set.add(cid);
    return { set, mods: modsMap(u, set) };
  }
  /* ---------- modules confiés à une personne (u.mods, réglé par l’administrateur de l’entreprise) ----------
     { <entreprise>: { stock:'gere' | 'utilise', … } } ; absent = tous les modules. Sans effet pour l’administrateur
     de l’entreprise. Les données propres à un module (salaires, stock, patients, véhicules, interventions, pièces
     comptables…) ne sont alors ni remises ni modifiables pour cette entreprise, même en appelant l’API directement.
     Chaque collection est rattachée aux modules qui s’en servent (mêmes règles que le navigateur, COLL_PERM). */
  const MOD_KEYS = ['facturation', 'compta', 'tresorerie', 'paie', 'stock', 'flotte', 'clinique', 'interventions'];
  const MOD_COLLS = {
    pieces: ['facturation', 'compta', 'tresorerie', 'paie', 'stock', 'flotte', 'clinique'],
    drafts: ['facturation', 'tresorerie', 'compta', 'clinique'], releves: ['compta', 'tresorerie'],
    salaries: ['paie'], paies: ['paie'],
    articles: ['stock', 'interventions'], inventaires: ['stock'], stockmv: ['stock', 'interventions', 'clinique'],
    vehicules: ['flotte'], conducteurs: ['flotte'], flotteops: ['flotte'],
    patients: ['clinique'], consultations: ['clinique'], notifications: ['clinique'], labo: ['clinique'], pharma: ['clinique'], lots: ['clinique'], prestations: ['clinique'],
    interventions: ['interventions'], equipements: ['interventions'], contrats: ['interventions'], commandes: ['interventions'], livraisons: ['interventions']
  };
  const modsClean = m => { if (!isObj(m)) return null; const o = {}; for (const k of MOD_KEYS) if (m[k] === 'gere' || m[k] === 'utilise') o[k] = m[k]; return o; };
  function modsMap(u, set){
    const out = new Map(), ac = isObj(u.acces) ? u.acces : {};
    for (const [cid, m] of Object.entries(isObj(u.mods) ? u.mods : {})) {
      if (!set.has(cid) || ac[cid] === 'admin_ent' || ac[cid] === 'admin') continue;
      const c = modsClean(m); if (c) out.set(cid, new Set(Object.keys(c)));
    }
    return out;
  }
  const collOf = path => String(path || '').split('/')[2] || '';
  function collAllowed(scope, cid, coll){
    if (!scope || !scope.mods || !cid) return true;
    const ms = scope.mods.get(cid), need = MOD_COLLS[coll];
    return !ms || !need || need.some(m => ms.has(m));
  }
  const coOf = d => (isObj(d) && typeof d.companyId === 'string' && d.companyId) ? d.companyId : '';
  function scoped(scope, d, coll){
    if (!scope || !isObj(d)) return d;
    const c = coOf(d); if (c) return scope.set.has(c) && collAllowed(scope, c, coll) ? d : null;
    if (isObj(d.items)){ const items = {}; for (const [k, it] of Object.entries(d.items)){ const ic = coOf(it); if (!ic || (scope.set.has(ic) && collAllowed(scope, ic, coll))) items[k] = it; } return { ...d, items }; }   // journaux d’audit communs
    return d;
  }
  async function guardWrite(q, scope, path, data){
    if (!scope) return;
    const old = await q('SELECT data FROM docs WHERE path = $1', [path]), oc = old.rows[0] ? coOf(JSON.parse(old.rows[0].data)) : '';
    if (oc && !scope.set.has(oc)) throw httpErr(403, 'not_granted', 'Accès refusé : ce document appartient à une entreprise à laquelle vous n’avez pas accès.');
    const nc = coOf(data);
    if (nc && !scope.set.has(nc) && (await q('SELECT 1 FROM docs WHERE path = $1', [`${ROOT}/entreprises/${nc}`])).rows[0]) throw httpErr(403, 'not_granted', 'Accès refusé : entreprise non autorisée pour ce compte.');
    const coll = collOf(path);
    if ((oc && !collAllowed(scope, oc, coll)) || (nc && !collAllowed(scope, nc, coll))) throw httpErr(403, 'not_granted', 'Accès refusé : ce module ne vous est pas confié.');
  }
  /* ---------- pièces comptables validées : conservation intangible (AUDCIF art. 20 et 22) ----------
     Une pièce validée est scellée par son empreinte. Le serveur refuse qu’elle disparaisse ou que ses données
     scellées (date, montants, comptes, n° d’ordre, empreinte…) changent. Seuls les compléments hors scellé
     (n° FNE, historique) restent modifiables. Les corrections passent par une écriture d’annulation (extourne). */
  const PIECES = ROOT + '/pieces/';
  const r2 = v => (v === null || v === undefined || v === '') ? null : Math.round(Number(v) * 100) / 100;
  function sealedView(it) {
    if (!isObj(it)) return null;
    const h = typeof it.hash === 'string' && it.hash ? it.hash : (typeof it.h === 'string' ? it.h : '');
    if (!h) return null;
    if (it.e !== undefined && !it.groupes) return { h, f: null };                // pièce chiffrée : seule l’empreinte est lisible
    const g = Array.isArray(it.groupes) ? it.groupes.map(x => [x && x.code, x && x.piece, (Array.isArray(x && x.lines) ? x.lines : []).map(l => [l && l.compte, l && l.libelle, r2(l && l.debit), r2(l && l.credit)])]) : [];
    return { h, f: JSON.stringify([it.seq, it.prevHash, it.id, it.companyId, it.rtype, it.kind || it.type, it.date, it.numero || '', it.piece || '', it.tiers || '', r2(it.montant ?? it.ttc), it.validatedAt, it.validatedBy, g]) };
  }
  async function guardPieces(q, scope, path, data) {
    if (!path.startsWith(PIECES)) return;
    const old = await q('SELECT data FROM docs WHERE path = $1', [path]);
    if (!old.rows[0]) return;
    const prev = JSON.parse(old.rows[0].data), items = isObj(prev.items) ? prev.items : {};
    const sealed = Object.entries(items).filter(([, it]) => sealedView(it));
    if (!sealed.length) return;
    if (data === null) {
      if (!scope) return;                                                        // suppression d’entreprise par le super administrateur uniquement
      throw httpErr(409, 'sealed', 'Pièces validées : elles ne peuvent pas être supprimées. Pour corriger, passez une écriture d’annulation.');
    }
    const next = isObj(data.items) ? data.items : {};
    for (const [id, it] of sealed) {
      const a = sealedView(it), b = sealedView(next[id]);
      if (!b) throw httpErr(409, 'sealed', 'Une pièce validée ne peut pas être retirée. Pour corriger, passez une écriture d’annulation.');
      if (a.h !== b.h || (a.f && b.f && a.f !== b.f)) throw httpErr(409, 'sealed', 'Une pièce validée ne peut pas être modifiée. Pour corriger, passez une écriture d’annulation.');
    }
  }
  /* ---------- document des comptes (compta/principal) pour un compte qui n’est pas super administrateur ----------
     Lecture : les comptes des autres entreprises ne sont plus remis avec leurs secrets (empreinte de mot de passe, clés).
     Écriture : le serveur repart de la version enregistrée et n’y reporte que ce que ce compte a le droit de changer :
     son propre compte (sans toucher à son rôle ni à ses accès) et, pour un administrateur d’entreprise, les comptes
     de ses entreprises. Rôle de super administrateur, réglages de la plateforme et autres entreprises : inchangés. */
  const accKeys = x => Object.keys(isObj(x && x.acces) ? x.acces : {});
  /* modules confiés : l’administrateur ne change que ceux de ses entreprises ; le reste est repris de la version enregistrée */
  function modsMerge(oldMods, newMods, man) {
    const out = {};
    for (const [c, m] of Object.entries(isObj(oldMods) ? oldMods : {})) if (!man.has(c) && isObj(m)) out[c] = m;
    for (const [c, m] of Object.entries(isObj(newMods) ? newMods : {})) if (man.has(c)) { const x = modsClean(m); if (x) out[c] = x; }
    return Object.keys(out).length ? out : undefined;
  }
  const setMods = (x, v) => { if (v === undefined) delete x.mods; else x.mods = v; return x; };
  /* niveaux d’accès propres à une personne (u.perms) : { <entreprise>: { factures:true, valider:false, … } }, réglés par
     l’administrateur de l’entreprise. Gardés dans le document des comptes, protégé par le serveur, et non plus
     seulement dans la fiche chiffrée de l’entreprise, que tout employé de l’entreprise peut réécrire. */
  const permsClean = m => { if (!isObj(m)) return null; const o = {}; for (const [k, v] of Object.entries(m).slice(0, 200)) if (/^[a-z][a-z0-9_]{0,39}$/.test(k) && typeof v === 'boolean') o[k] = v; return o; };
  function permsMerge(oldP, newP, man) {
    const out = {};
    for (const [c, m] of Object.entries(isObj(oldP) ? oldP : {})) if (!man.has(c) && isObj(m)) out[c] = m;
    for (const [c, m] of Object.entries(isObj(newP) ? newP : {})) if (man.has(c)) { const x = permsClean(m); if (x) out[c] = x; }
    return Object.keys(out).length ? out : undefined;
  }
  const setPerms = (x, v) => { if (v === undefined) delete x.perms; else x.perms = v; return x; };
  function managedSet(u) { const s = new Set(); for (const [cid, r] of Object.entries(isObj(u && u.acces) ? u.acces : {})) if (r === 'admin_ent' || r === 'admin') s.add(cid); return s; }
  function metaView(meta, sess, scope) {
    if (!scope || !isObj(meta)) return meta;
    const me = sess && sess.userId, all = Array.isArray(meta.users) ? meta.users : [];
    const mine = new Set(all.filter(x => isObj(x) && (x.id === me || accKeys(x).some(c => scope.set.has(c)))).map(x => x.id));
    const users = all.map(x => {
      if (!isObj(x) || mine.has(x.id)) return x;
      const o = { id: x.id, login: x.login, role: x.role, actif: x.actif };
      if (x.emailH) o.emailH = x.emailH; if (x.hash) o.hash = '-'; if (x.role === 'admin' && x.nom) o.nom = x.nom;
      return o;
    });
    const out = { ...meta, users };
    if (isObj(meta.keyring)) out.keyring = Object.fromEntries(Object.entries(meta.keyring).filter(([c]) => scope.set.has(c)));
    if (isObj(meta.platform)) {
      const pf = { ...meta.platform };
      if (isObj(pf.orgs)) pf.orgs = Object.fromEntries(Object.entries(pf.orgs).filter(([c]) => scope.set.has(c)));
      if (isObj(pf.signups)) pf.signups = Object.fromEntries(Object.entries(pf.signups).filter(([id]) => mine.has(id)));
      out.platform = pf;
    }
    return out;
  }
  function metaMerge(old, inc, sess, scope) {
    const me = isObj(old) && Array.isArray(old.users) ? old.users.find(x => isObj(x) && x.id === sess.userId) : null;
    if (!me || !me.actif) throw httpErr(403, 'not_granted', 'Accès refusé.');
    const man = managedSet(me), out = JSON.parse(JSON.stringify(old));
    if (typeof inc._rev === 'string') out._rev = inc._rev;
    const users = out.users, idx = new Map(users.map((x, i) => [isObj(x) ? x.id : null, i]));
    const taken = (k, v, id) => !!v && users.some(y => isObj(y) && y.id !== id && y[k] === v);
    const epoch = (o, n) => Math.max(+o.epoch || 0, +n.epoch || 0);
    for (const n of (Array.isArray(inc.users) ? inc.users : [])) {
      if (!isObj(n) || typeof n.id !== 'string') continue;
      const i = idx.get(n.id), o = i === undefined ? null : users[i];
      if (!o) {                                                   // nouveau compte : créé par l’administrateur de l’entreprise, pour ses entreprises
        const ks = accKeys(n);
        if (!ks.length || !ks.every(c => man.has(c)) || n.role === 'admin' || !/^[a-z0-9._-]{3,64}$/.test(String(n.login || ''))
          || taken('login', n.login, n.id) || taken('emailH', n.emailH, n.id) || !/^[A-Za-z0-9_.:@-]{1,200}$/.test(n.id)) continue;
        const x = setPerms(setMods({ ...n }, modsMerge(undefined, n.mods, man)), permsMerge(undefined, n.perms, man)); if (!man.has(x.orgId)) x.orgId = ks[0];
        idx.set(x.id, users.push(x) - 1); continue;
      }
      if (o.role === 'admin') continue;                           // le super administrateur n’est jamais modifié par un autre compte
      const ok = accKeys(o), full = o.id !== me.id && ok.length > 0 && ok.every(c => man.has(c));
      let x;
      if (o.id === me.id) {                                       // son propre compte : identifiant, mot de passe, clés, nom… mais ni rôle, ni accès, ni état
        x = { ...n, id: o.id, login: (/^[a-z0-9._-]{3,64}$/.test(String(n.login || '')) && !taken('login', n.login, o.id)) ? n.login : o.login, role: o.role, acces: o.acces, orgId: o.orgId, actif: o.actif, bloque: !!(o.bloque || n.bloque), epoch: epoch(o, n) };
        setMods(x, o.mods); setPerms(x, o.perms);                 // ses propres modules et niveaux : jamais changés par lui-même
        for (const k of ['acces', 'orgId', 'actif']) if (o[k] === undefined) delete x[k];
      } else if (full) {                                          // compte d’une de ses entreprises
        x = { ...n, id: o.id, orgId: o.orgId, epoch: epoch(o, n) };
        if (o.orgId === undefined) delete x.orgId;
        if (n.role === 'admin') x.role = o.role;
        x.acces = Object.fromEntries(Object.entries(isObj(n.acces) ? n.acces : {}).filter(([c]) => man.has(c)));
        setMods(x, modsMerge(o.mods, n.mods, man)); setPerms(x, permsMerge(o.perms, n.perms, man));
        if (taken('login', x.login, o.id) || !/^[a-z0-9._-]{3,64}$/.test(String(x.login || ''))) x.login = o.login;
        if (taken('emailH', x.emailH, o.id)) x.emailH = o.emailH;
      } else if (ok.some(c => man.has(c))) {                      // compte partagé avec une autre entreprise : seul l’accès à ses entreprises change
        const a = Object.fromEntries(Object.entries(o.acces).filter(([c]) => !man.has(c)));
        for (const [c, r] of Object.entries(isObj(n.acces) ? n.acces : {})) if (man.has(c) && r !== 'admin') a[c] = r;
        x = setPerms(setMods({ ...o, acces: a }, modsMerge(o.mods, n.mods, man)), permsMerge(o.perms, n.perms, man));
      } else continue;                                            // autre entreprise : inchangé
      users[i] = x;
    }
    if (isObj(inc.keyring)) {                                     // clés d’entreprise : celles de ses entreprises, et sa propre clé ailleurs
      const kr = out.keyring = isObj(out.keyring) ? out.keyring : {};
      /* clé d’une de ses entreprises : remise seulement aux comptes qui ont accès à cette entreprise dans le document
         des comptes (protégé par le serveur), jamais à un compte qu’un employé aurait ajouté dans la fiche de l’entreprise */
      const member = (c, id) => users.some(y => isObj(y) && y.id === id && isObj(y.acces) && y.acces[c] !== undefined);
      for (const c of man) if (isObj(inc.keyring[c])) {
        const prev = isObj(kr[c]) ? kr[c] : {}, next = {};
        for (const [k, v] of Object.entries(inc.keyring[c])) {
          const id = k.startsWith('~') ? k.slice(1) : k;
          if (k === '_recovery' || member(c, id) || prev[k] !== undefined) next[k] = v;
        }
        kr[c] = next;
      }
      for (const c of scope.set) if (!man.has(c) && isObj(kr[c])) { const k = isObj(inc.keyring[c]) ? inc.keyring[c][me.id] : undefined; if (typeof k === 'string') kr[c][me.id] = k; else delete kr[c][me.id]; }
    }
    const ip = isObj(inc.platform) ? inc.platform : {};
    if (isObj(ip.seq) || (isObj(ip.orgs) && man.size)) {
      const pf = out.platform = isObj(out.platform) ? out.platform : {};
      if (isObj(ip.seq)) { pf.seq = isObj(pf.seq) ? pf.seq : {}; for (const [k, v] of Object.entries(ip.seq)) if (/^[A-Za-z0-9_-]{1,40}$/.test(k) && Number.isInteger(v) && v > (+pf.seq[k] || 0) && v < 1e7) pf.seq[k] = v; }
      if (isObj(ip.orgs) && isObj(pf.orgs)) for (const c of man) if (isObj(pf.orgs[c]) && isObj(ip.orgs[c]) && Number.isInteger(ip.orgs[c].nbUsers) && ip.orgs[c].nbUsers >= 0) pf.orgs[c].nbUsers = ip.orgs[c].nbUsers;
    }
    return out;
  }
  /* ---------- routes d’authentification ---------- */
  async function authRoute(route, req, body, ip) {
    if (route === 'state') {
      const meta = await readMeta(), init = hasAdmin(meta); if (init) initialized = true;
      const s = await getSession(req);
      let user = null;
      if (s && meta) {
        const u = (meta.users || []).find(x => x.id === s.userId);
        if (u && u.actif && !u.pending && (u.epoch || 0) === s.epoch) user = { id: u.id, login: u.login };
        else await db.query('DELETE FROM sessions WHERE token_hash = $1', [sha(s.token)]);
      }
      const vr = meta ? await db.query(`SELECT 1 FROM docs WHERE parent = $1 AND data LIKE '%"e":%' LIMIT 1`, [ROOT + '/entreprises']) : { rows: [] };
      return { json: { authenticated: !!user, user, initialized: init, public: publicInfo(meta, vr.rows.length > 0) } };
    }
    if (route === 'login') {
      const meta = await readMeta(); if (!hasAdmin(meta)) throw httpErr(409, 'not_initialized', 'FINAREA n’est pas encore initialisé sur ce serveur.');
      const ident = String(body.login || '').trim().toLowerCase().slice(0, 120), pwd = String(body.password || '').slice(0, 500);
      if (!ident || !pwd) throw httpErr(400, 'invalid_argument', 'Saisissez votre identifiant et votre mot de passe.');
      const u = findUser(meta, ident), key = 'u:' + (u ? u.login : ident), ipk = 'ip:' + ip;
      const wait = await throttleWait([key, ipk]);
      if (wait) throw httpErr(429, 'too_many', `Trop de tentatives incorrectes : connexion bloquée pendant encore ${Math.ceil(wait / 60000)} minute(s).`);
      if (!(await checkPwd(u, pwd))) {
        await throttleHit(key, 5, 15); await throttleHit(ipk, 30, 15);
        if (u && u.actif && !u.pending) await withMeta(m => {
          const x = m.users.find(y => y.id === u.id); if (!x) return false;
          x.echecs = (x.echecs || 0) + 1; x.lastFail = nowIso();
          if (x.echecs >= 10 && x.role !== 'admin' && !x.bloque) { x.bloque = true; x.bloqueAt = nowIso(); }
        });
        throw httpErr(401, 'bad_credentials', 'Identifiant ou mot de passe incorrect.');
      }
      if (u.pending && !u.actif) throw httpErr(403, 'pending', 'Votre compte est créé mais pas encore activé. Demandez à un administrateur de le valider, puis reconnectez-vous.');
      if (!u.actif) throw httpErr(401, 'bad_credentials', 'Identifiant ou mot de passe incorrect.');
      if (u.bloque) throw httpErr(403, 'blocked', 'Ce compte est bloqué après plusieurs tentatives incorrectes. Utilisez « Mot de passe oublié ? » ou demandez à votre administrateur de le débloquer.');
      const orgs = (meta.platform && meta.platform.orgs) || {}, ac = Object.keys(u.acces || {});
      if (u.role !== 'admin' && ac.length && ac.every(c => orgs[c] && orgs[c].statut === 'suspendu')) throw httpErr(403, 'suspended', 'L’accès de votre organisation est suspendu. Contactez l’éditeur de la plateforme.');
      if (u.mustSetup && u.tempExp && Date.now() > Date.parse(u.tempExp)) throw httpErr(403, 'expired', 'Vos identifiants provisoires ont expiré. Demandez à votre administrateur de réinitialiser vos accès.');
      await throttleClear(key);
      if (u.echecs) await withMeta(m => { const x = m.users.find(y => y.id === u.id); if (!x || !x.echecs) return false; x.echecs = 0; });
      const set = await openSession(req, u, !!body.remember, meta, ip);
      return { json: { ok: true, userId: u.id, login: u.login, escrow: await escrowKey(u.id) }, cookie: set };
    }
    if (route === 'logout') {
      const s = await getSession(req); if (s) await db.query('DELETE FROM sessions WHERE token_hash = $1', [sha(s.token)]);
      if (s) try { await msgApi.offline(s.userId); } catch (e) {}   // messagerie : point rouge tout de suite
      return { json: { ok: true }, cookie: cookie(req, '', 0) };
    }
    if (route === 'check') {                                     // disponibilité (formulaire d’inscription)
      await throttleCount('ck:' + ip, 120, 10, 'Trop de vérifications : patientez quelques minutes.');
      const meta = await readMeta(), us = (meta && meta.users) || [], out = {};
      if (body.login) out.loginFree = !us.some(x => x.login === String(body.login).trim().toLowerCase());
      if (body.email) out.emailFree = !us.some(x => x.emailH === emailH(body.email));
      return { json: out };
    }
    if (route === 'signup') return signup(req, body, ip);
    if (route === 'forgot') {
      const email = String(body.email || '').trim().toLowerCase();
      if (!/^[^\s@<>()"',;]+@[^\s@<>()"',;]+\.[a-z]{2,}$/i.test(email)) throw httpErr(400, 'invalid_argument', 'Adresse e-mail invalide.');
      if (!mail.configured) return { json: { ok: true, mail: false } };
      await throttleCount('fg:' + ip, 10, 60, 'Trop de demandes depuis ce poste. Réessayez dans une heure.');
      await throttleCount('fge:' + emailH(email), 3, 60, 'Trop de demandes pour cette adresse. Réessayez dans une heure.');
      const meta = await readMeta(), eh = emailH(email);
      const u = ((meta && meta.users) || []).find(x => x.emailH === eh && x.actif && !x.pending);
      if (u) {
        const token = crypto.randomBytes(32).toString('base64url');
        await db.query(`INSERT INTO reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, now() + make_interval(mins => $3))`, [sha(token), u.id, RESET_MIN]);
        const link = `${baseUrl(req)}/?reinitialiser=${token}`;
        try { await mail.send(resetMail(email, u, link)); }
        catch (e) { console.error('Envoi de l’e-mail impossible :', e.message); throw httpErr(502, 'mail_failed', 'L’e-mail n’a pas pu être envoyé. Réessayez dans quelques minutes ou contactez le support.'); }
      }
      return { json: { ok: true, mail: true } };                // réponse identique, que le compte existe ou non
    }
    if (route === 'reset-start' || route === 'reset-complete') {
      await throttleCount('rs:' + ip, 30, 60, 'Trop de tentatives. Réessayez dans une heure.');
      const t = String(body.token || ''); if (!t || t.length > 100) throw httpErr(400, 'invalid_token', 'Lien de réinitialisation invalide.');
      const r = await db.query('SELECT user_id FROM reset_tokens WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()', [sha(t)]);
      if (!r.rows[0]) throw httpErr(400, 'invalid_token', 'Ce lien de réinitialisation a expiré ou a déjà été utilisé. Faites une nouvelle demande.');
      const uid = r.rows[0].user_id, meta = await readMeta(), u = ((meta && meta.users) || []).find(x => x.id === uid);
      if (!u || !u.actif) throw httpErr(400, 'invalid_token', 'Ce compte n’est plus actif.');
      if (route === 'reset-start') {
        const ok = u.privSrv && u.pub && u.privSrv.n === u.pub.n;
        return { json: { ok: true, login: u.login, hasPriv: !!u.priv, escrow: ok ? await escrowKey(u.id) : null, privSrv: ok ? u.privSrv : null } };
      }
      const pwd = String(body.password || ''), pb = pwdProblem(pwd, u.login); if (pb) throw httpErr(400, 'invalid_argument', pb);
      const priv = body.priv, pub = body.pub;
      if (u.priv && !(isObj(priv) && typeof priv.salt === 'string' && typeof priv.e === 'string')) throw httpErr(400, 'invalid_argument', 'Clé personnelle manquante.');
      if (pub !== undefined && pub !== null && !(isObj(pub) && typeof pub.n === 'string')) throw httpErr(400, 'invalid_argument', 'Clé publique invalide.');
      const h = await newHash(pwd);
      await withMeta(async (m, q) => {
        const x = m.users.find(y => y.id === uid); if (!x) throw httpErr(400, 'invalid_token', 'Compte introuvable.');
        Object.assign(x, h);
        if (priv) x.priv = priv;
        if (pub) { x.pub = pub; delete x.privSrv; Object.values(m.keyring || {}).forEach(kr => { if (kr) delete kr[x.id]; }); x.accesARetablir = true; }
        x.echecs = 0; x.bloque = false; x.epoch = (x.epoch || 0) + 1; x.resetMailAt = nowIso();
        ['mustSetup', 'tempExp', 'loginProvisoire', 'resetDemande'].forEach(k => delete x[k]);
        await q('UPDATE reset_tokens SET used_at = now() WHERE user_id = $1 AND used_at IS NULL', [uid]);   // lien utilisé : il ne fonctionne plus
        await q('DELETE FROM sessions WHERE user_id = $1', [uid]);                                         // sessions ouvertes ailleurs fermées
      });
      await throttleClear('u:' + u.login);
      return { json: { ok: true, login: u.login, keysReset: !!pub } };
    }
    throw httpErr(404, 'not_found', 'Introuvable');
  }

  async function signup(req, b, ip) {
    const U = isObj(b.user) ? b.user : {}, C = isObj(b.company) ? b.company : {}, D = isObj(b.docs) ? b.docs : {};
    const login = String(U.login || '').trim().toLowerCase(), email = String(b.email || '').trim().toLowerCase(), pwd = String(b.password || '');
    if (!/^[A-Za-z0-9_.:@-]{1,200}$/.test(String(U.id || '')) || !/^[A-Za-z0-9_.:@-]{1,200}$/.test(String(C.id || ''))) throw httpErr(400, 'invalid_argument', 'Requête invalide.');
    if (!/^[a-z0-9._-]{3,32}$/.test(login)) throw httpErr(400, 'invalid_argument', 'Identifiant : 3 à 32 caractères (lettres minuscules, chiffres, point, tiret).', 'sgLogin');
    if (!/^[^\s@<>()"',;]+@[^\s@<>()"',;]+\.[a-z]{2,}$/i.test(email)) throw httpErr(400, 'invalid_argument', 'Adresse e-mail invalide.', 'sgMail');
    const pb = pwdProblem(pwd, login); if (pb) throw httpErr(400, 'invalid_argument', pb, 'sgPwd');
    const nom = String(U.nom || '').trim().slice(0, 130), coNom = String(C.nom || '').trim().slice(0, 80);
    if (!nom) throw httpErr(400, 'invalid_argument', 'Indiquez votre nom.', 'sgNom');
    if (coNom.length < 3) throw httpErr(400, 'invalid_argument', 'Indiquez le nom de l’entreprise (3 caractères au moins).', 'sgCo');
    for (const k of ['entreprises', 'compteurs']) if (!isObj(D[k]) || D[k].companyId !== C.id) throw httpErr(400, 'invalid_argument', 'Requête invalide.');
    await throttleCount('su:' + ip, 3, 1440, 'Trop d’inscriptions depuis ce poste aujourd’hui. Contactez le support.');
    const h = await newHash(pwd), eh = emailH(email);
    await withMeta(async (m, q) => {
      if (!hasAdmin(m)) throw httpErr(409, 'not_initialized', 'FINAREA n’est pas encore initialisé sur ce serveur.');
      const p = m.platform = isObj(m.platform) ? m.platform : {};
      p.orgs = isObj(p.orgs) ? p.orgs : {}; p.signups = isObj(p.signups) ? p.signups : {};
      if (p.defaults && p.defaults.inscriptions === false) throw httpErr(403, 'closed', 'Les inscriptions sont momentanément fermées. Contactez le support.');
      if (Object.values(p.signups).filter(t => Date.now() - Date.parse(t) < 3600000).length >= 10) throw httpErr(429, 'too_many', 'Trop d’inscriptions sur la plateforme en ce moment. Réessayez dans une heure.');
      m.users = Array.isArray(m.users) ? m.users : [];
      if (m.users.some(x => x.login === login)) throw httpErr(409, 'taken', 'Cet identifiant existe déjà : choisissez-en un autre.', 'sgLogin');
      if (m.users.some(x => x.emailH === eh)) throw httpErr(409, 'taken', 'Un compte existe déjà avec cette adresse e-mail. Connectez-vous ou utilisez « Mot de passe oublié ? ».', 'sgMail');
      if (m.users.some(x => x.id === U.id) || (m.keyring && m.keyring[C.id]) || p.orgs[C.id]) throw httpErr(409, 'taken', 'Requête invalide : réessayez.');
      if (Object.values(p.orgs).some(o => norm(o.nom) === norm(coNom))) throw httpErr(409, 'taken', 'Un espace porte déjà ce nom. Si c’est le vôtre, connectez-vous ; sinon précisez le nom (ville, quartier…).', 'sgCo');
      if ((await q('SELECT 1 FROM docs WHERE path = $1', [`${ROOT}/entreprises/${C.id}`])).rows[0]) throw httpErr(409, 'taken', 'Requête invalide : réessayez.');
      const u = { id: U.id, login, nom, role: 'admin_ent', actif: true, createdAt: nowIso(), emailH: eh, origine: 'inscription', acces: { [C.id]: 'admin_ent' }, orgId: C.id, ...h };
      if (isObj(U.pub) && isObj(U.priv)) { u.pub = U.pub; u.priv = U.priv; }
      m.users.push(u);
      if (isObj(b.keyring)) { const kr = {}; for (const k of [U.id, '_recovery']) if (typeof b.keyring[k] === 'string') kr[k] = b.keyring[k]; m.keyring = isObj(m.keyring) ? m.keyring : {}; m.keyring[C.id] = kr; }
      p.orgs[C.id] = { nom: coNom, createdAt: nowIso(), ownerId: U.id, origine: 'inscription', statut: 'actif', maxUsers: null, nbUsers: 1 };
      p.signups[U.id] = nowIso();
      await writeDoc(q, `${ROOT}/entreprises/${C.id}`, D.entreprises, 'serveur');
      await writeDoc(q, `${ROOT}/compteurs/${C.id}`, D.compteurs, 'serveur');
    });
    const meta = await readMeta(), u = meta.users.find(x => x.id === U.id);
    return { json: { ok: true, userId: u.id, login }, cookie: await openSession(req, u, false, meta, ip) };
  }

  /* ---------- nouvelle entreprise créée par le patron lui-même (vue « Mes entreprises ») ----------
     Réservé à un compte qui administre déjà au moins une entreprise (jamais au compte de l’éditeur, qui a son propre écran).
     Mêmes contrôles que l’inscription : inscriptions ouvertes, nom unique, identifiants neufs, quotas.
     La nouvelle entreprise est rattachée à ce compte seul (administrateur principal), avec sa propre clé. */
  async function ownerCreate(b, sess, ip) {
    const C = isObj(b.company) ? b.company : {}, D = isObj(b.docs) ? b.docs : {};
    if (!/^[A-Za-z0-9_.:@-]{1,200}$/.test(String(C.id || ''))) throw httpErr(400, 'invalid_argument', 'Requête invalide.');
    const coNom = String(C.nom || '').trim().slice(0, 80);
    if (coNom.length < 3) throw httpErr(400, 'invalid_argument', 'Indiquez le nom de l’entreprise (3 caractères au moins).', 'ncName');
    for (const k of ['entreprises', 'compteurs']) if (!isObj(D[k]) || D[k].companyId !== C.id) throw httpErr(400, 'invalid_argument', 'Requête invalide.');
    const pre = await readMeta(), me0 = pre && Array.isArray(pre.users) ? pre.users.find(x => isObj(x) && x.id === sess.userId) : null;
    if (!me0 || !me0.actif || me0.pending || me0.bloque) throw httpErr(403, 'not_granted', 'Accès refusé.');
    if (me0.role === 'admin') throw httpErr(403, 'not_granted', 'Le compte de l’éditeur crée les entreprises depuis Paramètres, Entreprises.');
    if (!managedSet(me0).size) throw httpErr(403, 'not_granted', 'Seul l’administrateur principal d’une entreprise peut créer une nouvelle entreprise.');
    await throttleCount('nco:' + sess.userId, 5, 1440, 'Vous avez déjà créé plusieurs entreprises aujourd’hui. Réessayez demain ou contactez le support.');
    await throttleCount('nci:' + ip, 10, 1440, 'Trop de créations d’entreprises depuis ce poste aujourd’hui. Contactez le support.');
    await withMeta(async (m, q) => {
      const me = (m.users || []).find(x => isObj(x) && x.id === sess.userId);
      if (!me || !me.actif || me.pending || me.bloque || me.role === 'admin') throw httpErr(403, 'not_granted', 'Accès refusé.');
      const man = managedSet(me); if (!man.size) throw httpErr(403, 'not_granted', 'Seul l’administrateur principal d’une entreprise peut créer une nouvelle entreprise.');
      const p = m.platform = isObj(m.platform) ? m.platform : {};
      p.orgs = isObj(p.orgs) ? p.orgs : {};
      if (p.defaults && p.defaults.inscriptions === false) throw httpErr(403, 'closed', 'La création d’entreprises est momentanément fermée. Contactez le support.');
      const mine = accKeys(me);
      if (mine.length && mine.every(c => p.orgs[c] && p.orgs[c].statut === 'suspendu')) throw httpErr(403, 'suspended', 'L’accès de votre organisation est suspendu. Contactez l’éditeur de la plateforme.');
      if (Object.values(p.orgs).filter(o => isObj(o) && Date.now() - Date.parse(o.createdAt) < 3600000).length >= 10) throw httpErr(429, 'too_many', 'Trop de créations sur la plateforme en ce moment. Réessayez dans une heure.');
      if (Object.values(p.orgs).filter(o => isObj(o) && o.ownerId === me.id).length >= 20 || mine.length >= 30) throw httpErr(403, 'too_many', 'Nombre maximal d’entreprises atteint pour ce compte. Contactez le support.');
      if (Object.values(p.orgs).some(o => isObj(o) && norm(o.nom) === norm(coNom))) throw httpErr(409, 'taken', 'Une entreprise porte déjà ce nom sur la plateforme : précisez-le (ville, quartier…).', 'ncName');
      if ((m.keyring && m.keyring[C.id]) || p.orgs[C.id] || (m.users || []).some(x => isObj(x) && (x.id === C.id || accKeys(x).includes(C.id)))) throw httpErr(409, 'taken', 'Requête invalide : réessayez.');
      for (const k of ['entreprises', 'compteurs']) if ((await q('SELECT 1 FROM docs WHERE path = $1', [`${ROOT}/${k}/${C.id}`])).rows[0]) throw httpErr(409, 'taken', 'Requête invalide : réessayez.');
      const vault = Object.values(isObj(m.keyring) ? m.keyring : {}).some(kr => isObj(kr) && typeof kr[me.id] === 'string');
      const kr = {}; if (isObj(b.keyring)) for (const k of [me.id, '_recovery']) if (typeof b.keyring[k] === 'string' && b.keyring[k].length < 20000) kr[k] = b.keyring[k];
      if (vault && (!kr[me.id] || D.entreprises.e === undefined)) throw httpErr(400, 'invalid_argument', 'Clé de la nouvelle entreprise manquante : rechargez la page et réessayez.');
      me.acces = { ...(isObj(me.acces) ? me.acces : {}), [C.id]: 'admin_ent' };
      if (Object.keys(kr).length) { m.keyring = isObj(m.keyring) ? m.keyring : {}; m.keyring[C.id] = kr; }
      p.orgs[C.id] = { nom: coNom, createdAt: nowIso(), ownerId: me.id, origine: 'patron', statut: 'actif', maxUsers: null, nbUsers: 1 };
      await writeDoc(q, `${ROOT}/entreprises/${C.id}`, D.entreprises, 'serveur');
      await writeDoc(q, `${ROOT}/compteurs/${C.id}`, D.compteurs, 'serveur');
    });
    return { ok: true, id: C.id };
  }

  function resetMail(to, u, link) {
    const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    return { to, subject: 'FINAREA – Réinitialisation de votre mot de passe',
      text: `Bonjour ${u.nom || u.login},\n\nVous avez demandé à réinitialiser le mot de passe de votre compte FINAREA (identifiant : ${u.login}).\n\nOuvrez ce lien pour choisir un nouveau mot de passe (valable ${RESET_MIN} minutes, utilisable une seule fois) :\n${link}\n\nSi vous n’êtes pas à l’origine de cette demande, ignorez cet e-mail : votre mot de passe actuel reste valable.\n\nFINAREA`,
      html: `<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#14213d"><div style="border-top:5px solid #f28c28;padding:24px;border:1px solid #e3e9f3;border-radius:12px">
        <h1 style="color:#0b2a5b;font-size:20px;margin:0 0 12px">Réinitialisation de votre mot de passe</h1>
        <p>Bonjour ${esc(u.nom || u.login)},</p><p>Vous avez demandé à réinitialiser le mot de passe de votre compte FINAREA (identifiant : <strong>${esc(u.login)}</strong>).</p>
        <p style="text-align:center;margin:26px 0"><a href="${esc(link)}" style="background:#f28c28;color:#fff;text-decoration:none;padding:13px 26px;border-radius:10px;font-weight:bold;display:inline-block">Choisir un nouveau mot de passe</a></p>
        <p style="font-size:13px;color:#5b6783">Ce lien est valable ${RESET_MIN} minutes et ne peut être utilisé qu’une seule fois. Si vous n’êtes pas à l’origine de cette demande, ignorez cet e-mail : votre mot de passe actuel reste valable.</p></div></div>` };
  }

  /* ---------- point d’entrée ---------- */
  const H = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
  function json(status, obj, extra = {}) { return new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...H, ...extra } }); }
  async function readJson(req) {
    const len = +req.headers.get('content-length') || 0; if (len > MAX_JSON) throw httpErr(413, 'quota_exceeded', 'Données trop volumineuses');
    const t = await req.text(); if (t.length > MAX_JSON) throw httpErr(413, 'quota_exceeded', 'Données trop volumineuses');
    try { return t ? JSON.parse(t) : {}; } catch (e) { throw httpErr(400, 'invalid_argument', 'JSON invalide'); }
  }
  function sameOrigin(req) { const o = req.headers.get('origin'); if (!o) return true; try { return new URL(o).host === (req.headers.get('x-forwarded-host') || req.headers.get('host')); } catch (e) { return false; } }

  async function handle(req, ip = '?') {
    const url = new URL(req.url), p = url.pathname, method = req.method;
    /* un hébergeur peut ajouter ses propres paramètres à l’adresse : on garde le chemin de document (il contient toujours « / ») */
    const paths = url.searchParams.getAll('path'); if (paths.length > 1 || (paths[0] && !paths[0].includes('/'))) { const good = paths.find(x => x.includes('/')); url.searchParams.delete('path'); if (good) url.searchParams.set('path', good); }
    try {
      await ensure();
      if (p.startsWith('/_blob/') && method === 'GET') {
        if (!(await getSession(req)) && await isInitialized()) throw httpErr(401, 'unauthenticated', 'Session expirée : reconnectez-vous.');
        const r = await db.query('SELECT type, data FROM assets WHERE id = $1', [decodeURIComponent(p.slice(7))]);
        if (!r.rows[0]) throw httpErr(404, 'not_found', 'Pièce introuvable');
        return new Response(r.rows[0].data, { status: 200, headers: { 'Content-Type': r.rows[0].type, 'Cache-Control': 'private, max-age=86400', 'X-Content-Type-Options': 'nosniff' } });
      }
      if (!p.startsWith('/api/')) throw httpErr(404, 'not_found', 'Introuvable');
      if (method !== 'GET' && !sameOrigin(req)) throw httpErr(403, 'not_granted', 'Origine refusée');
      if (method !== 'GET' && !req.headers.get('x-fn-client')) throw httpErr(403, 'not_granted', 'Requête refusée');   // impose une requête du logiciel (protection CSRF)
      const client = String(req.headers.get('x-fn-client') || '').slice(0, 64) || null;
      if (p === '/api/health') return json(200, { ok: true, app: 'finarea', v: 2 });
      if (p.startsWith('/api/auth/')) {
        const route = p.slice(10);
        if (route !== 'state' && method !== 'POST') throw httpErr(405, 'invalid_argument', 'Méthode non autorisée');
        const out = await authRoute(route, req, method === 'POST' ? await readJson(req) : {}, ip);
        return json(200, out.json, out.cookie ? { 'Set-Cookie': out.cookie } : {});
      }
      /* données : session obligatoire (sauf tant qu’aucun compte n’existe : première installation) */
      const sess = await getSession(req);
      if (!sess && await isInitialized()) throw httpErr(401, 'unauthenticated', 'Session expirée : reconnectez-vous.');
      if (p.startsWith('/api/msg/')) return await msgApi.handle(req, url, p, method, sess, readJson, json);
      if (p === '/api/keyhist' && method === 'GET') {
        /* clés d’une entreprise déjà remises à CE compte (chiffrées avec sa clé publique), d’après l’historique du trousseau :
           rouvrent une fiche écrite avec une ancienne clé (renouvellement interrompu par une coupure, appareil resté hors ligne). */
        if (!sess) throw httpErr(401, 'unauthenticated', 'Session expirée : reconnectez-vous.');
        const cid = String(url.searchParams.get('co') || '');
        if (!/^[A-Za-z0-9_.:-]{1,200}$/.test(cid)) throw httpErr(400, 'invalid_argument', 'Entreprise invalide.');
        const scope = await scopeOf(sess); if (scope && !scope.set.has(cid)) throw httpErr(403, 'not_granted', 'Accès refusé.');
        const uid = sess.userId, r = await db.query(`SELECT data::jsonb -> 'keyring' -> $1 AS kr FROM (SELECT data FROM docs WHERE path = $2 UNION ALL (SELECT data FROM history WHERE path = $2 AND data IS NOT NULL AND strpos(data, '"keyring"') > 0 ORDER BY hid DESC LIMIT 2000)) h`, [cid, ROOT]);
        const keys = new Set();
        for (const x of r.rows) {
          const kr = typeof x.kr === 'string' ? JSON.parse(x.kr) : x.kr; if (!isObj(kr)) continue;
          for (const k of [kr[uid], ...(Array.isArray(kr['~' + uid]) ? kr['~' + uid] : [])]) if (typeof k === 'string' && k.length < 2000) keys.add(k);
          if (keys.size >= 200) break;
        }
        return json(200, { keys: [...keys].slice(0, 200) });
      }
      if (p === '/api/company/create' && method === 'POST') { if (!sess) throw httpErr(401, 'unauthenticated', 'Session expirée : reconnectez-vous.'); return json(200, await ownerCreate(await readJson(req), sess, ip)); }
      if (p === '/api/doc') {
        const dp = url.searchParams.get('path'); splitDoc(dp);
        const scope = await scopeOf(sess);
        if (method === 'GET') { const r = await db.query('SELECT data FROM docs WHERE path = $1', [dp]); const d = r.rows[0] ? (dp === ROOT ? metaView(JSON.parse(r.rows[0].data), sess, scope) : scoped(scope, JSON.parse(r.rows[0].data), collOf(dp))) : null; return json(200, { exists: !!d, data: d, seq: await curSeq() }); }
        if (method === 'PUT') {
          const b = await readJson(req); if (!isObj(b.data)) throw httpErr(400, 'invalid_argument', 'Document invalide');
          const seq = await db.tx(async q => {
            let old = null, data = b.data;
            if (dp === ROOT) { await q('SELECT pg_advisory_xact_lock(7342001)'); old = await readMeta(q); if (scope) data = metaMerge(old, b.data, sess, scope); }
            else { await guardWrite(q, scope, dp, b.data); await q('SELECT pg_advisory_xact_lock(7342001)'); await guardPieces(q, scope, dp, b.data); }
            const s = await writeDoc(q, dp, data, client);
            if (old) await sweepSessions(q, old, data, sess);
            return s;
          });
          if (dp === ROOT && hasAdmin(b.data)) initialized = true;
          return json(200, { seq });
        }
        if (method === 'PATCH') {
          if (dp === ROOT && scope) throw httpErr(403, 'not_granted', 'Accès refusé.');
          const b = await readJson(req); if (!isObj(b.data)) throw httpErr(400, 'invalid_argument', 'Modification invalide');
          const seq = await db.tx(async q => { await q('SELECT pg_advisory_xact_lock(7342001)'); const r = await q('SELECT data FROM docs WHERE path = $1', [dp]); if (!r.rows[0]) throw httpErr(400, 'invalid_argument', 'Document inexistant'); await guardWrite(q, scope, dp, b.data); const merged = deepMerge(JSON.parse(r.rows[0].data), b.data); await guardPieces(q, scope, dp, merged); return writeDoc(q, dp, merged, client); });
          return json(200, { seq });
        }
        if (method === 'DELETE') { if (dp === ROOT && scope) throw httpErr(403, 'not_granted', 'Accès refusé.'); return json(200, { seq: await db.tx(async q => { await guardWrite(q, scope, dp, null); await q('SELECT pg_advisory_xact_lock(7342001)'); await guardPieces(q, scope, dp, null); return writeDoc(q, dp, null, client); }) }); }
      }
      if (p === '/api/coll' && method === 'GET') {
        /* Lecture d’une collection.
           • Le tri et le filtre par entreprise se font dans la base : chaque compte ne reçoit que
             les fiches de ses entreprises, sans être limité par celles des autres entreprises du site.
           • Sans tri demandé, la lecture se fait page par page (« after » = dernier identifiant reçu,
             « next » = identifiant à redemander, ou null quand tout est lu) : plus aucune fiche n’est perdue,
             quel que soit leur nombre. Une page s’arrête aussi avant 3 Mo (limite de réponse Vercel). */
        const cp = checkColl(url.searchParams.get('path'));
        const field = url.searchParams.get('orderBy'), dir = url.searchParams.get('dir') === 'desc' ? 'DESC' : 'ASC';
        if (field && !/^[A-Za-z0-9_]{1,40}$/.test(field)) throw httpErr(400, 'invalid_argument', 'Tri invalide');
        const limit = Math.min(Math.max(+url.searchParams.get('limit') || 1000, 1), 5000);
        const after = field ? '' : String(url.searchParams.get('after') || '');
        const [scope, seq] = await Promise.all([scopeOf(sess), curSeq()]);   // numéro lu avant les données : aucune modification ne passe entre les deux
        const cos = scope ? [...scope.set] : null;
        const r = await db.query(`SELECT id, data FROM docs WHERE parent = $1
            AND ($2::text[] IS NULL OR jsonb_typeof(data::jsonb -> 'companyId') IS DISTINCT FROM 'string' OR data::jsonb ->> 'companyId' = '' OR data::jsonb ->> 'companyId' = ANY($2::text[]))
            ${field ? `ORDER BY (data::jsonb ->> '${field}') ${dir}, id` : 'AND id > $4 ORDER BY id'} LIMIT $3`,
          field ? [cp, cos, limit] : [cp, cos, limit, after]);
        const docs = []; let size = 0, next = null;
        for (const x of r.rows) {
          if (!field && docs.length && size + x.data.length > 3000000) { next = docs[docs.length - 1].rawId; break; }
          size += x.data.length;
          docs.push({ rawId: x.id, id: x.id, data: scoped(scope, JSON.parse(x.data), collOf(cp)) });
        }
        if (!field && !next && r.rows.length === limit && docs.length) next = docs[docs.length - 1].rawId;
        return json(200, { docs: docs.filter(x => x.data).map(x => ({ id: x.id, data: x.data })), seq, next });
      }
      if (p === '/api/batch' && method === 'POST') {             // transfert initial d’un appareil vers le serveur
        const b = await readJson(req); if (!Array.isArray(b.writes) || b.writes.length > 2000) throw httpErr(400, 'invalid_argument', 'Lot invalide');
        const bscope = await scopeOf(sess);
        const seq = await db.tx(async q => {
          if (b.onlyIfEmpty && (await q('SELECT 1 FROM docs WHERE path = $1', [ROOT])).rows[0]) throw httpErr(409, 'already_exists', 'Le serveur contient déjà un espace FINAREA');
          let s = 0; for (const w of b.writes) { if (!isObj(w.data)) throw httpErr(400, 'invalid_argument', 'Document invalide'); if (w.path !== ROOT) await guardWrite(q, bscope, w.path, w.data); else if (bscope) throw httpErr(403, 'not_granted', 'Accès refusé.'); s = await writeDoc(q, w.path, w.data, client); } return s;
        });
        return json(200, { seq });
      }
      if (p === '/api/changes' && method === 'GET') {
        const since = +url.searchParams.get('since') || 0, now = await curSeq();
        if (since > now) return json(200, { seq: now, reset: true, paths: [], parents: [] });
        /* un compte ne voit passer que les documents de ses entreprises (et des modules qui lui sont confiés),
           plus les documents communs (document des comptes, journaux) : jamais les noms des documents des autres entreprises.
           Changements enregistrés avant cette règle (entreprise non notée) : entreprise lue dans le document actuel. */
        const scope = await scopeOf(sess), cos = scope ? [...scope.set] : null;
        const r = since >= now ? { rows: [] } : await db.query(`SELECT DISTINCT c.path, c.parent, COALESCE(c.co, CASE WHEN jsonb_typeof(d.data::jsonb -> 'companyId') = 'string' THEN d.data::jsonb ->> 'companyId' ELSE '' END) AS co
            FROM changes c LEFT JOIN docs d ON c.co IS NULL AND d.path = c.path
            WHERE c.seq > $1 AND (c.client IS NULL OR c.client <> $2)
              AND ($3::text[] IS NULL OR c.co = '' OR c.co = ANY($3::text[])
                   OR (c.co IS NULL AND d.path IS NOT NULL AND (jsonb_typeof(d.data::jsonb -> 'companyId') IS DISTINCT FROM 'string' OR d.data::jsonb ->> 'companyId' = '' OR d.data::jsonb ->> 'companyId' = ANY($3::text[]))))
            LIMIT 5000`, [since, client || '', cos]);
        if (r.rows.length >= 5000) return json(200, { seq: now, reset: true, paths: [], parents: [] });   // trop de changements d’un coup : tout relire
        const rows = r.rows.filter(x => !x.co || collAllowed(scope, x.co, collOf(x.path)));
        const out = { seq: now, paths: [...new Set(rows.map(x => x.path))], parents: [...new Set(rows.map(x => x.parent))] };
        const mco = url.searchParams.get('mco');                      // messagerie : dernier numéro de message de l’entreprise affichée
        if (sess) try { await msgApi.touch(sess.userId); } catch (e) {}   // présence : page ouverte
        if (mco) try { out.msg = await msgApi.maxFor(sess, mco); out.calls = await msgApi.ringing(sess, mco); out.pres = await msgApi.presence(sess, mco); } catch (e) {}
        return json(200, out);
      }
      if (p === '/api/lock' && method === 'POST') {
        const b = await readJson(req); splitDoc(b.path);
        const ttl = Math.min(Math.max(+b.ttlMs || 5000, 500), 60000);
        const r = await db.query(`INSERT INTO locks (path, holder, until) VALUES ($1, $2, now() + make_interval(secs => $3))
          ON CONFLICT (path) DO UPDATE SET holder = EXCLUDED.holder, until = EXCLUDED.until WHERE locks.until < now() OR locks.holder = EXCLUDED.holder RETURNING holder`, [b.path, String(b.holder || ''), ttl / 1000]);
        return json(200, { acquired: !!r.rows[0] });
      }
      if (p === '/api/assets' && method === 'POST') {
        const buf = Buffer.from(await req.arrayBuffer()); if (buf.length > MAX_JSON) throw httpErr(413, 'quota_exceeded', 'Fichier trop volumineux (4 Mo au plus)');
        const id = crypto.randomUUID();
        await db.query('INSERT INTO assets (id, type, data, size) VALUES ($1, $2, $3, $4)', [id, String(req.headers.get('content-type') || 'application/octet-stream').slice(0, 100), buf, buf.length]);
        return json(200, { id });
      }
      if (p.startsWith('/api/assets/') && method === 'DELETE') { await db.query('DELETE FROM assets WHERE id = $1', [decodeURIComponent(p.slice(12))]); return json(200, { ok: true }); }
      throw httpErr(404, 'not_found', 'Introuvable');
    } catch (e) {
      const status = e.status || 500;
      if (status === 500) console.error(new Date().toISOString(), method, p, e);
      return json(status, { error: { code: e.code || 'internal', message: status === 500 ? 'Erreur interne du serveur' : e.message, field: e.field } });
    }
  }
  return { handle };
}

/* envoi des e-mails : Resend (https://resend.com) par son API HTTP */
function resendMailer(apiKey, from) {
  if (!apiKey || !from) return { configured: false };
  return { configured: true, async send(m) {
    const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from, to: [m.to], subject: m.subject, html: m.html, text: m.text }) });
    if (!r.ok) throw new Error(`Resend ${r.status} : ${(await r.text()).slice(0, 200)}`);
  } };
}
module.exports = { createCore, resendMailer, pwdProblem, emailH };
