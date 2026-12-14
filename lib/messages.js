'use strict';
/* =====================================================================
   FINAREA – messagerie interne
   ---------------------------------------------------------------------
   • Messages privés entre deux comptes d’une même entreprise, et
     conversations de groupe par département.
   • Tout est contrôlé PAR LE SERVEUR : un compte ne lit que ses propres
     conversations privées et les groupes des départements dont il est
     membre (l’administrateur de l’entreprise voit tous les départements
     de son entreprise). Rien ne passe d’une entreprise à l’autre.
   • Le compte de l’éditeur (super administrateur) n’a aucun accès aux
     messages des entreprises.
   • Le texte et les pièces jointes sont chiffrés par le navigateur avec la
     clé de l’entreprise quand le cloisonnement chiffré est actif : la base
     ne contient alors que des données illisibles.
   • Les départements et leurs membres (chiffrés dans la fiche entreprise)
     sont recopiés ici par l’administrateur de l’entreprise : identifiants
     seulement, sans nom ni droit.
   ===================================================================== */
const crypto = require('node:crypto');

const ROOT = 'compta/principal';
const SCHEMA = `
CREATE TABLE IF NOT EXISTS msg (id BIGSERIAL PRIMARY KEY, company_id TEXT NOT NULL, conv TEXT NOT NULL, sender TEXT NOT NULL, body TEXT NOT NULL, enc BOOLEAN NOT NULL DEFAULT false, file_id TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS msg_conv ON msg(company_id, conv, id);
CREATE INDEX IF NOT EXISTS msg_co ON msg(company_id, id);
CREATE TABLE IF NOT EXISTS msg_reads (user_id TEXT NOT NULL, company_id TEXT NOT NULL, conv TEXT NOT NULL, last_id BIGINT NOT NULL, seq BIGINT NOT NULL, PRIMARY KEY (user_id, company_id, conv));
CREATE INDEX IF NOT EXISTS msg_reads_co ON msg_reads(company_id, seq);
CREATE TABLE IF NOT EXISTS msg_groups (company_id TEXT NOT NULL, dept_id TEXT NOT NULL, members TEXT[] NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (company_id, dept_id));
CREATE TABLE IF NOT EXISTS msg_files (id TEXT PRIMARY KEY, company_id TEXT NOT NULL, conv TEXT NOT NULL, sender TEXT NOT NULL, type TEXT NOT NULL, enc BOOLEAN NOT NULL, size INTEGER NOT NULL, data BYTEA NOT NULL, msg_id BIGINT, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
`;
const ID = /^[A-Za-z0-9_.:@-]{1,200}$/;
const CONV = /^(d:[A-Za-z0-9_.:@-]{1,120}|u:[A-Za-z0-9_.:@-]{1,200}\|[A-Za-z0-9_.:@-]{1,200})$/;
const TYPES = ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'];
const MAX_BODY = 24000;                       // texte (4 000 caractères) chiffré, avec la description de la pièce jointe
const MAX_FILE = 3.6 * 1024 * 1024;           // limite des fonctions Vercel : 4,5 Mo par requête
const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v);
function httpErr(status, code, message) { const e = new Error(message); e.status = status; e.code = code; return e; }
const roleIn = (u, cid) => { const v = isObj(u && u.acces) ? u.acces[cid] : undefined; return typeof v === 'string' && v ? v : isObj(v) ? String(v.role || 'membre') : null; };
const row = r => ({ id: Number(r.id), conv: r.conv, sender: r.sender, at: new Date(r.created_at).toISOString(), body: r.body, enc: !!r.enc, file: r.file_id ? { id: r.file_id, type: r.ftype || null, size: r.fsize == null ? null : Number(r.fsize) } : null });
const SEL = `SELECT m.id, m.conv, m.sender, m.body, m.enc, m.file_id, m.created_at, f.type AS ftype, f.size AS fsize FROM msg m LEFT JOIN msg_files f ON f.id = m.file_id`;

function createMessaging({ db, readMeta }) {
  let mc = { seq: -1, meta: null };
  async function meta() {                                 // document des comptes relu seulement s’il a changé
    const r = await db.query('SELECT seq FROM docs WHERE path = $1', [ROOT]);
    const s = r.rows[0] ? Number(r.rows[0].seq) : 0;
    if (s !== mc.seq || !mc.meta) mc = { seq: s, meta: await readMeta() };
    return mc.meta;
  }
  async function ctx(sess, cid) {
    if (!sess) throw httpErr(401, 'unauthenticated', 'Session expirée : reconnectez-vous.');
    if (!ID.test(String(cid || ''))) throw httpErr(400, 'invalid_argument', 'Entreprise invalide.');
    const m = await meta(), users = (m && Array.isArray(m.users)) ? m.users : [];
    const me = users.find(x => isObj(x) && x.id === sess.userId);
    if (!me || !me.actif || me.pending) throw httpErr(403, 'not_granted', 'Accès refusé.');
    if (me.role === 'admin') throw httpErr(403, 'not_granted', 'La messagerie est réservée au personnel des entreprises : le compte de l’éditeur de la plateforme n’y a pas accès.');
    const role = roleIn(me, cid); if (!role) throw httpErr(403, 'not_granted', 'Accès refusé : vous ne faites pas partie de cette entreprise.');
    const org = m.platform && isObj(m.platform.orgs) ? m.platform.orgs[cid] : null;
    if (org && org.statut === 'suspendu') throw httpErr(403, 'suspended', 'L’accès de votre organisation est suspendu.');
    const people = users.filter(x => isObj(x) && x.actif && !x.pending && x.role !== 'admin' && roleIn(x, cid));
    const ids = new Set(people.map(x => x.id));
    const all = (await db.query('SELECT dept_id, members FROM msg_groups WHERE company_id = $1 ORDER BY dept_id', [cid])).rows
      .map(g => ({ id: g.dept_id, members: (g.members || []).filter(x => ids.has(x)) }));
    const admin = role === 'admin_ent';
    const groups = all.filter(g => admin || g.members.includes(me.id)).map(g => ({ ...g, member: g.members.includes(me.id) }));
    return { cid, me, role, admin, people, ids, all, groups, gconvs: groups.map(g => 'd:' + g.id) };
  }
  function allowed(c, conv, write) {
    if (!CONV.test(String(conv || ''))) return false;
    if (conv.startsWith('d:')) return c.gconvs.includes(conv);
    const [a, b] = conv.slice(2).split('|');
    if (a >= b || (a !== c.me.id && b !== c.me.id)) return false;      // identifiants rangés : une seule conversation par paire
    const other = a === c.me.id ? b : a;
    return write ? c.ids.has(other) : true;                             // un ancien collègue : l’historique reste lisible, plus d’envoi
  }
  function need(c, conv, write) { if (!allowed(c, conv, write)) throw httpErr(403, 'not_granted', write ? 'Vous ne pouvez pas écrire dans cette conversation.' : 'Conversation introuvable ou non autorisée.'); }
  /* conversations accessibles : groupes autorisés + conversations privées dont ce compte fait partie */
  const VIS = `(m.conv = ANY($2::text[]) OR (m.conv LIKE 'u:%' AND $3 = ANY(string_to_array(substr(m.conv, 3), '|'))))`;
  async function maxFor(sess, cid) {
    const c = await ctx(sess, cid);
    const r = await db.query(`SELECT GREATEST((SELECT COALESCE(MAX(id), 0) FROM msg WHERE company_id = $1), (SELECT COALESCE(MAX(seq), 0) FROM msg_reads WHERE company_id = $1)) AS s`, [c.cid]);
    return Number(r.rows[0].s);
  }
  async function readsOf(c, convs, since) {
    if (!convs.length) return [];
    const r = await db.query(`SELECT user_id, conv, last_id, seq FROM msg_reads WHERE company_id = $1 AND conv = ANY($2::text[]) ${since ? 'AND seq > $3' : ''}`, since ? [c.cid, convs, since] : [c.cid, convs]);
    return r.rows.filter(x => x.user_id !== c.me.id || since).map(x => ({ user: x.user_id, conv: x.conv, last: Number(x.last_id), seq: Number(x.seq) }));
  }

  async function handle(req, url, p, method, sess, readJson, json) {
    const route = p.slice('/api/msg/'.length);
    const q = url.searchParams;
    if (route === 'state' && method === 'GET') {
      const c = await ctx(sess, q.get('co'));
      const last = (await db.query(`SELECT DISTINCT ON (m.conv) m.id, m.conv, m.sender, m.body, m.enc, m.file_id, m.created_at, f.type AS ftype, f.size AS fsize
          FROM msg m LEFT JOIN msg_files f ON f.id = m.file_id WHERE m.company_id = $1 AND ${VIS} ORDER BY m.conv, m.id DESC`, [c.cid, c.gconvs, c.me.id])).rows;
      const unread = (await db.query(`SELECT m.conv, COUNT(*) AS n FROM msg m LEFT JOIN msg_reads r ON r.user_id = $3 AND r.company_id = m.company_id AND r.conv = m.conv
          WHERE m.company_id = $1 AND ${VIS} AND m.sender <> $3 AND m.id > COALESCE(r.last_id, 0) GROUP BY m.conv`, [c.cid, c.gconvs, c.me.id])).rows;
      const un = new Map(unread.map(x => [x.conv, Number(x.n)]));
      const convs = last.map(r => ({ conv: r.conv, last: row(r), unread: un.get(r.conv) || 0 }));
      const reads = await readsOf(c, convs.map(x => x.conv));
      return json(200, { me: c.me.id, admin: c.admin, max: await maxFor(sess, c.cid),
        people: c.people.filter(x => x.id !== c.me.id).map(x => ({ id: x.id, nom: x.nom || x.login, login: x.login, role: roleIn(x, c.cid) })),
        groups: c.groups, roster: c.admin ? c.all : undefined, convs, reads });
    }
    if (route === 'unread' && method === 'GET') {           // vue « Mes entreprises » : messages non lus de ce compte, entreprise par entreprise
      const m = await meta(), me = ((m && m.users) || []).find(x => isObj(x) && x.id === (sess && sess.userId));
      const counts = {};
      if (me && me.role !== 'admin') for (const cid of Object.keys(isObj(me.acces) ? me.acces : {}).slice(0, 50)) {
        try {
          const c = await ctx(sess, cid);
          const r = await db.query(`SELECT COUNT(*) AS n FROM msg m LEFT JOIN msg_reads r ON r.user_id = $3 AND r.company_id = m.company_id AND r.conv = m.conv
              WHERE m.company_id = $1 AND ${VIS} AND m.sender <> $3 AND m.id > COALESCE(r.last_id, 0)`, [c.cid, c.gconvs, c.me.id]);
          counts[cid] = Number(r.rows[0].n);
        } catch (e) { /* entreprise suspendue ou accès retiré : rien */ }
      }
      return json(200, { counts });
    }
    if (route === 'list' && method === 'GET') {
      const c = await ctx(sess, q.get('co')), conv = String(q.get('conv') || ''); need(c, conv, false);
      const before = Math.max(0, +q.get('before') || 0), limit = Math.min(Math.max(+q.get('limit') || 50, 1), 100);
      const r = await db.query(`${SEL} WHERE m.company_id = $1 AND m.conv = $2 ${before ? 'AND m.id < $4' : ''} ORDER BY m.id DESC LIMIT $3`, before ? [c.cid, conv, limit + 1, before] : [c.cid, conv, limit + 1]);
      const more = r.rows.length > limit;
      return json(200, { messages: r.rows.slice(0, limit).reverse().map(row), more, reads: await readsOf(c, [conv]) });
    }
    if (route === 'poll' && method === 'GET') {
      const c = await ctx(sess, q.get('co')), since = Math.max(0, +q.get('since') || 0);
      const r = await db.query(`${SEL} WHERE m.company_id = $1 AND ${VIS} AND m.id > $4 ORDER BY m.id LIMIT 201`, [c.cid, c.gconvs, c.me.id, since]);
      const reads = (await db.query(`SELECT user_id, conv, last_id, seq FROM msg_reads r WHERE company_id = $1 AND seq > $4
          AND (conv = ANY($2::text[]) OR (conv LIKE 'u:%' AND $3 = ANY(string_to_array(substr(conv, 3), '|'))))`, [c.cid, c.gconvs, c.me.id, since])).rows
        .map(x => ({ user: x.user_id, conv: x.conv, last: Number(x.last_id), seq: Number(x.seq) }));
      return json(200, { messages: r.rows.slice(0, 200).map(row), reads, more: r.rows.length > 200, max: await maxFor(sess, c.cid) });
    }
    if (route === 'send' && method === 'POST') {
      const b = await readJson(req), c = await ctx(sess, b.co), conv = String(b.conv || ''); need(c, conv, true);
      const body = typeof b.body === 'string' ? b.body : '';
      if (!body || body.length > MAX_BODY) throw httpErr(400, 'invalid_argument', 'Message vide ou trop long.');
      const fid = b.file ? String(b.file) : null;
      const out = await db.tx(async t => {
        if (fid) {
          const f = await t(`UPDATE msg_files SET msg_id = -1 WHERE id = $1 AND company_id = $2 AND conv = $3 AND sender = $4 AND msg_id IS NULL RETURNING id`, [fid, c.cid, conv, c.me.id]);
          if (!f.rows[0]) throw httpErr(400, 'invalid_argument', 'Pièce jointe introuvable : envoyez-la de nouveau.');
        }
        const r = await t(`INSERT INTO msg (company_id, conv, sender, body, enc, file_id) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, [c.cid, conv, c.me.id, body, !!b.enc, fid]);
        const id = r.rows[0].id;
        if (fid) await t('UPDATE msg_files SET msg_id = $1 WHERE id = $2', [id, fid]);
        await t(`INSERT INTO msg_reads (user_id, company_id, conv, last_id, seq) VALUES ($1, $2, $3, $4, nextval('msg_id_seq'))
                 ON CONFLICT (user_id, company_id, conv) DO UPDATE SET last_id = GREATEST(msg_reads.last_id, EXCLUDED.last_id), seq = EXCLUDED.seq`, [c.me.id, c.cid, conv, id]);
        return (await t(`${SEL} WHERE m.id = $1`, [id])).rows[0];
      });
      if (Math.random() < 0.05) await db.query(`DELETE FROM msg_files WHERE msg_id IS NULL AND created_at < now() - interval '1 day'`);
      return json(200, { message: row(out) });
    }
    if (route === 'file' && method === 'POST') {
      const c = await ctx(sess, q.get('co')), conv = String(q.get('conv') || ''); need(c, conv, true);
      const type = String(q.get('type') || ''), enc = q.get('enc') === '1';
      if (!TYPES.includes(type)) throw httpErr(400, 'invalid_argument', 'Seules les photos (JPEG, PNG, WebP) et les PDF peuvent être joints.');
      const buf = Buffer.from(await req.arrayBuffer());
      if (!buf.length) throw httpErr(400, 'invalid_argument', 'Fichier vide.');
      if (buf.length > MAX_FILE) throw httpErr(413, 'quota_exceeded', 'Fichier trop volumineux (3 Mo au plus).');
      if (!enc) {                                          // fichier en clair : le contenu doit correspondre au type annoncé
        const h = buf.subarray(0, 12).toString('latin1');
        const ok = type === 'application/pdf' ? h.startsWith('%PDF') : type === 'image/png' ? h.startsWith('\x89PNG') : type === 'image/jpeg' ? buf[0] === 0xff && buf[1] === 0xd8 : h.startsWith('RIFF') && h.slice(8, 12) === 'WEBP';
        if (!ok) throw httpErr(400, 'invalid_argument', 'Le fichier ne correspond pas à une photo ou à un PDF.');
      }
      const id = crypto.randomUUID();
      await db.query('INSERT INTO msg_files (id, company_id, conv, sender, type, enc, size, data) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)', [id, c.cid, conv, c.me.id, type, enc, buf.length, buf]);
      return json(200, { id });
    }
    if (route === 'file' && method === 'GET') {
      const c = await ctx(sess, q.get('co')), id = String(q.get('id') || '');
      const r = await db.query('SELECT conv, sender, type, enc, data, msg_id FROM msg_files WHERE id = $1 AND company_id = $2', [id, c.cid]);
      const f = r.rows[0];
      if (!f || !allowed(c, f.conv, false) || (f.msg_id === null && f.sender !== c.me.id)) throw httpErr(404, 'not_found', 'Pièce jointe introuvable.');
      return new Response(f.data, { status: 200, headers: { 'Content-Type': f.enc ? 'application/octet-stream' : f.type, 'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox", 'Content-Disposition': 'inline' } });
    }
    if (route === 'read' && method === 'POST') {
      const b = await readJson(req), c = await ctx(sess, b.co), conv = String(b.conv || ''); need(c, conv, false);
      if (b.unread) {                                      // « marquer comme non lu » : le dernier message reçu redevient non lu
        const r = await db.query('SELECT MAX(id) AS id FROM msg WHERE company_id = $1 AND conv = $2 AND sender <> $3', [c.cid, conv, c.me.id]);
        const last = r.rows[0].id ? Number(r.rows[0].id) - 1 : 0;
        await db.query(`INSERT INTO msg_reads (user_id, company_id, conv, last_id, seq) VALUES ($1, $2, $3, $4, nextval('msg_id_seq'))
          ON CONFLICT (user_id, company_id, conv) DO UPDATE SET last_id = EXCLUDED.last_id, seq = EXCLUDED.seq`, [c.me.id, c.cid, conv, last]);
        return json(200, { ok: true, last });
      }
      const r = await db.query('SELECT COALESCE(MAX(id), 0) AS id FROM msg WHERE company_id = $1 AND conv = $2 AND id <= $3', [c.cid, conv, Math.max(0, +b.last || 0)]);
      const last = Number(r.rows[0].id);
      if (last) await db.query(`INSERT INTO msg_reads (user_id, company_id, conv, last_id, seq) VALUES ($1, $2, $3, $4, nextval('msg_id_seq'))
          ON CONFLICT (user_id, company_id, conv) DO UPDATE SET last_id = EXCLUDED.last_id, seq = EXCLUDED.seq WHERE msg_reads.last_id < EXCLUDED.last_id`, [c.me.id, c.cid, conv, last]);
      return json(200, { ok: true, last });
    }
    if (route === 'groups' && method === 'POST') {          // départements et membres, recopiés par l’administrateur de l’entreprise
      const b = await readJson(req), c = await ctx(sess, b.co);
      if (!c.admin) throw httpErr(403, 'not_granted', 'Seul l’administrateur de l’entreprise met à jour les départements de la messagerie.');
      if (!Array.isArray(b.groups) || b.groups.length > 300) throw httpErr(400, 'invalid_argument', 'Liste de départements invalide.');
      const gs = [], seen = new Set();
      for (const g of b.groups) {
        const id = String(isObj(g) && g.id || '');
        if (!/^[A-Za-z0-9_.:@-]{1,120}$/.test(id) || seen.has(id)) throw httpErr(400, 'invalid_argument', 'Département invalide.');
        seen.add(id);
        gs.push({ id, members: [...new Set((Array.isArray(g.members) ? g.members : []).map(String).filter(x => c.ids.has(x)))].sort() });
      }
      await db.tx(async t => {
        await t('DELETE FROM msg_groups WHERE company_id = $1 AND NOT (dept_id = ANY($2::text[]))', [c.cid, gs.map(g => g.id)]);
        for (const g of gs) await t(`INSERT INTO msg_groups (company_id, dept_id, members) VALUES ($1, $2, $3)
            ON CONFLICT (company_id, dept_id) DO UPDATE SET members = EXCLUDED.members, updated_at = now()`, [c.cid, g.id, g.members]);
      });
      return json(200, { ok: true, roster: gs });
    }
    throw httpErr(404, 'not_found', 'Introuvable');
  }
  return { SCHEMA, handle, maxFor };
}
module.exports = { createMessaging };
