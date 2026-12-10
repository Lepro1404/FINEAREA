'use strict';
/* Connexion PostgreSQL (Neon sur Vercel, ou tout autre PostgreSQL) */
const { Pool } = require('pg');
let pool;
function pgDb() {
  const url = process.env.DATABASE_URL || process.env.POSTGRES_URL;
  if (!url) throw new Error('Variable DATABASE_URL absente : reliez une base Neon (Postgres) au projet.');
  pool = pool || new Pool({ connectionString: url, max: 3, idleTimeoutMillis: 10000, ssl: /localhost|127\.0\.0\.1/.test(url) ? false : { rejectUnauthorized: false } });
  return {
    query: (text, params) => pool.query(text, params),
    async tx(fn) {
      const c = await pool.connect();
      try { await c.query('BEGIN'); const out = await fn((t, p) => c.query(t, p)); await c.query('COMMIT'); return out; }
      catch (e) { try { await c.query('ROLLBACK'); } catch (_) {} throw e; }
      finally { c.release(); }
    }
  };
}
module.exports = { pgDb };
