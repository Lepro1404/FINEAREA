#!/usr/bin/env node
'use strict';
/* FINAREA sur un serveur classique (VPS) : même code que sur Vercel.
   Variables : DATABASE_URL (PostgreSQL), PORT (8080), RESEND_API_KEY, MAIL_FROM, APP_URL. */
const http = require('node:http'), fs = require('node:fs'), path = require('node:path');
const { createCore, resendMailer } = require('./lib/core');
const { pgDb } = require('./lib/db-pg');
const core = createCore({ db: pgDb(), mail: resendMailer(process.env.RESEND_API_KEY, process.env.MAIL_FROM), appUrl: process.env.APP_URL });
const HTML = path.join(__dirname, 'public', 'index.html');
http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://x');
    if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/index.html')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'SAMEORIGIN' });
      return res.end(fs.readFileSync(HTML));
    }
    const chunks = []; for await (const c of req) chunks.push(c);
    const body = chunks.length ? Buffer.concat(chunks) : undefined;
    const proto = req.headers['x-forwarded-proto'] || 'http';
    const request = new Request(`${proto}://${req.headers.host}${req.url}`, { method: req.method, headers: req.headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : body });
    const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '?';
    const r = await core.handle(request, ip);
    const h = {}; r.headers.forEach((v, k) => { h[k] = v; });
    res.writeHead(r.status, h); res.end(Buffer.from(await r.arrayBuffer()));
  } catch (e) { console.error(e); res.writeHead(500); res.end(); }
}).listen(+process.env.PORT || 8080, () => console.log('FINAREA prêt sur le port', +process.env.PORT || 8080));
