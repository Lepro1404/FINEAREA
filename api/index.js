'use strict';
/* FINAREA – point d’entrée Vercel : toutes les routes /api/* et /_blob/* arrivent ici (voir vercel.json) */
const { createCore, resendMailer } = require('../lib/core');
const { pgDb } = require('../lib/db-pg');
let core;
module.exports = {
  async fetch(request) {
    core = core || createCore({ db: pgDb(), mail: resendMailer(process.env.RESEND_API_KEY, process.env.MAIL_FROM), appUrl: process.env.APP_URL });
    const ip = (request.headers.get('x-forwarded-for') || '').split(',')[0].trim() || request.headers.get('x-real-ip') || '?';
    return core.handle(request, ip);
  }
};
