// publicInbox.js  (backend)  -> put in src/ next to server.js
// In server.js:
//   import registerPublicInbox from './publicInbox.js';
//   registerPublicInbox(app);          // before app.listen(...)
//
// Needs:  npm i express-rate-limit
// Gmail scope must be: https://www.googleapis.com/auth/gmail.readonly

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { google } from 'googleapis';
import rateLimit from 'express-rate-limit';

// Private file where the owner's token is stored (add it to .gitignore!)
const TOKEN_FILE = path.resolve(process.cwd(), '.shared-token.json');

// ---------- read .env ourselves (so codes load even if dotenv runs late) ----------
const readEnvValue = (key) => {
  if (process.env[key]) return process.env[key];
  try {
    const file = fs.readFileSync(path.resolve(process.cwd(), '.env'), 'utf-8');
    for (const raw of file.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const i = line.indexOf('=');
      if (i === -1) continue;
      if (line.slice(0, i).trim() === key) return line.slice(i + 1).trim();
    }
  } catch {}
  return '';
};

const stripQuotes = (s) => s.trim().replace(/^["']|["']$/g, '').trim();

// ---------- helpers ----------
const decodeBase64Url = (data) => {
  if (!data) return '';
  return Buffer.from(data.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf-8');
};

const extractBody = (payload) => {
  let text = '';
  let html = '';
  const walk = (part) => {
    if (!part) return;
    if (part.mimeType === 'text/plain' && part.body?.data) text += decodeBase64Url(part.body.data);
    else if (part.mimeType === 'text/html' && part.body?.data) html += decodeBase64Url(part.body.data);
    (part.parts || []).forEach(walk);
  };
  walk(payload);
  return { text, html };
};

const htmlToText = (html) =>
  html
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|li|tr|h[1-6])>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

const SENSITIVE =
  /(password reset|reset your password)/i;

// ---------- viewer access codes (VIEWER_CODES=priya:code1,ravi:code2) ----------
// Read on every request, so it never depends on load order.
const getViewerCodes = () =>
  stripQuotes(readEnvValue('VIEWER_CODES'))
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      const i = s.indexOf(':');
      if (i === -1) return null;
      return { name: stripQuotes(s.slice(0, i)), code: stripQuotes(s.slice(i + 1)) };
    })
    .filter((p) => p && p.code.length >= 8);

const safeEqual = (a, b) => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

const requireViewer = (req, res, next) => {
  const given = String(req.get('x-access-code') || '').trim();
  const codes = getViewerCodes();

  // Accepts "code" and also "name:code" (in case the viewer pastes the whole thing).
  const ok = codes.some(
    ({ name, code }) => safeEqual(code, given) || safeEqual(`${name}:${code}`, given)
  );

  if (!ok) {
    console.warn(
      `Invalid access code attempt. Codes loaded: ${codes.length}. Given length: ${given.length}.`
    );
    return res.status(401).json({ error: 'Invalid access code' });
  }
  next();
};

// ---------- owner token storage ----------
const readSavedTokens = () => {
  try {
    return JSON.parse(fs.readFileSync(TOKEN_FILE, 'utf-8'));
  } catch {
    return null;
  }
};

const getOwnerGmail = () => {
  const saved = readSavedTokens();
  if (!saved?.refresh_token) return null;
  const client = new google.auth.OAuth2(
    readEnvValue('GOOGLE_CLIENT_ID'),
    readEnvValue('GOOGLE_CLIENT_SECRET')
  );
  client.setCredentials({ refresh_token: saved.refresh_token });
  return google.gmail({ version: 'v1', auth: client });
};

const isOwner = (req) => {
  const owner = stripQuotes(readEnvValue('OWNER_EMAIL')).toLowerCase();
  const current = String(req.session?.gmailEmail || '').toLowerCase();
  return Boolean(owner) && current === owner;
};

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests, try later.' }
});

// ---------- routes ----------
export default function registerPublicInbox(app) {
  // Owner only: while logged in to your dashboard, open /share/enable once.
  app.get('/share/enable', (req, res) => {
    if (!isOwner(req)) {
      return res.status(403).send('Only the owner (OWNER_EMAIL) can enable sharing.');
    }
    const refresh = req.session?.tokens?.refresh_token;
    if (!refresh) {
      return res
        .status(400)
        .send('No refresh token in session. Remove app access in your Google account, then Connect Gmail again.');
    }
    fs.writeFileSync(TOKEN_FILE, JSON.stringify({ refresh_token: refresh }), { mode: 0o600 });
    res.send('Sharing enabled. Viewers with an access code can now open /inbox.html');
  });

  // Owner only: turn sharing off instantly.
  app.get('/share/disable', (req, res) => {
    if (!isOwner(req)) return res.status(403).send('Only the owner can do this.');
    try { fs.unlinkSync(TOKEN_FILE); } catch {}
    res.send('Sharing disabled.');
  });

  app.get('/api/public/emails', limiter, requireViewer, async (req, res) => {
    try {
      const gmail = getOwnerGmail();
      if (!gmail) return res.status(503).json({ error: 'Sharing is not enabled. Owner must open /share/enable.' });

      const listParams = { userId: 'me', maxResults: 5 };

      // If SHARE_LABEL is set, only emails with that Gmail label are shown (safest).
      const labelName = stripQuotes(readEnvValue('SHARE_LABEL'));
      if (labelName) {
        const labels = await gmail.users.labels.list({ userId: 'me' });
        const label = (labels.data.labels || []).find((l) => l.name === labelName);
        if (!label) return res.json({ messages: [] });
        listParams.labelIds = [label.id];
      }

      const listed = await gmail.users.messages.list(listParams);
      const ids = (listed.data.messages || []).map((m) => m.id);

      const messages = await Promise.all(
        ids.map(async (id) => {
          const result = await gmail.users.messages.get({ userId: 'me', id, format: 'full' });
          const headers = result.data.payload?.headers || [];
          const getHeader = (name) =>
            headers.find((h) => h.name.toLowerCase() === name.toLowerCase())?.value || '';

          const from = getHeader('From');
          const subject = getHeader('Subject');
          const { text, html } = extractBody(result.data.payload);
          const bodyText = text || htmlToText(html);

          const filterOn = stripQuotes(readEnvValue('SENSITIVE_FILTER')).toLowerCase() !== 'off';
          if (filterOn && SENSITIVE.test(`${from} ${subject} ${bodyText}`)) return null;

          return { id, from, subject, date: getHeader('Date'), bodyText };
        })
      );

      res.set('Cache-Control', 'no-store');
      res.json({ messages: messages.filter(Boolean) });
    } catch (error) {
      console.error('Public inbox error:', error.message);
      res.status(500).json({ error: 'Unable to load emails' });
    }
  });
}
