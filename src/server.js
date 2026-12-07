import 'dotenv/config';
import express from 'express';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import session from 'express-session';
import helmet from 'helmet';
import { google } from 'googleapis';
import registerPublicInbox from './publicInbox.js';
import fs from "node:fs/promises";
import Redis from 'ioredis';
import { RedisStore } from 'connect-redis';

const TOKEN_FILE = path.join(
  process.cwd(),
  "private",
  "gmail-token.enc"
);

function getEncryptionKey() {
  const key = Buffer.from(
    process.env.TOKEN_ENCRYPTION_KEY || "",
    "base64"
  );

  if (key.length !== 32) {
    throw new Error("Invalid TOKEN_ENCRYPTION_KEY");
  }

  return key;
}

async function saveEncryptedTokens(tokens) {
  const key = getEncryptionKey();

  await fs.mkdir(path.dirname(TOKEN_FILE), {
    recursive: true
  });

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    key,
    iv
  );

  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(tokens), "utf8"),
    cipher.final()
  ]);

  const authTag = cipher.getAuthTag();

  await fs.writeFile(
    TOKEN_FILE,
    Buffer.concat([iv, authTag, encrypted]),
    { mode: 0o600 }
  );
}

async function loadEncryptedTokens() {
  try {
    const key = getEncryptionKey();
    const data = await fs.readFile(TOKEN_FILE);

    const iv = data.subarray(0, 12);
    const authTag = data.subarray(12, 28);
    const encrypted = data.subarray(28);

    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      key,
      iv
    );

    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
      decipher.update(encrypted),
      decipher.final()
    ]);

    return JSON.parse(decrypted.toString("utf8"));
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}




const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const REQUIRED_ENV = ['SESSION_SECRET', 'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET', 'GOOGLE_REDIRECT_URI'];
for (const key of REQUIRED_ENV) {
  if (!process.env[key]) throw new Error(`Missing required environment variable: ${key}`);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
app.use(express.static(path.join(__dirname, '../public')));
app.set('trust proxy', 1);

const redisClient = new Redis(process.env.REDIS_URL);

redisClient.on('error', (error) => {
  console.error('Redis connection error:', error.message);
});
app.set('trust proxy', 1);
app.use(session({
  store: new RedisStore({
    client: redisClient,
    prefix: 'mailpulse:',
    ttl: 3600
  }),
   name: 'mailpulse.sid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  proxy: true,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: 'auto',
    maxAge: 60 * 60 * 1000
  }
}));

const oauth2Client = new google.auth.OAuth2(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.GOOGLE_REDIRECT_URI
);

const SCOPES = ['openid', 'email', 'https://www.googleapis.com/auth/gmail.readonly'];
const AUTH_SUBJECT_DENYLIST = /(verification|security code|one[- ]time password|\botp\b|password reset|sign[- ]in code)/i;
const AUTH_SENDER_DENYLIST = /(facebookmail|accounts\.google|no[-_]?reply.*security)/i;


async function getAuthedClient(req) {
  let tokens = req.session.tokens;

  if (!tokens) {
    tokens = await loadEncryptedTokens();
  }

  if (!tokens) return null;

  const client = new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GOOGLE_REDIRECT_URI
  );

  client.setCredentials(tokens);

  client.on("tokens", async (newTokens) => {
    const updatedTokens = {
      ...tokens,
      ...newTokens,
      refresh_token:
        newTokens.refresh_token || tokens.refresh_token
    };

    await saveEncryptedTokens(updatedTokens);
    req.session.tokens = updatedTokens;
    tokens = updatedTokens;
  });

  req.session.tokens = tokens;

  return client;
}


function safeHeader(headers, name) {
  return headers?.find((h) => h.name?.toLowerCase() === name.toLowerCase())?.value || '';
}

function isAuthenticationEmail(from, subject) {
  return AUTH_SUBJECT_DENYLIST.test(subject) || AUTH_SENDER_DENYLIST.test(from);
}

app.get('/health', (_req, res) => res.json({ ok: true, service: 'MailPulse Gmail OAuth API' }));

app.get('/auth/google', (req, res) => {
  const state = cryptoRandomState();

  req.session.oauthState = state;

  const url = oauth2Client.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    scope: SCOPES,
    state
  });

  req.session.save((err) => {
    if (err) {
      console.error('OAuth session save error:', err);
      return res.status(500).send('Could not save OAuth session.');
    }
console.log('OAuth start diagnostic:', {
  sessionSaved: true,
  hasOAuthState: Boolean(req.session.oauthState)
});
    res.redirect(url);
  });
});

app.get('/auth/google/callback', async (req, res) => {
  try {
    const { code, state, error } = req.query;
    if (error) return res.status(400).send('Google authorization was not completed.');
    console.log('OAuth callback diagnostic:', {
  hasCookie: Boolean(req.headers.cookie),
  hasSession: Boolean(req.session),
  hasOAuthState: Boolean(req.session?.oauthState),
  stateMatches: Boolean(
    state &&
    req.session?.oauthState &&
    state === req.session.oauthState
  )
});
    if (!code || !state || state !== req.session.oauthState) {
      return res.status(400).send('Invalid OAuth state. Please restart Gmail connection.');
    }
    delete req.session.oauthState;
    const { tokens } = await oauth2Client.getToken(String(code));

const previousTokens = await loadEncryptedTokens();

const updatedTokens = {
  ...previousTokens,
  ...tokens,
  refresh_token:
    tokens.refresh_token ||
    previousTokens?.refresh_token
};

await saveEncryptedTokens(updatedTokens);

req.session.tokens = updatedTokens;
    const client = await getAuthedClient(req);
    const gmail = google.gmail({ version: 'v1', auth: client });
    const profile = await gmail.users.getProfile({ userId: 'me' });
    req.session.gmailEmail = profile.data.emailAddress || null;
    res.redirect(`${process.env.FRONTEND_ORIGIN || ''}/?gmail=connected`);
  } catch (err) {
    console.error('OAuth callback failed:', err.message);
    res.status(500).send('Gmail connection failed. Check server configuration and Google OAuth settings.');
  }
});

app.get('/api/gmail/status', (req, res) => {
  res.json({ connected: Boolean(req.session.tokens), email: req.session.gmailEmail || null });
});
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
// Returns metadata + body. Authentication / account-recovery messages are still filtered out.
app.get('/api/gmail/messages', async (req, res) => {
  const auth = await getAuthedClient(req);
  if (!auth) return res.status(401).json({ error: 'Gmail is not connected. Visit /auth/google first.' });
  try {
    const gmail = google.gmail({ version: 'v1', auth });
    const listed = await gmail.users.messages.list({ userId: 'me', maxResults: 5 });
    const ids = (listed.data.messages || []).map((m) => m.id).filter(Boolean);
    const messages = await Promise.all(ids.map(async (id) => {
      const result = await gmail.users.messages.get({
        userId: 'me',
        id,
        format: 'full'
      });
      const headers = result.data.payload?.headers || [];
      const from = safeHeader(headers, 'From');
      const subject = safeHeader(headers, 'Subject');
      // Never return authentication / account-recovery messages to the dashboard.
      if (isAuthenticationEmail(from, subject)) return null;
      const { text, html } = extractBody(result.data.payload);
      return {
        id: result.data.id,
        threadId: result.data.threadId,
        from,
        subject: subject || '(no subject)',
        date: safeHeader(headers, 'Date'),
        unread: (result.data.labelIds || []).includes('UNREAD'),
        snippet: result.data.snippet,
        bodyText: text || htmlToText(html),
        bodyHtml: html
      };
    }));
    res.set('Cache-Control', 'no-store');
    res.json({ messages: messages.filter(Boolean) });
  } catch (err) {
    console.error('Gmail API error:', err.message);
    res.status(502).json({ error: 'Could not retrieve Gmail messages.' });
  }
});

app.post('/auth/logout', async (req, res) => {
  try {
    const tokens = req.session.tokens;
    if (tokens?.refresh_token || tokens?.access_token) {
      await oauth2Client.revokeToken(tokens.refresh_token || tokens.access_token);
    }
  } catch (err) {
    console.warn('Token revocation warning:', err.message);
  }
  req.session.destroy(() => res.clearCookie('mailpulse.sid').json({ ok: true }));
});

function cryptoRandomState() {
  return crypto.randomBytes(24).toString('hex');
}
registerPublicInbox(app);
app.listen(PORT, () => console.log(`MailPulse API listening on http://localhost:${PORT}`));
