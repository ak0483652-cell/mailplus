# MailPulse Gmail OAuth + Dashboard

A local Node.js/Express app with Google OAuth 2.0 and a responsive Gmail metadata dashboard.

## Features
- Google OAuth 2.0 connection using Gmail metadata scope
- Shows sender, subject, date, and unread status for recent messages
- Refresh button and automatic refresh every 30 seconds while connected
- Does not fetch message bodies or snippets
- Filters common authentication, verification, password-reset, and account-recovery messages from the dashboard
- Disconnect action revokes the stored Google token where possible

## Requirements
- Node.js 20 or newer
- A Google Cloud project with Gmail API enabled
- OAuth 2.0 Web application credentials

## Setup
1. Extract the ZIP.
2. In this project folder, copy `.env.example` to `.env`.
3. Fill in `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and a long random `SESSION_SECRET`.
4. In Google Cloud OAuth client settings, add this Authorized redirect URI:
   `http://localhost:3000/auth/google/callback`
5. In Google Auth Platform > Audience, add your Gmail address as a test user while the app is in Testing.
6. Open a terminal in this folder and run:

   ```bash
   npm install
   npm run dev
   ```

7. Open `http://localhost:3000` and click **Connect Gmail**.

## Notes
- The dashboard uses the Gmail `gmail.metadata` scope and requests message metadata only. It never requests or displays message bodies or snippets.
- Authentication and account-recovery messages are excluded from the displayed list as an additional safeguard. This filtering is a convenience, not a substitute for protecting your Google account.
- This starter uses the default in-memory Express session store, suitable only for local development. Before public deployment, configure a persistent, secure session store and HTTPS, and review Google OAuth publishing/verification requirements.
- Keep `.env` private. Never commit OAuth client secrets to GitHub or share them in screenshots.
