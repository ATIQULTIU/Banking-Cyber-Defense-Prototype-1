# SecureBank – 2027
**Intelligent Defense. Trusted Banking.** Banking Cybersecurity & Threat Detection, v2.0.
An independent prototype, not an official bank or financial institution.

## Features
Security score and risk scoring, simulated threat map and event feed, fraud signal chart, incident workflow (open, investigating, resolved), failed-login detection, IP range classification, session monitoring, audit log, server health.

## Stack and architecture
HTML/CSS/vanilla JS (`public/`) served by Express (`server.js`), SQLite for users, events, audit and sessions (`data/`).

## Setup (Node 20+)
    npm install
    cp .env.example .env    # set SESSION_SECRET and ADMIN_PASSWORD
    npm start               # frontend and backend: http://localhost:3000
The admin account is created on first run; later password changes in `.env` do not update it.

## Environment
`PORT`, `NODE_ENV`, `SESSION_SECRET` (32+ chars), `ADMIN_USERNAME`, `ADMIN_PASSWORD` (14+), `COOKIE_SECURE` (true behind HTTPS).

## API
| Method | Path | Auth |
|---|---|---|
| GET | /api/health, /api/session | No |
| POST | /api/login | No (8 per 15 min) |
| POST | /api/logout, /api/events/simulate | Yes |
| GET | /api/overview | Yes |
| PATCH | /api/events/:id/investigate, /api/events/:id/resolve | Yes |

## Screenshots
See `screenshots/`.

## Security
bcrypt hashing, HttpOnly SameSite cookies, CSP via Helmet, origin check, rate limits, parameterised SQL, output escaping.

## Limitations
Simulated threats; no real geolocation or threat-intelligence feed; single admin; no MFA; behind a proxy, configure `trust proxy`.

## Future
MFA, roles, real reputation feed, automated tests, HTTPS deployment.

## Developer
MD. Atiqul Islam (Atik), atik.cmttiu1001@gmail.com, https://github.com/ATIQULTIU
