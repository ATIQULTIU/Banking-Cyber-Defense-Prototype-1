<div align="center">

# 🛡️ SecureBank – 2027

### Intelligent Defense. Trusted Banking.

**Advanced Banking Cyber Defense & Threat Intelligence Platform**

![Version](https://img.shields.io/badge/version-2.0-00bcd4?style=for-the-badge)
![Node.js](https://img.shields.io/badge/Node.js-20+-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-4-000000?style=for-the-badge&logo=express)
![SQLite](https://img.shields.io/badge/SQLite-database-003B57?style=for-the-badge&logo=sqlite)
![Mode](https://img.shields.io/badge/mode-simulation-ff9f43?style=for-the-badge)

[Quick Start](#-quick-start) • [Features](#-the-defense-arsenal) • [API](#-api-reference) • [Developer](#-meet-the-developer)

</div>

---

> ⚠️ **Disclaimer:** SecureBank is an independent prototype, not an official bank or financial institution. It connects to no banking system.

## 🌌 The Mission

It's 2:00 AM. Someone keeps guessing a password. **Would you notice?**

SecureBank – 2027 is a miniature **Security Operations Center (SOC)** that shows how defenders **detect**, **investigate** and **resolve** security events.

🧪 Threat events are **simulated**.
📡 Sign-ins, sessions and server health are **real** for your local server.

## ⚔️ The Defense Arsenal

| | Module | What it does |
|:---:|---|---|
| 🎯 | **Security Score** | Shows protection status at a glance |
| ⚖️ | **Risk Engine** | Weighs unresolved events by severity |
| 🕵️ | **Fraud Analytics** | Groups fraud-related signals by category |
| 🗺️ | **Threat Map** | Interactive grid with illustrative positions |
| 📡 | **Live Feed** | Lists the latest events and simulates new ones |
| 🚨 | **Alerts** | Surfaces critical and high severity events |
| 🧯 | **Incident Desk** | Tracks events from open to resolved |
| 🌐 | **IP Monitor** | Counts events and classifies IP ranges |
| 🔐 | **Login Watch** | Flags 3 failures from one IP in 15 minutes |
| 📜 | **Audit Trail** | Records sign-ins and admin actions |
| 💓 | **System Health** | Reports database, uptime, memory and Node.js |

## 🔄 Life of a Threat

```mermaid
flowchart LR
    A[⚡ Event detected] --> B[🔴 Open]
    B --> C[🟡 Investigating]
    C --> D[🟢 Resolved]
    B --> D
```

## 🏗️ Under the Hood

```mermaid
flowchart TD
    UI[🖥️ Dashboard<br/>HTML, CSS, JavaScript] -->|REST API| S[⚙️ Express server]
    S --> G[🛡️ Helmet, rate limits, auth]
    G --> DB[(🗄️ SQLite)]
```

## 🚀 Quick Start

```bash
# 1. Enter the project
cd SecureBank_2027

# 2. Install dependencies
npm install

# 3. Create your config (Windows: copy .env.example .env)
cp .env.example .env

# 4. Launch
npm start
```

Before launching, set these in `.env`:

| Variable | Requirement |
|---|---|
| `SESSION_SECRET` | 32+ random characters |
| `ADMIN_PASSWORD` | 14+ characters |
| `ADMIN_USERNAME` | Defaults to `admin` |
| `PORT` | Defaults to `3000` |
| `COOKIE_SECURE` | `true` when using HTTPS |

🎉 Open **http://localhost:3000** and sign in.

## 🎮 Try This Demo

1. ❌ Enter a wrong password **three times**.
2. ✅ Sign in with the correct one.
3. 🚨 Find your **Suspicious login** alert.
4. 🔍 Click **Investigate**.
5. 🏁 Click **Resolve** and watch the incident close.

## 📸 Screenshots

| 💻 Desktop | 📱 Mobile |
|:---:|:---:|
| <img src="screenshots/desktop.png" width="600" alt="Desktop dashboard"> | <img src="screenshots/mobile.png" width="200" alt="Mobile dashboard"> |

## 🔌 API Reference

<details>
<summary><b>Click to view all endpoints</b></summary>

| Method | Endpoint | Auth | Purpose |
|---|---|:---:|---|
| GET | `/api/health` | No | Server status |
| GET | `/api/session` | No | Sign-in state |
| POST | `/api/login` | No | Sign in |
| POST | `/api/logout` | Yes | Sign out |
| GET | `/api/overview` | Yes | Dashboard data |
| POST | `/api/events/simulate` | Yes | Create a demo event |
| PATCH | `/api/events/:id/investigate` | Yes | Start investigation |
| PATCH | `/api/events/:id/resolve` | Yes | Resolve event |

</details>

## 🧮 The Risk Formula

```text
Risk  = min(100, Critical×25 + High×12 + Medium×5 + Low×1)
Score = 100 − Risk
```

🟢 **0–29** Stable  🟡 **30–59** Elevated  🔴 **60–100** Action needed

## 🔒 Security Built In

✔️ bcrypt password hashing
✔️ `HttpOnly`, `SameSite=Strict` session cookies
✔️ Content Security Policy via Helmet
✔️ Rate limiting and origin checks
✔️ Parameterised SQL and escaped output

## 🧭 Honest Limitations

- Threat data is simulated, with no live intelligence feed
- Map positions are not real geolocation
- One admin account, no MFA
- No automated test suite
- Not ready for production use

## 🔮 Roadmap

- [ ] Multi-factor authentication
- [ ] Role-based access control
- [ ] Geographic threat map
- [ ] Real threat intelligence feed
- [ ] WebSocket live updates
- [ ] Automated tests and CI/CD

## 👨‍💻 Meet the Developer

<div align="center">

### MD. Atiqul Islam (Atik)

[![GitHub](https://img.shields.io/badge/GitHub-ATIQULTIU-181717?style=for-the-badge&logo=github)](https://github.com/ATIQULTIU)
[![Email](https://img.shields.io/badge/Email-Contact_me-D14836?style=for-the-badge&logo=gmail&logoColor=white)](mailto:atik.cmttiu1001@gmail.com)

⭐ **If you like this project, give it a star!** ⭐

</div>
