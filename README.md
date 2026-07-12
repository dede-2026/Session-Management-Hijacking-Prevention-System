# 🔐 Session Management & Hijacking Prevention System

> **Thesis Demonstration System** — A working implementation of session security best practices, attack simulation, and real-time event logging.

---

## What This Does

This system demonstrates **how web sessions should be secured** and **how common hijacking attacks are prevented**. It includes:

| Feature | Description |
|---|---|
| **Secure Session Creation** | Cryptographically random tokens, bound to client IP and User-Agent |
| **Token Rotation** | Each sensitive action can rotate the token, preventing replay attacks |
| **CSRF Protection** | Per-session CSRF tokens validated on every state-changing request |
| **IP Binding** | Sessions are locked to the IP address that created them |
| **Browser Fingerprinting** | User-Agent changes invalidate the session immediately |
| **Idle Timeout** | Sessions expire after 30 minutes of inactivity |
| **Session Fixation Prevention** | A new token is always issued at login |
| **Profile-Access Token Delegation** | A user can issue a token that grants read access to their own profile and share it with another user; rotating or revoking it instantly cuts off every shared copy, enforced server-side |
| **Attack Simulator** | Live demo of 4 attack types and how each is blocked |
| **Security Event Log** | Real-time log of all session events, warnings, and detected attacks |
| **Active Sessions Dashboard** | Admin view of all live sessions |

---

## Quick Start

### Windows
Double-click `run_windows.bat`  
or in a terminal:
```
run_windows.bat
```

### macOS / Linux
```bash
chmod +x run.sh
./run.sh
```

Then open: **http://127.0.0.1:5000**

---

## Login Credentials

| Username | Password | Role |
|---|---|---|
| `alice` | `password123` | admin |
| `bob` | `pass456` | user |
| `carol` | `carol789` | user |

---

## Project Structure

```
session_mgmt/
├── app.py                  # Core application (Flask)
├── requirements.txt        # Python dependencies (Flask only)
├── run.sh                  # Run script for macOS/Linux
├── run_windows.bat         # Run script for Windows
├── templates/
│   ├── login.html          # Login page
│   └── dashboard.html      # Main dashboard
└── logs/
    └── session_events.log  # Auto-created on first run
```

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/login` | Authenticate and create session |
| GET | `/logout` | Destroy session |
| GET | `/dashboard` | Main UI (requires auth) |
| POST | `/api/rotate-token` | Rotate session token |
| POST | `/api/simulate-attack` | Trigger attack simulation |
| GET | `/api/sessions` | List active sessions (admin) |
| GET | `/api/events` | Security event log (JSON) |

---

## Security Mechanisms Explained

### 1. IP Binding
Every session stores the client's IP address. On each request, the current IP is compared. If it changes, the session is immediately destroyed and the event logged as a `DANGER` level `IP_MISMATCH`.

### 2. Token Rotation
After login or on demand, the old token is deleted and a new cryptographically random one is issued. Any replay of the old token will return a 401.

### 3. CSRF Protection
A separate CSRF token is stored in the session (not HttpOnly, so JavaScript can read it). Every POST request must include this token either in `X-CSRF-Token` header or `csrf_token` form field.

### 4. Session Fixation Prevention
A brand-new token is always generated on successful login. If an attacker planted a known session ID before login, it becomes useless once the user authenticates.

### 5. Idle Timeout
`last_active` is updated on every valid request. If more than 1800 seconds (30 min) pass without activity, the session is invalidated.

---

## Requirements

- Python 3.7 or later
- Flask (installed automatically by the run scripts)
- Any modern browser

---

## For Your Thesis

This system is intentionally straightforward so it can be extended or analysed. Key academic references for the techniques used:

- OWASP Session Management Cheat Sheet
- RFC 6265 — HTTP State Management Mechanism (Cookies)
- OWASP CSRF Prevention Cheat Sheet
- CWE-384: Session Fixation
- CWE-613: Insufficient Session Expiration
