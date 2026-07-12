# 📖 Installation & Operation Guide

Full guide for running the Session Management & Hijacking Prevention System on Windows, macOS, and Linux.

---

## Table of Contents

1. [Requirements](#requirements)
2. [Windows](#windows)
3. [macOS](#macos)
4. [Linux (Ubuntu/Debian)](#linux-ubuntudebian)
5. [Linux (Fedora/RHEL)](#linux-fedorarhel)
6. [Using the System](#using-the-system)
7. [Understanding the Dashboard](#understanding-the-dashboard)
8. [Troubleshooting](#troubleshooting)

---

## Requirements

All you need is **Python 3.7+**. Flask (the only dependency) is installed automatically by the run scripts.

---

## Windows

### Step 1 — Install Python

1. Go to https://python.org/downloads
2. Download the latest Python 3.x installer
3. Run it. **Important:** check "Add Python to PATH" on the first screen
4. Click Install Now

Verify:
```cmd
python --version
```
Should print something like `Python 3.11.x`

### Step 2 — Run the System

1. Unzip the downloaded file to a folder (e.g. `C:\session_mgmt`)
2. Double-click **`run_windows.bat`**

Or open Command Prompt in the folder and run:
```cmd
run_windows.bat
```

### Step 3 — Open the Browser

Go to: http://127.0.0.1:5000

### Stopping the Server

Press `Ctrl+C` in the terminal window, then close it.

---

## macOS

### Step 1 — Install Python

**Option A — Homebrew (recommended):**
```bash
# Install Homebrew if you don't have it
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Install Python
brew install python
```

**Option B — Python.org installer:**  
Download from https://python.org/downloads/macos and run the .pkg file.

Verify:
```bash
python3 --version
```

### Step 2 — Run the System

Open Terminal, navigate to the unzipped folder:
```bash
cd ~/Downloads/session_mgmt   # or wherever you unzipped it
chmod +x run.sh
./run.sh
```

### Step 3 — Open the Browser

Go to: http://127.0.0.1:5000

### Stopping the Server

Press `Ctrl+C` in the terminal.

---

## Linux (Ubuntu/Debian)

### Step 1 — Install Python

```bash
sudo apt update
sudo apt install python3 python3-pip -y
```

Verify:
```bash
python3 --version
```

### Step 2 — Run the System

```bash
cd /path/to/session_mgmt
chmod +x run.sh
./run.sh
```

### Step 3 — Open the Browser

Go to: http://127.0.0.1:5000

### Optional: Run as a systemd service (for persistent demo)

Create `/etc/systemd/system/session-demo.service`:
```ini
[Unit]
Description=Session Security Demo

[Service]
WorkingDirectory=/path/to/session_mgmt
ExecStart=/usr/bin/python3 app.py
Restart=always

[Install]
WantedBy=multi-user.target
```

Then:
```bash
sudo systemctl daemon-reload
sudo systemctl start session-demo
sudo systemctl enable session-demo
```

---

## Linux (Fedora/RHEL)

### Step 1 — Install Python

```bash
sudo dnf install python3 python3-pip -y
```

### Step 2 — Run the System

```bash
cd /path/to/session_mgmt
chmod +x run.sh
./run.sh
```

---

## Manual Setup (Any OS)

If the run scripts don't work for any reason, do it manually:

```bash
# 1. Install Flask
pip install flask          # Windows
pip3 install flask         # macOS/Linux

# 2. Create logs folder
mkdir logs                 # macOS/Linux
mkdir logs                 # Windows CMD

# 3. Run
python app.py              # Windows
python3 app.py             # macOS/Linux
```

---

## Using the System

### Logging In

Open http://127.0.0.1:5000 in your browser.

Use one of the demo accounts:
- `alice` / `password123` → admin (can see all active sessions)
- `bob` / `pass456` → regular user
- `carol` / `carol789` → regular user

### The Dashboard

After login you will see 4 panels:

**Current Session** — Shows your live session details: ID prefix, bound IP, browser fingerprint, number of token rotations so far.

**Active Protections** — Checklist of all security mechanisms currently active.

**Attack Simulator** — Click any of the 4 attack buttons to simulate that attack type. The system will log the event and show you whether it was blocked and which defense stopped it.

**Active Sessions** — (Admin only) Shows all currently logged-in users with their IPs, creation times, and rotation counts.

**Security Event Log** — Scrolling table of all security events. Updates every 5 seconds. Colour-coded: green = INFO, yellow = WARNING, red = DANGER.

### Simulating Attacks

| Button | What it simulates | Defense that blocks it |
|---|---|---|
| IP Hijack | Stolen cookie used from a different IP address | IP Binding |
| Token Replay | Old session token used after rotation | Token Rotation |
| CSRF Attack | Cross-site request without CSRF token | CSRF Token Validation |
| Session Fixation | Attacker pre-sets a session ID before victim logs in | Session Regeneration on Login |

### Token Rotation

Click **Rotate Token Now** on the dashboard. This:
1. Deletes the current session token
2. Issues a new random token
3. Updates your cookies silently
4. Logs the rotation event

Your session continues uninterrupted; the old token is now invalid.

### Logout

Click **Logout** in the top-right. This destroys the server-side session and clears your cookies. Attempting to use the old token after logout returns a redirect to the login page.

---

## Log File

All events are written to `logs/session_events.log` in JSON-per-line format. You can analyse this file to review session lifecycle, detected attacks, and login history.

Example log entry:
```json
{"time": "2024-03-15 14:23:01", "level": "DANGER", "type": "IP_MISMATCH", "message": "IP changed: 127.0.0.1 → 10.0.0.5 for user alice", "session_id": "abc123…", "user": "alice", "ip": "10.0.0.5"}
```

---

## Troubleshooting

**`python: command not found` on macOS/Linux**  
→ Use `python3` instead. The run.sh script tries both automatically.

**Port 5000 already in use**  
→ Change the port in `app.py` at the bottom: `app.run(port=5001)` and restart.

**`ModuleNotFoundError: No module named 'flask'`**  
→ Run: `pip install flask` or `pip3 install flask`

**Permission denied on run.sh (Linux/macOS)**  
→ Run: `chmod +x run.sh` first

**Browser shows "Connection refused"**  
→ Make sure the server is still running in the terminal. Check for any error messages.

**Cookies not working**  
→ Use `127.0.0.1` not `localhost` in the browser URL. Some browsers treat them differently.

---

## Accessing from Another Device (LAN Demo)

To let another device on the same network connect (e.g. to show session invalidation when IPs differ):

The server already binds to `0.0.0.0`. Find your machine's local IP:
- Windows: `ipconfig` → look for IPv4 Address
- macOS/Linux: `ifconfig` or `ip a`

Then connect from the other device at `http://<your-ip>:5000`

> **Note:** Connecting from a different IP will trigger IP_MISMATCH if you use a session started from a different device — this is intentional and demonstrates the IP binding defence.
