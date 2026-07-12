"""
Session Management & Hijacking Prevention System
================================================
Thesis Demonstration System
"""

from flask import Flask, request, session, redirect, url_for, render_template, jsonify, make_response
import secrets
import hashlib
import time
import json
import os
import logging
from datetime import datetime
from functools import wraps

# ─── Setup ────────────────────────────────────────────────────────────────────

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

logging.basicConfig(
    filename='logs/session_events.log',
    level=logging.INFO,
    format='%(asctime)s | %(levelname)s | %(message)s'
)
logger = logging.getLogger(__name__)

# ─── In-Memory Stores ─────────────────────────────────────────────────────────

# Active sessions: { session_token: { user, ip, ua, created, last_active, csrf } }
SESSIONS = {}

# Security event log (shown on dashboard)
SECURITY_EVENTS = []

# Demo users, each with server-side profile data
USERS = {
    "alice": {
        "password": "password123",
        "role": "admin",
        "profile": {
            "full_name":  "Alice Morgan",
            "email":      "alice.morgan@example.com",
            "phone":      "+1 (415) 555-0142",
            "department": "Security Engineering",
            "note":       "Holds the master key for the staging vault. Do not share.",
        },
    },
    "bob": {
        "password": "pass456",
        "role": "user",
        "profile": {
            "full_name":  "Bob Nguyen",
            "email":      "bob.nguyen@example.com",
            "phone":      "+1 (206) 555-0177",
            "department": "Platform Operations",
            "note":       "On-call rotation lead for Q3. Pager PIN kept offline.",
        },
    },
    "carol": {
        "password": "carol789",
        "role": "user",
        "profile": {
            "full_name":  "Carol Reyes",
            "email":      "carol.reyes@example.com",
            "phone":      "+1 (312) 555-0198",
            "department": "Data Analytics",
            "note":       "Personal research notes on churn modelling — confidential.",
        },
    },
}

# Profile-access token delegation.
# Every issued token is kept here keyed by its own value so that revoked or
# rotated tokens can still be recognised and rejected with a clear reason.
#   { token: { owner, created, expires, status } }   status: active|rotated|revoked
PROFILE_TOKENS = {}
# Convenience map from an owner to their current active token (or None).
OWNER_ACTIVE_TOKEN = {}

# How long a freshly issued profile-access token stays valid.
PROFILE_TOKEN_TTL = 3600  # seconds

# ─── Helpers ──────────────────────────────────────────────────────────────────

def get_client_ip():
    return request.headers.get('X-Forwarded-For', request.remote_addr)

def get_user_agent():
    return request.headers.get('User-Agent', 'unknown')

def fingerprint(ip, ua):
    """Simple browser/network fingerprint."""
    raw = f"{ip}|{ua}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]

def log_event(level, event_type, message, session_id=None, user=None):
    entry = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "level": level,          # INFO / WARNING / DANGER
        "type": event_type,
        "message": message,
        "session_id": session_id[:8] + "…" if session_id else "—",
        "user": user or "—",
        "ip": get_client_ip(),
    }
    SECURITY_EVENTS.insert(0, entry)
    if len(SECURITY_EVENTS) > 100:
        SECURITY_EVENTS.pop()
    logger.info(json.dumps(entry))

def create_session(username):
    """Create a new secure session token."""
    token = secrets.token_urlsafe(32)
    csrf  = secrets.token_urlsafe(16)
    SESSIONS[token] = {
        "user":        username,
        "ip":          get_client_ip(),
        "ua":          get_user_agent(),
        "fp":          fingerprint(get_client_ip(), get_user_agent()),
        "created":     time.time(),
        "last_active": time.time(),
        "csrf":        csrf,
        "rotations":   0,
    }
    log_event("INFO", "SESSION_CREATED", f"New session for {username}", token, username)
    return token, csrf

def rotate_token(old_token):
    """Rotate session token (prevents fixation & replay)."""
    if old_token not in SESSIONS:
        return None, None
    data = SESSIONS.pop(old_token)
    new_token = secrets.token_urlsafe(32)
    data["last_active"] = time.time()
    data["rotations"]  += 1
    data["csrf"]        = secrets.token_urlsafe(16)
    SESSIONS[new_token] = data
    log_event("INFO", "TOKEN_ROTATED",
              f"Token rotated for {data['user']} (rotation #{data['rotations']})",
              new_token, data["user"])
    return new_token, data["csrf"]

def validate_session(token):
    """
    Full session validation:
    1. Token exists
    2. Not expired (30 min idle)
    3. IP matches (binding)
    4. User-Agent matches
    """
    if not token or token not in SESSIONS:
        return False, "SESSION_NOT_FOUND"

    s = SESSIONS[token]
    now = time.time()

    # Expiry check (30 minutes idle)
    if now - s["last_active"] > 1800:
        SESSIONS.pop(token, None)
        log_event("WARNING", "SESSION_EXPIRED", f"Session expired for {s['user']}", token, s['user'])
        return False, "SESSION_EXPIRED"

    # IP binding
    current_ip = get_client_ip()
    if current_ip != s["ip"]:
        log_event("DANGER", "IP_MISMATCH",
                  f"IP changed: {s['ip']} → {current_ip} for user {s['user']}",
                  token, s['user'])
        SESSIONS.pop(token, None)
        return False, "IP_MISMATCH"

    # User-Agent check
    current_ua = get_user_agent()
    if current_ua != s["ua"]:
        log_event("DANGER", "UA_MISMATCH",
                  f"UA changed for {s['user']}",
                  token, s['user'])
        SESSIONS.pop(token, None)
        return False, "UA_MISMATCH"

    s["last_active"] = now
    return True, "OK"

def require_login(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get("session_token")
        valid, reason = validate_session(token)
        if not valid:
            return redirect(url_for('login', error=reason))
        return f(*args, **kwargs)
    return decorated

def require_csrf(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get("session_token")
        if token not in SESSIONS:
            return jsonify({"error": "invalid session"}), 403
        expected = SESSIONS[token]["csrf"]
        provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
        if provided != expected:
            log_event("DANGER", "CSRF_BLOCKED",
                      f"CSRF token mismatch for {SESSIONS[token]['user']}",
                      token, SESSIONS[token]['user'])
            return jsonify({"error": "CSRF validation failed"}), 403
        return f(*args, **kwargs)
    return decorated

# ─── Profile-Access Token Delegation ──────────────────────────────────────────

def _retire_active_token(owner, new_status):
    """Mark the owner's current active token as rotated/revoked."""
    current = OWNER_ACTIVE_TOKEN.get(owner)
    if current and current in PROFILE_TOKENS:
        PROFILE_TOKENS[current]["status"] = new_status
    OWNER_ACTIVE_TOKEN[owner] = None

def issue_profile_token(owner):
    """Create a brand-new active profile-access token for the owner."""
    token = secrets.token_urlsafe(24)
    now = time.time()
    PROFILE_TOKENS[token] = {
        "owner":   owner,
        "created": now,
        "expires": now + PROFILE_TOKEN_TTL,
        "status":  "active",
    }
    OWNER_ACTIVE_TOKEN[owner] = token
    return token

def owner_token_status(owner):
    """Return a UI-friendly view of the owner's current token, if any."""
    token = OWNER_ACTIVE_TOKEN.get(owner)
    if not token or token not in PROFILE_TOKENS:
        return {"has_token": False}
    rec = PROFILE_TOKENS[token]
    return {
        "has_token": True,
        "token":     token,
        "created":   datetime.fromtimestamp(rec["created"]).strftime("%H:%M:%S"),
        "expires":   datetime.fromtimestamp(rec["expires"]).strftime("%H:%M:%S"),
    }

# Human-readable reason for each denial code.
DENY_REASONS = {
    "TOKEN_UNKNOWN": "Token not recognised — wrong or random value.",
    "TOKEN_REVOKED": "This access token was revoked by its owner.",
    "TOKEN_ROTATED": "This access token was rotated. The old value no longer works.",
    "TOKEN_EXPIRED": "This access token has expired.",
}

def evaluate_profile_token(token):
    """
    Validate a pasted profile-access token.
    Returns (allowed: bool, owner_or_None, reason_code).
    """
    if not token or token not in PROFILE_TOKENS:
        return False, None, "TOKEN_UNKNOWN"
    rec = PROFILE_TOKENS[token]
    if rec["status"] == "revoked":
        return False, rec["owner"], "TOKEN_REVOKED"
    if rec["status"] == "rotated":
        return False, rec["owner"], "TOKEN_ROTATED"
    if time.time() > rec["expires"]:
        rec["status"] = "revoked"
        OWNER_ACTIVE_TOKEN[rec["owner"]] = None
        return False, rec["owner"], "TOKEN_EXPIRED"
    return True, rec["owner"], "OK"

# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    token = request.cookies.get("session_token")
    valid, _ = validate_session(token)
    if valid:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = request.args.get('error', '')
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        user = USERS.get(username)
        if user and user['password'] == password:
            token, csrf = create_session(username)
            resp = make_response(redirect(url_for('dashboard')))
            resp.set_cookie('session_token', token,
                            httponly=True, samesite='Lax', max_age=1800)
            resp.set_cookie('csrf_token', csrf,
                            httponly=False, samesite='Lax', max_age=1800)
            return resp
        else:
            log_event("WARNING", "LOGIN_FAILED",
                      f"Failed login attempt for username: {username}")
            error = "Invalid credentials"

    return render_template('login.html', error=error)

@app.route('/dashboard')
@require_login
def dashboard():
    token = request.cookies.get("session_token")
    s = SESSIONS[token]
    return render_template('dashboard.html',
                           user=s['user'],
                           session_data=s,
                           session_id=token[:8] + "…",
                           events=SECURITY_EVENTS[:20])

@app.route('/logout')
def logout():
    token = request.cookies.get("session_token")
    if token and token in SESSIONS:
        user = SESSIONS[token]['user']
        log_event("INFO", "LOGOUT", f"{user} logged out", token, user)
        SESSIONS.pop(token, None)
    resp = make_response(redirect(url_for('login')))
    resp.delete_cookie('session_token')
    resp.delete_cookie('csrf_token')
    return resp

@app.route('/api/rotate-token', methods=['POST'])
@require_login
@require_csrf
def api_rotate_token():
    old_token = request.cookies.get("session_token")
    new_token, new_csrf = rotate_token(old_token)
    if not new_token:
        return jsonify({"error": "rotation failed"}), 400
    resp = make_response(jsonify({"status": "rotated", "new_session_id": new_token[:8] + "…"}))
    resp.set_cookie('session_token', new_token,
                    httponly=True, samesite='Lax', max_age=1800)
    resp.set_cookie('csrf_token', new_csrf,
                    httponly=False, samesite='Lax', max_age=1800)
    return resp

@app.route('/api/simulate-attack', methods=['POST'])
@require_login
@require_csrf
def simulate_attack():
    """Simulate various hijacking attacks for demonstration."""
    attack_type = request.json.get('type', '')
    token = request.cookies.get("session_token")
    user = SESSIONS[token]['user']

    if attack_type == 'ip_change':
        log_event("DANGER", "SIMULATED_ATTACK",
                  f"[DEMO] IP change attack simulated — would be BLOCKED by IP binding",
                  token, user)
        return jsonify({
            "result": "BLOCKED",
            "message": "IP binding would reject this request. Session would be invalidated.",
            "defense": "IP Binding Active"
        })

    elif attack_type == 'token_replay':
        log_event("DANGER", "SIMULATED_ATTACK",
                  f"[DEMO] Token replay attack simulated — old token would be INVALID",
                  token, user)
        return jsonify({
            "result": "BLOCKED",
            "message": "Token was already rotated. Replay of old token returns 401.",
            "defense": "Token Rotation Active"
        })

    elif attack_type == 'csrf':
        log_event("DANGER", "SIMULATED_ATTACK",
                  f"[DEMO] CSRF attack simulated — missing/wrong token = BLOCKED",
                  token, user)
        return jsonify({
            "result": "BLOCKED",
            "message": "No valid CSRF token provided. Request rejected.",
            "defense": "CSRF Protection Active"
        })

    elif attack_type == 'session_fixation':
        log_event("DANGER", "SIMULATED_ATTACK",
                  f"[DEMO] Session fixation — new token issued on login, old one invalid",
                  token, user)
        return jsonify({
            "result": "BLOCKED",
            "message": "Session fixation prevented: new token is always generated on login.",
            "defense": "Session Regeneration on Login"
        })

    return jsonify({"error": "unknown attack type"}), 400

@app.route('/api/sessions')
@require_login
def api_sessions():
    token = request.cookies.get("session_token")
    user = SESSIONS[token]['user']
    if USERS[user]['role'] != 'admin':
        return jsonify({"error": "admin only"}), 403
    safe = {}
    for t, s in SESSIONS.items():
        safe[t[:8] + "…"] = {
            "user": s['user'],
            "ip": s['ip'],
            "created": datetime.fromtimestamp(s['created']).strftime("%H:%M:%S"),
            "last_active": datetime.fromtimestamp(s['last_active']).strftime("%H:%M:%S"),
            "rotations": s['rotations'],
        }
    return jsonify(safe)

@app.route('/api/profile-token', methods=['GET'])
@require_login
def api_profile_token_status():
    token = request.cookies.get("session_token")
    owner = SESSIONS[token]['user']
    return jsonify(owner_token_status(owner))

@app.route('/api/profile-token/create', methods=['POST'])
@require_login
@require_csrf
def api_profile_token_create():
    token = request.cookies.get("session_token")
    owner = SESSIONS[token]['user']
    # Creating while one already exists rotates it, so nothing is left dangling.
    if OWNER_ACTIVE_TOKEN.get(owner):
        _retire_active_token(owner, "rotated")
    new_token = issue_profile_token(owner)
    log_event("INFO", "ACCESS_TOKEN_CREATED",
              f"{owner} issued a profile-access token", token, owner)
    return jsonify({"status": "created", **owner_token_status(owner)})

@app.route('/api/profile-token/rotate', methods=['POST'])
@require_login
@require_csrf
def api_profile_token_rotate():
    token = request.cookies.get("session_token")
    owner = SESSIONS[token]['user']
    if not OWNER_ACTIVE_TOKEN.get(owner):
        return jsonify({"error": "no active token to rotate"}), 400
    _retire_active_token(owner, "rotated")
    issue_profile_token(owner)
    log_event("WARNING", "ACCESS_TOKEN_ROTATED",
              f"{owner} rotated their profile-access token — previous value is now invalid",
              token, owner)
    return jsonify({"status": "rotated", **owner_token_status(owner)})

@app.route('/api/profile-token/revoke', methods=['POST'])
@require_login
@require_csrf
def api_profile_token_revoke():
    token = request.cookies.get("session_token")
    owner = SESSIONS[token]['user']
    if not OWNER_ACTIVE_TOKEN.get(owner):
        return jsonify({"error": "no active token to revoke"}), 400
    _retire_active_token(owner, "revoked")
    log_event("WARNING", "ACCESS_TOKEN_REVOKED",
              f"{owner} revoked their profile-access token — all shared copies are now invalid",
              token, owner)
    return jsonify({"status": "revoked", "has_token": False})

@app.route('/api/profile-token/access', methods=['POST'])
@require_login
@require_csrf
def api_profile_token_access():
    session_token = request.cookies.get("session_token")
    requester = SESSIONS[session_token]['user']
    access_token = (request.json or {}).get('token', '').strip()

    allowed, owner, reason = evaluate_profile_token(access_token)

    if allowed:
        log_event("INFO", "PROFILE_ACCESS_GRANTED",
                  f"{requester} accessed {owner}'s profile with a valid access token",
                  session_token, requester)
        return jsonify({
            "result":  "ALLOW",
            "owner":   owner,
            "profile": USERS[owner]["profile"],
        })

    # Denials: unknown/random tokens are the most suspicious.
    level = "DANGER" if reason == "TOKEN_UNKNOWN" else "WARNING"
    owner_label = owner or "unknown owner"
    log_event(level, "PROFILE_ACCESS_DENIED",
              f"{requester} was denied access to {owner_label}'s profile "
              f"({reason}: {DENY_REASONS.get(reason, reason)})",
              session_token, requester)
    return jsonify({
        "result": "DENY",
        "owner":  owner,
        "reason": reason,
        "detail": DENY_REASONS.get(reason, "Access denied."),
    }), 403

@app.route('/api/events')
@require_login
def api_events():
    return jsonify(SECURITY_EVENTS[:50])

# ─── Run ──────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    os.makedirs('logs', exist_ok=True)
    print("\n" + "="*55)
    print("  Session Management & Hijacking Prevention System")
    print("="*55)
    print("  URL  : http://127.0.0.1:5000")
    print("  Users: alice / password123  (admin)")
    print("         bob   / pass456      (user)")
    print("         carol / carol789     (user)")
    print("="*55 + "\n")
    app.run(debug=True, host='0.0.0.0', port=5000)
