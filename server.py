#!/usr/bin/env python3
"""Howza server: serves the web app and its account API.

Standard library only. Accounts, codes and sessions live in a SQLite file.

Email is sent over SMTP when SMTP_HOST is set (see README.md). Without it the
server runs in dev mode: codes are printed to this console and shown on the
confirmation screen instead of being emailed.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import sys
import threading
import time
from datetime import date
from email.message import EmailMessage
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("HOWZA_DB", ROOT / "howza.db"))
HOST = os.environ.get("HOWZA_HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8765"))
SECURE_COOKIE = os.environ.get("HOWZA_SECURE") == "1"

SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USER)
DEV = not SMTP_HOST

CODE_TTL = 15 * 60
SESSION_TTL = 30 * 86400
MAX_ATTEMPTS = 5
RESEND_GAP = 30
PBKDF2_ITERS = 240_000
COOKIE = "howza_session"
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/assets/logo-full.webp": ("assets/logo-full.webp", "image/webp"),
    "/assets/logo-icon.webp": ("assets/logo-icon.webp", "image/webp"),
}

lock = threading.Lock()
db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.row_factory = sqlite3.Row
db.executescript(
    """
    create table if not exists users(
      id integer primary key, email text unique not null, name text not null,
      pw text not null, verified integer not null default 0,
      state text not null default '{}', created text not null);
    create table if not exists codes(
      user_id integer primary key, hash text not null, expires integer not null,
      attempts integer not null default 0, sent integer not null);
    create table if not exists sessions(
      token text primary key, user_id integer not null, expires integer not null);
    """
)


def q(sql, *args, one=False):
    with lock:
        cur = db.execute(sql, args)
        db.commit()
        return cur.fetchone() if one else cur.fetchall()


def hash_pw(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, PBKDF2_ITERS)
    return f"pbkdf2${PBKDF2_ITERS}${salt.hex()}${dk.hex()}"


def check_pw(pw, stored):
    try:
        _, iters, salt, dk = stored.split("$")
        test = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(test.hex(), dk)
    except ValueError:
        return False


def code_hash(uid, code):
    return hashlib.sha256(f"{uid}:{code}".encode()).hexdigest()


def send_email(to, name, code):
    subject = f"Your Howza code: {code}"
    text = (
        f"Hi {name},\n\nWelcome to Howza! Enter this code to confirm your account:\n\n"
        f"    {code}\n\nIt expires in 15 minutes. If you didn't sign up, you can ignore this email.\n\n"
        "— The Howza team"
    )
    html = f"""<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;color:#0c2418">
<div style="background:#063d25;color:#fff;padding:24px;border-radius:16px 16px 0 0;font-size:24px;font-weight:800">Howza</div>
<div style="border:1px solid #d9e7dc;border-top:0;padding:24px;border-radius:0 0 16px 16px">
<p>Hi {name},</p><p>Welcome to Howza! Enter this code to confirm your account:</p>
<p style="font-size:34px;font-weight:800;letter-spacing:8px;background:#eef9e4;padding:16px;text-align:center;border-radius:12px">{code}</p>
<p style="color:#4a6455;font-size:14px">It expires in 15 minutes. If you didn't sign up, you can ignore this email.</p>
</div></div>"""
    if DEV:
        print(f"\n[dev mode] Confirmation code for {to}: {code}\n", file=sys.stderr, flush=True)
        return
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, SMTP_FROM, to
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    ctx = ssl.create_default_context()
    if SMTP_PORT == 465:
        smtp = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=ctx, timeout=20)
    else:
        smtp = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20)
        smtp.starttls(context=ctx)
    with smtp:
        if SMTP_USER:
            smtp.login(SMTP_USER, SMTP_PASS)
        smtp.send_message(msg)


def issue_code(user):
    """Create and send a new code. Returns (code or None, seconds to wait)."""
    now = int(time.time())
    row = q("select sent from codes where user_id=?", user["id"], one=True)
    if row and now - row["sent"] < RESEND_GAP:
        return None, RESEND_GAP - (now - row["sent"])
    code = f"{secrets.randbelow(10**6):06d}"
    q(
        "insert or replace into codes(user_id,hash,expires,attempts,sent) values(?,?,?,0,?)",
        user["id"], code_hash(user["id"], code), now + CODE_TTL, now,
    )
    send_email(user["email"], user["name"], code)
    return code, 0


def public(user):
    return {
        "user": {"name": user["name"], "email": user["email"], "since": user["created"]},
        "state": json.loads(user["state"] or "{}"),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "Howza"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.command, self.path))

    # ---- helpers ----
    def send(self, status, data=None, cookie=None):
        body = json.dumps(data or {}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def fail(self, status, error, **extra):
        self.send(status, {"error": error, **extra})

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 256_000:
            raise ValueError("too large")
        data = json.loads(self.rfile.read(n) or b"{}")
        if not isinstance(data, dict):
            raise ValueError("bad body")
        return data

    def session_user(self):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        tok = jar.get(COOKIE)
        if not tok:
            return None
        th = hashlib.sha256(tok.value.encode()).hexdigest()
        return q(
            "select u.* from sessions s join users u on u.id=s.user_id where s.token=? and s.expires>?",
            th, int(time.time()), one=True,
        )

    def start_session(self, user):
        tok = secrets.token_urlsafe(32)
        q(
            "insert into sessions(token,user_id,expires) values(?,?,?)",
            hashlib.sha256(tok.encode()).hexdigest(), user["id"], int(time.time()) + SESSION_TTL,
        )
        flags = "; Secure" if SECURE_COOKIE else ""
        return f"{COOKIE}={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}{flags}"

    def dev_extra(self, code):
        return {"devCode": code} if DEV and code else {}

    # ---- routes ----
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/api/health":
            return self.send(200, {"ok": True, "dev": DEV})
        if path == "/api/me":
            u = self.session_user()
            return self.send(200, public(u) if u else {"user": None})
        if path in STATIC:
            name, ctype = STATIC[path]
            data = (ROOT / name).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        self.fail(404, "Not found")

    def do_POST(self):
        self.dispatch("POST")

    def do_PUT(self):
        self.dispatch("PUT")

    def dispatch(self, method):
        path = self.path.split("?")[0]
        try:
            b = self.body()
        except (ValueError, json.JSONDecodeError):
            return self.fail(400, "Invalid request")
        route = {
            ("POST", "/api/signup"): self.signup,
            ("POST", "/api/verify"): self.verify,
            ("POST", "/api/resend"): self.resend,
            ("POST", "/api/login"): self.login,
            ("POST", "/api/logout"): self.logout,
            ("PUT", "/api/state"): self.save_state,
            ("PUT", "/api/profile"): self.save_profile,
        }.get((method, path))
        if not route:
            return self.fail(404, "Not found")
        try:
            route(b)
        except smtplib.SMTPException as e:
            print(f"Email error: {e}", file=sys.stderr)
            self.fail(502, "We couldn't send the email just now. Please try again shortly.")
        except OSError as e:
            print(f"Email connection error: {e}", file=sys.stderr)
            self.fail(502, "We couldn't reach the email server. Please try again shortly.")

    def signup(self, b):
        name = str(b.get("name", "")).strip()[:40]
        email = str(b.get("email", "")).strip().lower()
        pw = str(b.get("password", ""))
        if not name:
            return self.fail(400, "Please enter your name.")
        if not EMAIL_RE.match(email) or len(email) > 254:
            return self.fail(400, "Please enter a valid email address.")
        if len(pw) < 8:
            return self.fail(400, "Your password needs at least 8 characters.")
        u = q("select * from users where email=?", email, one=True)
        if u and u["verified"]:
            return self.fail(409, "An account with this email already exists. Log in instead.")
        if u:
            q("update users set name=?, pw=? where id=?", name, hash_pw(pw), u["id"])
        else:
            q(
                "insert into users(email,name,pw,created) values(?,?,?,?)",
                email, name, hash_pw(pw), date.today().isoformat(),
            )
        u = q("select * from users where email=?", email, one=True)
        code, _ = issue_code(u)
        self.send(200, {"email": email, **self.dev_extra(code)})

    def verify(self, b):
        email = str(b.get("email", "")).strip().lower()
        code = re.sub(r"\D", "", str(b.get("code", "")))
        u = q("select * from users where email=?", email, one=True)
        if not u:
            return self.fail(400, "We couldn't find a sign-up for that email.")
        if u["verified"]:
            return self.fail(409, "This account is already confirmed. Please log in.")
        c = q("select * from codes where user_id=?", u["id"], one=True)
        if not c or c["expires"] < time.time():
            return self.fail(400, "That code has expired. Send yourself a new one.")
        if c["attempts"] >= MAX_ATTEMPTS:
            return self.fail(429, "Too many wrong tries. Send yourself a new code.")
        if not hmac.compare_digest(c["hash"], code_hash(u["id"], code)):
            q("update codes set attempts=attempts+1 where user_id=?", u["id"])
            left = MAX_ATTEMPTS - c["attempts"] - 1
            return self.fail(400, f"That code isn't right. {left} {'try' if left == 1 else 'tries'} left.")
        q("update users set verified=1 where id=?", u["id"])
        q("delete from codes where user_id=?", u["id"])
        u = q("select * from users where id=?", u["id"], one=True)
        self.send(200, public(u), cookie=self.start_session(u))

    def resend(self, b):
        email = str(b.get("email", "")).strip().lower()
        u = q("select * from users where email=?", email, one=True)
        if not u or u["verified"]:
            return self.send(200, {})
        code, wait = issue_code(u)
        if not code:
            return self.fail(429, f"Please wait {wait} seconds before asking for another code.", wait=wait)
        self.send(200, self.dev_extra(code))

    def login(self, b):
        email = str(b.get("email", "")).strip().lower()
        pw = str(b.get("password", ""))
        u = q("select * from users where email=?", email, one=True)
        if not u or not check_pw(pw, u["pw"]):
            return self.fail(401, "That email and password don't match an account.")
        if not u["verified"]:
            code, _ = issue_code(u)
            return self.fail(
                403, "Please confirm your email first.", needsVerify=True, email=email, **self.dev_extra(code)
            )
        self.send(200, public(u), cookie=self.start_session(u))

    def logout(self, b):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        if COOKIE in jar:
            q("delete from sessions where token=?", hashlib.sha256(jar[COOKIE].value.encode()).hexdigest())
        self.send(200, {}, cookie=f"{COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")

    def save_state(self, b):
        u = self.session_user()
        if not u:
            return self.fail(401, "Not logged in")
        state = b.get("state")
        if not isinstance(state, dict):
            return self.fail(400, "Invalid progress data")
        q("update users set state=? where id=?", json.dumps(state), u["id"])
        self.send(200, {})

    def save_profile(self, b):
        u = self.session_user()
        if not u:
            return self.fail(401, "Not logged in")
        name = str(b.get("name", "")).strip()[:40]
        if not name:
            return self.fail(400, "Please enter your name.")
        q("update users set name=? where id=?", name, u["id"])
        self.send(200, {})


if __name__ == "__main__":
    q("delete from sessions where expires<?", int(time.time()))
    mode = "dev mode: codes print here instead of being emailed" if DEV else f"sending email via {SMTP_HOST}"
    print(f"Howza running at http://{HOST}:{PORT} ({mode})", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
