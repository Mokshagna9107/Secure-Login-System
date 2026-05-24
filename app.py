import base64
import hmac
import os
import re
import secrets
import sqlite3
import struct
import tempfile
import time
from functools import wraps
from hashlib import sha1
from pathlib import Path
from urllib.parse import quote, urlencode

import bcrypt
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)


DATABASE = os.environ.get("DATABASE_URL")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        DATABASE=DATABASE,
        SECRET_KEY=os.environ.get("SECRET_KEY", secrets.token_hex(32)),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
        PERMANENT_SESSION_LIFETIME=1800,
    )

    if test_config:
        app.config.update(test_config)

    @app.before_request
    def load_logged_in_user():
        g.user = None
        user_id = session.get("user_id")
        if user_id is not None:
            g.user = query_one("SELECT * FROM users WHERE id = ?", (user_id,))

    @app.before_request
    def protect_post_requests():
        if request.method == "POST":
            sent_token = request.form.get("csrf_token", "")
            stored_token = session.get("csrf_token", "")
            if not stored_token or not hmac.compare_digest(sent_token, stored_token):
                flash("Your form expired. Please try again.", "error")
                return redirect(request.referrer or url_for("login"))

    @app.context_processor
    def inject_csrf_token():
        return {"csrf_token": get_csrf_token}

    @app.teardown_appcontext
    def close_db(_error):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.route("/")
    def index():
        if g.user:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=("GET", "POST"))
    def register():
        if g.user:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            errors = validate_registration(username, email, password, confirm_password)
            if errors:
                for error in errors:
                    flash(error, "error")
                return render_template("register.html", username=username, email=email)

            try:
                execute(
                    """
                    INSERT INTO users (username, email, password_hash)
                    VALUES (?, ?, ?)
                    """,
                    (username, email, hash_password(password)),
                )
            except sqlite3.IntegrityError:
                flash("An account with that username or email already exists.", "error")
                return render_template("register.html", username=username, email=email)

            flash("Account created. You can sign in now.", "success")
            return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/login", methods=("GET", "POST"))
    def login():
        if g.user:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            identifier = request.form.get("identifier", "").strip().lower()
            password = request.form.get("password", "")
            user = query_one(
                """
                SELECT * FROM users
                WHERE lower(username) = ? OR lower(email) = ?
                """,
                (identifier, identifier),
            )

            if user is None or not verify_password(password, user["password_hash"]):
                flash("Invalid username, email, or password.", "error")
                return render_template("login.html", identifier=identifier)

            session.clear()
            session.permanent = True
            if user["totp_enabled"]:
                session["pending_2fa_user_id"] = user["id"]
                get_csrf_token()
                return redirect(url_for("verify_2fa"))

            complete_login(user["id"])
            flash("Welcome back.", "success")
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/verify-2fa", methods=("GET", "POST"))
    def verify_2fa():
        user_id = session.get("pending_2fa_user_id")
        if not user_id:
            return redirect(url_for("login"))

        user = query_one("SELECT * FROM users WHERE id = ?", (user_id,))
        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if request.method == "POST":
            code = request.form.get("code", "").strip().replace(" ", "")
            if verify_totp(user["totp_secret"], code):
                session.clear()
                session.permanent = True
                complete_login(user["id"])
                flash("Two-factor verification complete.", "success")
                return redirect(url_for("dashboard"))

            flash("Invalid authentication code.", "error")

        return render_template("verify_2fa.html")

    @app.route("/dashboard")
    @login_required
    def dashboard():
        return render_template("dashboard.html")

    @app.route("/2fa", methods=("GET", "POST"))
    @login_required
    def two_factor():
        if request.method == "POST":
            action = request.form.get("action")

            if action == "start":
                secret = generate_totp_secret()
                execute(
                    "UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ?",
                    (secret, g.user["id"]),
                )
                g.user = query_one("SELECT * FROM users WHERE id = ?", (g.user["id"],))
                flash("Scan or enter the setup key, then verify a code.", "success")

            elif action == "enable":
                code = request.form.get("code", "").strip().replace(" ", "")
                if not g.user["totp_secret"]:
                    flash("Start 2FA setup before verifying a code.", "error")
                elif verify_totp(g.user["totp_secret"], code):
                    execute(
                        "UPDATE users SET totp_enabled = 1 WHERE id = ?",
                        (g.user["id"],),
                    )
                    g.user = query_one("SELECT * FROM users WHERE id = ?", (g.user["id"],))
                    flash("Two-factor authentication is enabled.", "success")
                else:
                    flash("That code did not match. Try the next code from your app.", "error")

            elif action == "disable":
                execute(
                    "UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?",
                    (g.user["id"],),
                )
                g.user = query_one("SELECT * FROM users WHERE id = ?", (g.user["id"],))
                flash("Two-factor authentication is disabled.", "success")

            return redirect(url_for("two_factor"))

        otpauth_uri = None
        if g.user["totp_secret"] and not g.user["totp_enabled"]:
            otpauth_uri = build_otpauth_uri(g.user["email"], g.user["totp_secret"])

        return render_template("two_factor.html", otpauth_uri=otpauth_uri)

    @app.route("/logout", methods=("POST",))
    @login_required
    def logout():
        session.clear()
        flash("You have been signed out.", "success")
        return redirect(url_for("login"))

    with app.app_context():
        init_db()

    return app


def get_db():
    if "db" not in g:
        database_path = current_app_config("DATABASE") or default_database_path()
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(database_path)
        g.db.row_factory = sqlite3.Row
    return g.db


def default_database_path():
    data_root = tempfile.gettempdir()
    return str(Path(data_root) / "SecureLoginDemo" / "secure_login.db")


def current_app_config(key):
    from flask import current_app

    return current_app.config[key]


def init_db():
    execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            totp_enabled INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )


def execute(sql, params=()):
    db = get_db()
    db.execute(sql, params)
    db.commit()


def query_one(sql, params=()):
    return get_db().execute(sql, params).fetchone()


def validate_registration(username, email, password, confirm_password):
    errors = []
    if not USERNAME_RE.match(username):
        errors.append("Username must be 3-30 characters and use letters, numbers, dots, underscores, or hyphens.")
    if not EMAIL_RE.match(email):
        errors.append("Enter a valid email address.")
    if len(password) < 12:
        errors.append("Password must be at least 12 characters.")
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        errors.append("Password must include at least one letter and one number.")
    if password != confirm_password:
        errors.append("Passwords do not match.")
    return errors


def hash_password(password):
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password, password_hash):
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(**kwargs)

    return wrapped_view


def complete_login(user_id):
    session["user_id"] = user_id
    session["csrf_token"] = secrets.token_urlsafe(32)


def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def generate_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_otpauth_uri(email, secret):
    issuer = "Secure Login Demo"
    label = quote(f"{issuer}:{email}")
    params = urlencode(
        {
            "secret": secret,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": 6,
            "period": 30,
        }
    )
    return f"otpauth://totp/{label}?{params}"


def hotp(secret, counter, digits=6):
    padded_secret = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded_secret, casefold=True)
    message = struct.pack(">Q", counter)
    digest = hmac.new(key, message, sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def verify_totp(secret, code, window=1):
    if not secret or not re.fullmatch(r"\d{6}", code or ""):
        return False
    current_counter = int(time.time() // 30)
    for drift in range(-window, window + 1):
        if hmac.compare_digest(hotp(secret, current_counter + drift), code):
            return True
    return False


if __name__ == "__main__":
    app = create_app()
    app.run(
        debug=os.environ.get("FLASK_DEBUG") == "1",
        port=int(os.environ.get("PORT", "5000")),
    )
