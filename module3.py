
import os
import sqlite3
from functools import wraps
from flask import (
    Flask, request, redirect, url_for,
    session, flash, render_template_string, abort
)
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash

# =========================================
# OWASP SECURE WEB APPLICATION LAB
# =========================================

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "local-development-key-change-before-deployment"
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("HTTPS_ENABLED") == "1"
)

csrf = CSRFProtect(app)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

DB_NAME = "security_lab.db"

# =========================================
# DATABASE
# =========================================

def get_db():
    connection = sqlite3.connect(DB_NAME)
    connection.row_factory = sqlite3.Row
    return connection

def initialize_database():
    db = get_db()

    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    db.commit()
    db.close()

# =========================================
# AUTHENTICATION
# =========================================

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please log in first.")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper

@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return render_template_string("""
        <h1>OWASP Security Lab</h1>
        <p>Secure Web Application Demonstration</p>

        <a href="/register">Register</a> |
        <a href="/login">Login</a>
    """)

# =========================================
# REGISTRATION
# =========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not (3 <= len(username) <= 30):
            flash("Username must contain 3-30 characters.")
            return redirect(url_for("register"))

        if len(password) < 10 or len(password) > 128:
            flash("Password must contain 10-128 characters.")
            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        try:
            db = get_db()

            # Parameterized SQL prevents SQL injection.
            db.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, password_hash)
            )

            db.commit()
            db.close()

            flash("Registration successful. Please log in.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Username already exists.")

    return render_template_string("""
        <h2>Create Account</h2>

        <form method="POST">
            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            Username:
            <input name="username" required maxlength="30">

            <br><br>

            Password:
            <input type="password" name="password"
                   required minlength="10" maxlength="128">

            <br><br>
            <button type="submit">Register</button>
        </form>

        <a href="/">Home</a>
    """)

# =========================================
# LOGIN
# =========================================

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()

        user = db.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        db.close()

        if user and check_password_hash(
            user["password"], password
        ):

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            flash("Login successful!")
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.")

    return render_template_string("""
        <h2>Login</h2>

        <form method="POST">
            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            Username:
            <input name="username" required>

            <br><br>

            Password:
            <input type="password" name="password" required>

            <br><br>
            <button type="submit">Login</button>
        </form>

        <a href="/register">Create Account</a>
    """)

# =========================================
# DASHBOARD
# =========================================

@app.route("/dashboard")
@login_required
def dashboard():

    db = get_db()

    notes = db.execute(
        "SELECT * FROM notes WHERE user_id = ?",
        (session["user_id"],)
    ).fetchall()

    db.close()

    # Jinja automatically escapes HTML in variables.
    return render_template_string("""
        <h1>Welcome, {{ username }}</h1>

        <h3>Your Notes</h3>

        <form method="POST" action="/add_note">
            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <input name="content" maxlength="500"
                   required placeholder="Enter your note">

            <button type="submit">Add Note</button>
        </form>

        <ul>
        {% for note in notes %}
            <li>{{ note["content"] }}</li>
        {% else %}
            <li>No notes available.</li>
        {% endfor %}
        </ul>

        <form method="POST" action="/logout">
            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">
            <button type="submit">Logout</button>
        </form>
    """,
    username=session["username"],
    notes=notes)

# =========================================
# ADD NOTE
# =========================================

@app.route("/add_note", methods=["POST"])
@login_required
def add_note():

    content = request.form.get("content", "").strip()

    if not content or len(content) > 500:
        flash("Invalid note.")
        return redirect(url_for("dashboard"))

    db = get_db()

    db.execute(
        "INSERT INTO notes (user_id, content) VALUES (?, ?)",
        (session["user_id"], content)
    )

    db.commit()
    db.close()

    flash("Note added successfully.")

    return redirect(url_for("dashboard"))

# =========================================
# DELETE NOTE
# =========================================

@app.route("/delete_note/<int:note_id>", methods=["POST"])
@login_required
def delete_note(note_id):

    db = get_db()

    # Ownership check prevents unauthorized deletion.
    cursor = db.execute(
        "DELETE FROM notes WHERE id = ? AND user_id = ?",
        (note_id, session["user_id"])
    )

    db.commit()

    if cursor.rowcount == 0:
        db.close()
        abort(404)

    db.close()

    flash("Note deleted.")
    return redirect(url_for("dashboard"))

# =========================================
# LOGOUT
# =========================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    session.clear()

    flash("Logged out successfully.")

    return redirect(url_for("home"))

# =========================================
# SECURITY HEADERS
# =========================================

@app.after_request
def security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )

    response.headers["Cache-Control"] = "no-store"

    return response

# =========================================
# RUN APPLICATION
# =========================================

if __name__ == "__main__":

    initialize_database()

    print("OWASP Secure Web Application Lab Started")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )