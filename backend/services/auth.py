
import os
import sqlite3
import hashlib
import secrets
from pathlib import Path

from datetime import datetime, timedelta, timezone


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "users.db"

SESSION_DAYS = 7
ITERATIONS = 310000


def get_connection():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        ITERATIONS,
    ).hex()

    return salt, hashed


def verify_password(password, salt, stored_hash):
    _, calculated_hash = hash_password(password, salt)
    return secrets.compare_digest(calculated_hash, stored_hash)


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)


def register_user(username, email, password):
    username = username.strip()
    email = email.strip().lower()

    if len(username) < 3 or len(username) > 30:
        raise ValueError("Username must contain 3 to 30 characters.")

    if len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")

    salt, password_hash = hash_password(password)

    try:
        with get_connection() as connection:
            cursor = connection.execute("""
                INSERT INTO users
                (username, email, password_hash, salt, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (
                username,
                email,
                password_hash,
                salt,
                datetime.now(timezone.utc).isoformat(),
            ))

            return {
                "id": cursor.lastrowid,
                "username": username,
                "email": email,
            }

    except sqlite3.IntegrityError:
        raise ValueError("Username or email is already registered.")


def login_user(identifier, password):
    identifier = identifier.strip()

    with get_connection() as connection:
        user = connection.execute("""
            SELECT * FROM users
            WHERE username = ? OR email = ?
        """, (identifier, identifier.lower())).fetchone()

        if not user or not verify_password(
            password,
            user["salt"],
            user["password_hash"],
        ):
            raise ValueError("Invalid username/email or password.")

        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        expires = datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)

        connection.execute("""
            INSERT INTO sessions (user_id, token_hash, expires_at)
            VALUES (?, ?, ?)
        """, (user["id"], token_hash, expires.isoformat()))

        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": SESSION_DAYS * 24 * 60 * 60,
            "user": {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
            },
        }


def get_user_from_token(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    with get_connection() as connection:
        session = connection.execute("""
            SELECT users.id, users.username, users.email,
                   sessions.expires_at
            FROM sessions
            JOIN users ON users.id = sessions.user_id
            WHERE sessions.token_hash = ?
        """, (token_hash,)).fetchone()

        if not session:
            return None

        expires = datetime.fromisoformat(session["expires_at"])

        if expires <= datetime.now(timezone.utc):
            connection.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (token_hash,),
            )
            return None

        return {
            "id": session["id"],
            "username": session["username"],
            "email": session["email"],
        }


def logout_user(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    with get_connection() as connection:
        connection.execute(
            "DELETE FROM sessions WHERE token_hash = ?",
            (token_hash,),
        )


initialize_database()
