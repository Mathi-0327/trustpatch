"""Hardened counterpart of vuln_app.py. Should produce no high/critical findings."""
import hashlib
import os
import secrets
import sqlite3
import subprocess
from pathlib import Path

import yaml
from flask import Flask, abort, escape, request, send_from_directory

app = Flask(__name__)

API_KEY = os.environ.get("API_KEY", "")
BASE_DIR = Path("/var/app/files").resolve()


def get_db():
    return sqlite3.connect("users.db")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    cursor = get_db().cursor()
    cursor.execute("SELECT * FROM users WHERE name = ?", (q,))
    return str(cursor.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    if not host.replace(".", "").replace("-", "").isalnum():
        abort(400)
    return subprocess.check_output(["ping", "-c", "1", host], shell=False)


@app.route("/config", methods=["POST"])
def config():
    return str(yaml.safe_load(request.get_data()))


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000).hex()


def make_reset_token() -> str:
    return secrets.token_urlsafe(32)


@app.route("/download")
def download():
    name = request.args.get("file", "")
    target = (BASE_DIR / name).resolve()
    if BASE_DIR not in target.parents:
        abort(400)
    return send_from_directory(BASE_DIR, target.name)


@app.route("/hello")
def hello():
    return "<h1>Hello " + str(escape(request.args.get("name", ""))) + "</h1>"


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)
