"""DELIBERATELY VULNERABLE sample for TrustPatch demos/tests. NEVER deploy. NEVER run."""
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, render_template_string, request

app = Flask(__name__)

API_KEY = "tp_demo_secret_key_9988776655"          # CWE-798 hard-coded secret
DB_PASSWORD = "SuperSecret123!"                           # CWE-798 hard-coded password


def get_db():
    return sqlite3.connect("users.db")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = get_db()
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE name = '{q}'"      # CWE-89 SQL injection
    cursor.execute(query)
    return str(cursor.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.check_output("ping -c 1 " + host, shell=True)   # CWE-78 command injection


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "")
    return str(eval(expr))                                  # CWE-95 eval injection


@app.route("/load", methods=["POST"])
def load():
    data = request.get_data()
    obj = pickle.loads(data)                                # CWE-502 unsafe deserialization
    return str(obj)


@app.route("/config", methods=["POST"])
def config():
    cfg = yaml.load(request.get_data())                     # CWE-502 unsafe yaml.load
    return str(cfg)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()       # CWE-327 weak hash


def make_reset_token():
    return str(random.randint(100000, 999999))              # CWE-330 insecure randomness


@app.route("/download")
def download():
    name = request.args.get("file", "")
    with open("/var/app/files/" + name) as fh:              # CWE-22 path traversal
        return fh.read()


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello " + name + "</h1>")   # CWE-79 / SSTI


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    return requests.get(url, verify=False).text             # CWE-295 TLS verify off (+ SSRF risk)


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)                     # CWE-489 debug mode / binds all interfaces
