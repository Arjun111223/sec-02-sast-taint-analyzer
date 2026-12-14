"""Hardened counterpart -- the FALSE-POSITIVE corpus.
Every function here handles untrusted input correctly and must produce ZERO
findings. A scanner that flags these is unusable in CI."""
import hashlib
import hmac
import html
import os
import secrets
import shlex
import subprocess

import requests
import yaml
from flask import Flask, make_response, request, send_file
from werkzeug.utils import secure_filename

app = Flask(__name__)

API_KEY = os.environ["API_KEY"]
DB_URI = os.environ.get("DATABASE_URL", "postgresql://user:changeme@localhost/db")
ALLOWED_HOSTS = {"partner.test", "cdn.test"}


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    cursor = db.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))   # parameterised
    return str(cursor.fetchall())


@app.route("/page")
def page():
    n = int(request.args.get("n", 1))                            # int() coercion
    cur = db.cursor()
    cur.execute("SELECT * FROM items LIMIT 20 OFFSET ?", (n * 20,))
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    subprocess.run(["ping", "-c", "1", shlex.quote(host)], shell=False)  # quoted
    return "pinged"


@app.route("/greet")
def greet():
    name = request.args.get("name")
    return make_response("<h1>Hello " + html.escape(name) + "</h1>")  # escaped


@app.route("/download")
def download():
    fn = secure_filename(request.args.get("file", ""))           # sanitised path
    return send_file(os.path.join("/var/data", fn))


@app.route("/config", methods=["POST"])
def load_config():
    return str(yaml.load(request.data, Loader=yaml.SafeLoader))   # SafeLoader


def hash_password(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600_000)  # strong


def make_reset_token():
    return secrets.token_urlsafe(32)                             # CSPRNG


def check_api_key(provided):
    return hmac.compare_digest(provided, API_KEY)                # constant time


def call_partner():
    return requests.get("https://partner.test/api", timeout=5)   # TLS verified


if __name__ == "__main__":
    app.run(debug=False)
