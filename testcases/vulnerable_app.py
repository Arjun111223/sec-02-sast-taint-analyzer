"""Deliberately vulnerable Flask app -- the TRUE-POSITIVE corpus for the scanner.
Every function below contains exactly one intended finding.
NOT FOR DEPLOYMENT."""
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, make_response, request, send_file

app = Flask(__name__)
db = sqlite3.connect("app.db", check_same_thread=False)

AWS_KEY = "AKIA3QM7XZ4PLTVK9BWD"
STRIPE_KEY = "sk-live-4eC39HqLyjWDarjtT1zdp7dc9xK2"
DB_URI = "postgresql://admin:Sup3rS3cretPassw0rd@prod-db.internal:5432/main"


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    query = f"SELECT * FROM users WHERE id = '{uid}'"      # SQLi via f-string
    cursor = db.cursor()
    cursor.execute(query)
    return str(cursor.fetchall())


@app.route("/search")
def search():
    term = request.args["q"]
    sql = "SELECT * FROM items WHERE name LIKE '%" + term + "%'"   # SQLi concat
    cur = db.cursor()
    cur.execute(sql)
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)                          # command injection
    return "pinged"


@app.route("/archive")
def archive():
    name = request.form["name"]
    subprocess.run(f"tar czf {name}.tgz /data", shell=True)  # shell=True + taint
    return "ok"


@app.route("/calc")
def calc():
    expr = request.args.get("expr")
    return str(eval(expr))                                  # code injection


@app.route("/restore", methods=["POST"])
def restore():
    blob = request.data
    state = pickle.loads(blob)                              # insecure deser
    return str(state)


@app.route("/config", methods=["POST"])
def load_config():
    cfg = yaml.load(request.data)                           # unsafe yaml
    return str(cfg)


@app.route("/greet")
def greet():
    name = request.args.get("name")
    html = "<h1>Hello " + name + "</h1>"                    # reflected XSS
    return make_response(html)


@app.route("/download")
def download():
    fn = request.args.get("file")
    return send_file("/var/data/" + fn)                     # path traversal


@app.route("/fetch")
def fetch():
    target = request.args.get("url")
    return requests.get(target).text                        # SSRF


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()             # weak crypto


def make_reset_token():
    return str(random.randint(0, 10 ** 12))                 # insecure random token


def check_api_key(provided):
    expected = os.environ["API_KEY"]
    return provided == expected                             # timing attack


def call_partner():
    return requests.get("https://partner.test/api", verify=False)   # no TLS verify


if __name__ == "__main__":
    app.run(debug=True)                                     # debug enabled
