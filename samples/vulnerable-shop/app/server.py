import hashlib
import pickle
import sqlite3
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect("shop.db", check_same_thread=False)


@app.route("/product")
def product():
    pid = request.args.get("id")
    cur = db.cursor()
    cur.execute(f"SELECT * FROM products WHERE id = {pid}")
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/import", methods=["POST"])
def import_cart():
    return str(pickle.loads(request.data))


@app.route("/config", methods=["POST"])
def load_config():
    return str(yaml.load(request.data))


def password_digest(pw: str) -> str:
    return hashlib.md5(pw.encode()).hexdigest()


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
