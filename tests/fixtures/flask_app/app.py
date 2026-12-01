"""Fixture: deliberately flawed Flask app for cyber-plug tests."""
import sqlite3

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    db = sqlite3.connect("app.db")
    name = request.args.get("name", "")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())


@app.route("/proxy")
def proxy():
    return requests.get(request.args["url"], verify=False).text


@app.route("/config", methods=["POST"])
def config():
    return str(yaml.load(request.data))


if __name__ == "__main__":
    app.run(debug=True)
