"""Lokalne demo szyfrowania hybrydowego i podatności SQL Injection."""

import base64
import binascii
import os
import sqlite3

import bcrypt
from cryptography.exceptions import InvalidTag
from flask import Flask, render_template, request

from crypto_utils import (
    decrypt_message,
    encrypt_message,
    generate_rsa_key_pair,
    tamper_ciphertext,
)
from db import initialize_database, open_database


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=os.path.join(app.instance_path, "demo.sqlite3"),
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)
    initialize_database(app.config["DATABASE"])

    # Klucze są tworzone tylko na czas działania tej lokalnej demonstracji.
    app.config["RSA_KEYS"] = {
        "nadawca": generate_rsa_key_pair(),
        "odbiorca": generate_rsa_key_pair(),
    }

    @app.route("/")
    def index():
        return render_template("index.html", active_tab="crypto")

    @app.route("/szyfrowanie", methods=["GET", "POST"])
    def crypto_demo():
        result = None
        error = None

        if request.method == "POST":
            action = request.form.get("action", "encrypt")
            try:
                if action == "tamper":
                    nonce = base64.b64decode(request.form["nonce"], validate=True)
                    ciphertext = base64.b64decode(
                        request.form["ciphertext"], validate=True
                    )
                    encrypted_key = base64.b64decode(
                        request.form["encrypted_key"], validate=True
                    )
                    changed = tamper_ciphertext(ciphertext)
                    try:
                        decrypt_message(
                            changed,
                            nonce,
                            encrypted_key,
                            app.config["RSA_KEYS"]["odbiorca"]["private"],
                        )
                    except InvalidTag:
                        error = (
                            "Odszyfrowanie odrzucone: AES-GCM wykrył "
                            "zmodyfikowany szyfrogram (nieprawidłowy tag)."
                        )
                    result = {
                        "ciphertext": base64.b64encode(changed).decode("ascii"),
                        "nonce": request.form["nonce"],
                        "encrypted_key": request.form["encrypted_key"],
                        "tampered": True,
                    }
                else:
                    plaintext = request.form.get("message", "")
                    if not plaintext.strip():
                        raise ValueError("Wpisz wiadomość do zaszyfrowania.")
                    if len(plaintext) > 4000:
                        raise ValueError("Wiadomość może mieć najwyżej 4000 znaków.")

                    receiver_keys = app.config["RSA_KEYS"]["odbiorca"]
                    ciphertext, nonce, encrypted_key = encrypt_message(
                        plaintext, receiver_keys["public"]
                    )
                    decrypted = decrypt_message(
                        ciphertext,
                        nonce,
                        encrypted_key,
                        receiver_keys["private"],
                    )
                    result = {
                        "plaintext": plaintext,
                        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
                        "nonce": base64.b64encode(nonce).decode("ascii"),
                        "encrypted_key": base64.b64encode(encrypted_key).decode(
                            "ascii"
                        ),
                        "decrypted": decrypted,
                        "tampered": False,
                    }
            except (KeyError, ValueError, binascii.Error) as exc:
                error = str(exc) or "Nieprawidłowe dane wejściowe."

        return render_template(
            "index.html",
            active_tab="crypto",
            crypto_result=result,
            crypto_error=error,
        )

    @app.route("/sqli", methods=["GET", "POST"])
    def sqli_demo():
        vulnerable_result = None
        vulnerable_query = None
        secure_result = None
        login = ""
        password = ""

        if request.method == "POST":
            form_type = request.form.get("form_type")
            login = request.form.get("login", "")
            password = request.form.get("password", "")

            if len(login) > 100 or len(password) > 100:
                message = "Login i hasło mogą mieć najwyżej 100 znaków."
                if form_type == "vulnerable":
                    vulnerable_result = message
                elif form_type == "secure":
                    secure_result = message
            elif form_type == "vulnerable":
                # Celowo podatne: interpolowanie danych użytkownika do SQL.
                vulnerable_query = (
                    "SELECT username FROM users "
                    f"WHERE username = '{login}' AND password_plain = '{password}'"
                )
                try:
                    with open_database(app.config["DATABASE"]) as connection:
                        row = connection.execute(vulnerable_query).fetchone()
                    vulnerable_result = (
                        f"Zalogowano jako: {row['username']}"
                        if row
                        else "Logowanie nieudane."
                    )
                except sqlite3.Error as exc:
                    vulnerable_result = "Błąd SQL: " + str(exc)
            elif form_type == "secure":
                # Parametry są przekazywane osobno, a hasło sprawdza bcrypt.
                with open_database(app.config["DATABASE"]) as connection:
                    row = connection.execute(
                        "SELECT username, password_hash FROM users WHERE username = ?",
                        (login,),
                    ).fetchone()
                if row and bcrypt.checkpw(
                    password.encode("utf-8"), row["password_hash"]
                ):
                    secure_result = f"Zalogowano jako: {row['username']}"
                else:
                    secure_result = "Logowanie nieudane."

        return render_template(
            "index.html",
            active_tab="sqli",
            vulnerable_result=vulnerable_result,
            vulnerable_query=vulnerable_query,
            secure_result=secure_result,
            login=login,
            password=password,
        )

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
