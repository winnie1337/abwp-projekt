"""Prosta obsługa lokalnej bazy demonstracyjnej SQLite."""

import sqlite3
from contextlib import contextmanager

import bcrypt


TEST_USERS = (
    ("alice", "haslo123"),
    ("bob", "tajne456"),
    ("ola", "bezpieczne789"),
)


@contextmanager
def open_database(path):
    """Otwiera połączenie SQLite i zamyka je po zakończeniu operacji."""
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
    finally:
        connection.close()


def initialize_database(path):
    """Tworzy tabelę i dodaje przykładowe konta przy pierwszym uruchomieniu."""
    with open_database(path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_plain TEXT NOT NULL,
                password_hash BLOB NOT NULL
            )
            """
        )
        count = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            for username, password in TEST_USERS:
                password_hash = bcrypt.hashpw(
                    password.encode("utf-8"), bcrypt.gensalt()
                )
                connection.execute(
                    """
                    INSERT INTO users (username, password_plain, password_hash)
                    VALUES (?, ?, ?)
                    """,
                    (username, password, password_hash),
                )
        connection.commit()
