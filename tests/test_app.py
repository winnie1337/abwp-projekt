"""Testy funkcjonalne lokalnych demonstracji bezpieczeństwa."""

import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from app import create_app


class TamperFormParser(HTMLParser):
    """Odczytuje ukryte pola formularza modyfikacji z odpowiedzi HTML."""

    def __init__(self):
        super().__init__()
        self.form_is_tamper = False
        self.values = {}

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "form":
            self.form_is_tamper = attributes.get("action") == "/szyfrowanie"
        elif tag == "input" and self.form_is_tamper:
            name = attributes.get("name")
            if name:
                self.values[name] = attributes.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.form_is_tamper = False


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        database_path = str(Path(self.temporary_directory.name) / "test.sqlite3")
        self.app = create_app(
            {"TESTING": True, "DATABASE": database_path, "SECRET_KEY": "test"}
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temporary_directory.cleanup()

    def test_szyfrowanie_i_odszyfrowanie(self):
        response = self.client.post(
            "/szyfrowanie", data={"action": "encrypt", "message": "Tajna wiadomość"}
        )
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Tajna wiadomość", page)
        self.assertIn("Wiadomość odszyfrowana przez odbiorcę", page)

    def test_modyfikacja_szyfrogramu_jest_wykrywana(self):
        encrypted = self.client.post(
            "/szyfrowanie", data={"action": "encrypt", "message": "Sprawdź tag"}
        ).get_data(as_text=True)
        parser = TamperFormParser()
        parser.feed(encrypted)
        response = self.client.post("/szyfrowanie", data=parser.values)
        self.assertIn("AES-GCM wykrył", response.get_data(as_text=True))

    def test_sqli_dziala_tylko_w_podatnym_formularzu(self):
        payload = "' OR '1'='1' -- "
        vulnerable = self.client.post(
            "/sqli",
            data={"form_type": "vulnerable", "login": payload, "password": ""},
        ).get_data(as_text=True)
        secure = self.client.post(
            "/sqli",
            data={"form_type": "secure", "login": payload, "password": ""},
        ).get_data(as_text=True)
        self.assertIn("Zalogowano jako:", vulnerable)
        self.assertIn("Wykonane zapytanie SQL", vulnerable)
        self.assertIn("Logowanie nieudane.", secure)

    def test_poprawne_haslo_dziala_w_wersji_bezpiecznej(self):
        response = self.client.post(
            "/sqli",
            data={"form_type": "secure", "login": "alice", "password": "haslo123"},
        )
        self.assertIn("Zalogowano jako: alice", response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
