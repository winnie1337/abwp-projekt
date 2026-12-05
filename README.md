# Aspekty bezpieczeństwa w programowaniu

## Wykorzystanie narzędzi AI

Projekt realizowałem przy wsparciu narzędzi AI: GitHub Copilot (generowanie i edycja kodu w VS Code) oraz Claude AI (planowanie projektu, przegląd kodu i wyjaśnienie zastosowanych mechanizmów). Narzędzia pomagały w pisaniu kodu i dokumentacji.

Prosta aplikacja edukacyjna w Pythonie prezentująca szyfrowaną komunikację oraz podatność SQL Injection. Demo korzysta z Flask, SQLite i biblioteki `cryptography`; interfejs to zwykły HTML i CSS. Aplikację należy uruchamiać wyłącznie lokalnie.

## Uruchomienie

Wymagany jest Python 3.10 lub nowszy.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Otwórz <http://127.0.0.1:5000>. W systemie, w którym polecenie `py` nie jest dostępne, użyj `python -m venv .venv`. Baza `instance/demo.sqlite3` i trzy konta testowe zostaną utworzone automatycznie przy pierwszym uruchomieniu.

Konta do testów poprawnego logowania:

| Login | Hasło |
|---|---|
| alice | haslo123 |
| bob | tajne456 |
| ola | bezpieczne789 |

## Zastosowane algorytmy i protokoły

### Szyfrowanie hybrydowe: AES-256-GCM i RSA-2048-OAEP

Nadawca generuje losowy, 256-bitowy klucz AES dla pojedynczej wiadomości. Treść szyfruje algorytmem AES w trybie GCM (Galois/Counter Mode). GCM zapewnia poufność i uwierzytelnienie: do szyfrogramu dołączany jest tag uwierzytelniający, który pozwala wykryć zmianę szyfrogramu lub błędny klucz. Każde szyfrowanie używa nowego, losowego 12-bajtowego nonce; nonce nie jest tajny, ale nie powinien być ponownie używany z tym samym kluczem AES.

Klucz AES jest krótki, ale wiadomości mogą być długie, dlatego nie szyfrujemy całej treści RSA. Klucz publiczny RSA-2048 odbiorcy szyfruje klucz AES, a odpowiadający mu klucz prywatny odbiorcy go odzyskuje. OAEP (Optimal Asymmetric Encryption Padding) z SHA-256 zapewnia bezpieczne dopełnienie szyfrowanego klucza. Taki podział łączy wydajne szyfrowanie symetryczne z bezpiecznym przekazaniem klucza.

W aplikacji generowane są pary RSA zarówno dla nadawcy, jak i odbiorcy; w tej demonstracji szyfrowanie dla odbiorcy korzysta z jego klucza publicznego. Klucze istnieją tylko w pamięci procesu, więc ponowne uruchomienie aplikacji tworzy nowe. Wartości binarne przesyłane w formularzu są przedstawiane jako Base64.

### Hasła i bcrypt

Wersja bezpieczna używa parametryzowanego zapytania SQL i weryfikuje hasło za pomocą bcrypt. Bcrypt jest funkcją przeznaczoną do przechowywania haseł: jest celowo kosztowna obliczeniowo i używa soli, przez co utrudnia masowe zgadywanie haseł. Zwykłe MD5 i SHA-256 są szybkie i nie są właściwym wyborem do przechowywania haseł. Wersja podatna trzyma hasła testowe w plaintext wyłącznie po to, aby zilustrować złe praktyki.

## SQL Injection

SQL Injection (wstrzyknięcie SQL) występuje, gdy tekst dostarczony przez użytkownika jest traktowany jako część polecenia SQL. W podatnym wariancie login i hasło są bezpośrednio łączone ze stringiem zapytania. Payload `' OR '1'='1' -- ` zmienia warunek na zawsze prawdziwy i komentuje dalszą część zapytania, co pozwala zalogować się bez prawidłowego hasła. Aplikacja wyświetla wykonane zapytanie, aby pokazać, jak zmieniła się jego struktura.

W wariancie bezpiecznym `?` jest separatorem parametrów SQLite, a login jest przekazywany niezależnie od kodu SQL. Payload staje się zwykłym tekstem loginu, nie składnią zapytania. Następnie bcrypt porównuje podane hasło z hashem zapisanym w bazie.

Celowo podatna wersja jest izolowana do lokalnej bazy testowej i aplikacja nasłuchuje wyłącznie na `127.0.0.1`. To ćwiczenie nie jest wzorcem kodu produkcyjnego.

## Demonstracja krok po kroku

### Szyfrowanie komunikacji

1. Otwórz zakładkę **Szyfrowana komunikacja** i wpisz tekst jawny.
2. Wybierz **Zaszyfruj i odszyfruj**. Zobaczysz tekst jawny, szyfrogram Base64, zaszyfrowany klucz AES, nonce i wynik odszyfrowania przez odbiorcę.
3. Wybierz **Zmodyfikuj szyfrogram**. Aplikacja zmieni jeden bit, a odszyfrowanie zostanie odrzucone, ponieważ tag AES-GCM się nie zgadza.

### SQL Injection

1. Otwórz zakładkę **SQL Injection**.
2. W formularzu **Logowanie podatne** wpisz jako login `' OR '1'='1' -- ` i pozostaw hasło puste. Zostaniesz zalogowany, a strona pokaże zapytanie SQL.
3. W formularzu **Logowanie bezpieczne** wpisz ten sam login i pozostaw hasło puste. Logowanie się nie powiedzie.
4. Dla porównania zaloguj się bezpiecznie danymi `alice` / `haslo123`.

## Problemy i rozwiązania

- **Przesyłanie danych binarnych przez formularze HTML:** szyfrogram, nonce i zaszyfrowany klucz są bajtami, więc przed umieszczeniem w formularzu kodujemy je do Base64, a przy odbiorze dekodujemy.
- **Integralność i nonce w GCM:** sam szyfrogram nie wystarcza do odszyfrowania — potrzebny jest nonce. Używamy nowego losowego nonce dla wiadomości, a test modyfikacji celowo zmienia szyfrogram, żeby GCM odrzucił błędny tag.
- **Ograniczenie rozmiaru RSA:** RSA nie nadaje się do szyfrowania długich wiadomości. RSA-OAEP szyfruje tylko losowy klucz AES, a treść obsługuje AES-GCM.
- **Spójność kont testowych:** konta są dodawane przy inicjalizacji tylko wtedy, gdy tabela jest pusta. Każde hasło otrzymuje osobny hash bcrypt, a podatna wersja korzysta z osobnej kolumny plaintext wyłącznie na potrzeby demonstracji.

## Technologie

- Python 3.10+
- Flask — obsługa lokalnych stron i formularzy
- SQLite — lokalna baza kont testowych
- `cryptography` — AES-GCM i RSA-OAEP
- `bcrypt` — hashowanie haseł w bezpiecznym wariancie
- HTML i CSS — prosty, responsywny interfejs bez frameworka JavaScript

## Testy

Testy funkcjonalne sprawdzają szyfrowanie i odszyfrowanie, wykrycie modyfikacji szyfrogramu, podatny i bezpieczny wariant logowania oraz poprawne hasło:

```powershell
python -m unittest discover -s tests -v
```
