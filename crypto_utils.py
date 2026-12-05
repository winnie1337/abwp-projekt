"""Funkcje szyfrowania hybrydowego wykorzystywane w demonstracji."""

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_rsa_key_pair():
    """Tworzy parę kluczy RSA-2048."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return {"private": private_key, "public": private_key.public_key()}


def encrypt_message(message, recipient_public_key):
    """Szyfruje treść AES-256-GCM i zabezpiecza klucz AES za pomocą RSA-OAEP."""
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, message.encode("utf-8"), None)
    encrypted_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return ciphertext, nonce, encrypted_key


def decrypt_message(ciphertext, nonce, encrypted_key, recipient_private_key):
    """Odszyfrowuje klucz RSA-OAEP, a następnie uwierzytelnia i odszyfrowuje treść."""
    aes_key = recipient_private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")


def tamper_ciphertext(ciphertext):
    """Zmienia jeden bit szyfrogramu, aby pokazać wykrywanie naruszenia."""
    if not ciphertext:
        raise ValueError("Brak szyfrogramu do zmodyfikowania.")
    changed = bytearray(ciphertext)
    changed[0] ^= 1
    return bytes(changed)
