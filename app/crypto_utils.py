import base64
import binascii
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def load_master_key(encoded_key):
    if not encoded_key:
        raise RuntimeError("MASTER_KEY_B64 must be configured.")
    try:
        key = base64.b64decode(encoded_key, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RuntimeError("MASTER_KEY_B64 must be valid base64.") from exc
    if len(key) != 32:
        raise RuntimeError("MASTER_KEY_B64 must decode to exactly 32 bytes.")
    return key


def encrypt_file(plaintext, filename, master_key, object_key):
    dek = AESGCM.generate_key(bit_length=256)
    data_nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(data_nonce, plaintext, filename.encode("utf-8"))
    wrapping_nonce = os.urandom(12)
    wrapped_dek = AESGCM(master_key).encrypt(
        wrapping_nonce, dek, object_key.encode("ascii")
    )
    return ciphertext, data_nonce, wrapped_dek, wrapping_nonce


def decrypt_file(ciphertext, filename, master_key, object_key, data_nonce, wrapped_dek, wrapping_nonce):
    dek = AESGCM(master_key).decrypt(
        wrapping_nonce, wrapped_dek, object_key.encode("ascii")
    )
    return AESGCM(dek).decrypt(data_nonce, ciphertext, filename.encode("utf-8"))
