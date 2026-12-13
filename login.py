import json
from dataclasses import dataclass
from getpass import getpass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from Crypto.Cipher import AES

import paths
from registration import NONCE_LEN, SALT_LEN, TAG_LEN, derive_encryption_key

HEADER_LEN = SALT_LEN + NONCE_LEN + TAG_LEN

ph = PasswordHasher()

class LoginError(Exception):
    pass

@dataclass(frozen=True)
class Credentials:
    email: str
    cert_pem: bytes
    private_key_pem: bytes
    enc_key: bytes

def login():
    user_data = _load_user()
    while True:
        email = input("Enter Email Address: ").strip().lower()
        password = getpass("Enter Password: ")
        if _credentials_valid(user_data, email, password):
            break
        print("Email and Password Combination Invalid.")
        print()

    enc_key, private_key_pem = _unlock_private_key(password)
    cert_pem = _read_file(paths.CERT_FILE, "certificate")
    return Credentials(user_data["email"].lower(), cert_pem, private_key_pem, enc_key)

def _read_file(path, description):
    try:
        with open(path, "rb") as fp:
            return fp.read()
    except OSError as e:
        raise LoginError(f"Could not read {description}: {e.strerror or e}") from e

def _load_user():
    try:
        user_data = json.loads(_read_file(paths.USER_FILE, "user data"))
    except ValueError as e:
        raise LoginError("User data file is damaged.") from e
    required = ("email", "password_hash")
    if not isinstance(user_data, dict) or not all(isinstance(user_data.get(k), str) for k in required):
        raise LoginError("User data file is damaged.")
    return user_data

def _credentials_valid(user_data, email, password):
    email_ok = email == user_data["email"].lower()
    try:
        ph.verify(user_data["password_hash"], password)
        password_ok = True
    except VerifyMismatchError:
        password_ok = False
    except (InvalidHashError, VerificationError) as e:
        raise LoginError("Stored password hash is damaged.") from e
    return email_ok and password_ok

def _unlock_private_key(password):
    blob = _read_file(paths.PRIVATE_KEY_FILE, "private key file")
    if len(blob) <= HEADER_LEN:
        raise LoginError("Private key file is damaged.")
    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN:SALT_LEN + NONCE_LEN]
    tag = blob[SALT_LEN + NONCE_LEN:HEADER_LEN]
    ciphertext = blob[HEADER_LEN:]

    enc_key = derive_encryption_key(password, salt)
    try:
        cipher = AES.new(enc_key, AES.MODE_GCM, nonce=nonce)
        private_key_pem = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as e:
        raise LoginError("Private key file is damaged or has been modified.") from e
    return enc_key, private_key_pem
