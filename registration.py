import json
import os
from getpass import getpass

from argon2 import PasswordHasher
from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

import paths
from ca import issue_cert
from validation import is_valid_email

MIN_PASSWORD_LENGTH = 8
RSA_BITS = 3072
SALT_LEN = 16
NONCE_LEN = 16
TAG_LEN = 16
KEY_LEN = 32
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536
ARGON2_PARALLELISM = 4
DATA_DIR_MODE = 0o700
SECRET_FILE_MODE = 0o600
PUBLIC_FILE_MODE = 0o644

ph = PasswordHasher()

class RegistrationError(Exception):
    pass

def derive_encryption_key(password, salt):
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=KEY_LEN,
        type=Type.ID,
    )

def register_user():
    _require_ca()
    name = _prompt_name()
    email = _prompt_email()
    password = _prompt_password()

    key = RSA.generate(RSA_BITS)
    private_key_pem = key.export_key()
    public_key_pem = key.publickey().export_key()
    try:
        cert_pem = issue_cert(email, public_key_pem)
    except (OSError, ValueError) as e:
        raise RegistrationError(f"Could not issue certificate: {e}") from e

    user_data = {
        "name": name,
        "email": email,
        "password_hash": ph.hash(password),
        "public_key": public_key_pem.decode("utf-8"),
    }
    _write_files([
        (paths.PRIVATE_KEY_FILE, _protect_private_key(password, private_key_pem), SECRET_FILE_MODE),
        (paths.CERT_FILE, cert_pem, PUBLIC_FILE_MODE),
        (paths.USER_FILE, json.dumps(user_data, indent=4).encode("utf-8"), SECRET_FILE_MODE),
    ])
    print("User Registered.")

def _require_ca():
    if not (os.path.isfile(paths.CA_KEY_FILE) and os.path.isfile(paths.CA_CERT_FILE)):
        raise RegistrationError("CA files not found. Run ca_setup.py first.")

def _prompt_name():
    while True:
        name = input("Enter Full Name: ").strip()
        if name:
            return name

def _prompt_email():
    while True:
        email = input("Enter Email Address: ").strip().lower()
        if is_valid_email(email):
            return email
        print("Invalid email address.")

def _prompt_password():
    while True:
        password = getpass("Enter Password: ")
        if len(password) < MIN_PASSWORD_LENGTH:
            print(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
            continue
        if getpass("Re-enter Password: ") != password:
            print("Passwords do not match. Try again.")
            continue
        print("Passwords Match.")
        return password

def _protect_private_key(password, private_key_pem):
    salt = get_random_bytes(SALT_LEN)
    cipher = AES.new(derive_encryption_key(password, salt), AES.MODE_GCM, nonce=get_random_bytes(NONCE_LEN))
    ciphertext, tag = cipher.encrypt_and_digest(private_key_pem)
    return salt + cipher.nonce + tag + ciphertext

def _restrict_directory(path):
    try:
        os.chmod(path, DATA_DIR_MODE)
    except OSError:
        pass

def _write_files(files):
    created = []
    try:
        os.makedirs(paths.DATA_DIR, mode=DATA_DIR_MODE, exist_ok=True)
        _restrict_directory(paths.DATA_DIR)
        for path, data, mode in files:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            created.append(path)
            with os.fdopen(fd, "wb") as fp:
                fp.write(data)
    except OSError as e:
        for path in created:
            try:
                os.remove(path)
            except OSError:
                pass
        raise RegistrationError(f"Could not save user data: {e}") from e
