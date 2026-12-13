# pip install argon2-cffi pycryptodome cryptography
# private.enc format:
# Bytes 0-15:   Argon2id salt
# Bytes 16-31:  AES-GCM nonce
# Bytes 32-47:  AES-GCM authentication tag
# Bytes 48-end: Encrypted RSA private key
# Argon2id parameters (time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, Type.ID)

import os
import sys

import paths
from contacts import load_contacts
from discovery import start_listener
from login import LoginError, login
from menu import run_menu
from prompts import PromptBroker
from receive import make_receiver
from registration import RegistrationError, register_user

REGISTRATION_FILES = (paths.USER_FILE, paths.PRIVATE_KEY_FILE, paths.CERT_FILE)

def main():
    try:
        return _run()
    except (EOFError, KeyboardInterrupt):
        print()
        print("Exiting SecureDrop.")
        return 0

def _run():
    present = [os.path.exists(path) for path in REGISTRATION_FILES]
    if not any(present):
        return _register()
    if not all(present):
        print("Error: registration data is incomplete. Remove the data directory and register again.")
        return 1

    try:
        credentials = login()
    except LoginError as e:
        print(f"Error: {e}")
        return 1

    broker = PromptBroker()
    try:
        listener = start_listener(credentials.cert_pem, credentials.private_key_pem,
                                  _contact_checker(credentials.enc_key),
                                  on_session=make_receiver(credentials.enc_key, broker))
    except OSError as e:
        print(f"Error: could not start the network listener: {e}")
        return 1

    try:
        run_menu(credentials.enc_key, listener, broker)
    finally:
        broker.close()
        listener.close()
    return 0

def _register():
    print("No users are registered with this client.")
    while True:
        choice = input("Do you want to register a new user (y/n)? ").strip().lower()
        if choice == "y":
            break
        if choice == "n":
            print("Exiting SecureDrop.")
            return 0
        print("Invalid choice. Please enter y or n.")

    try:
        register_user()
    except RegistrationError as e:
        print(f"Error: {e}")
        return 1
    print("Exiting SecureDrop.")
    return 0

def _contact_checker(enc_key):
    return lambda email: email in load_contacts(enc_key)

if __name__ == "__main__":
    sys.exit(main())
