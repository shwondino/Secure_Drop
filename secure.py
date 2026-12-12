# pip install argon2-cffi pycryptodome cryptography
# private.enc format:
# Bytes 0-15:   Argon2id salt
# Bytes 16-31:  AES-GCM nonce
# Bytes 32-47:  AES-GCM authentication tag
# Bytes 48-end: Encrypted RSA private key
# Argon2id parameters (time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, Type.ID)

from registration import register_user
from login import login, menu
import os
import json
from discovery import start_listener
from ca import issue_cert



if os.path.exists("data/user.json"):
    print("User already registered.")

else:
    print("No users are registered with this client.")

    while True:
        print("Do you want to register a new user (y/n)?")
        choice = input().strip().lower()
        if choice == 'n':
            print("Registration cancelled.")
            exit()

        elif choice == 'y':
            name, email, password_hash, public_key, encrypted_private_key, nonce, tag, salt = register_user()

            user_data = {
                "name": name,
                "email": email,
                "password_hash": password_hash,
                "public_key": public_key.decode("utf-8")
            }

            cert_pem = issue_cert(email.lower(), public_key)
            with open("data/user_cert.pem", "wb") as f:
                f.write(cert_pem)

            os.makedirs("data", exist_ok=True)
            os.chmod("data", 0o700)
            
            with open("data/private.enc", "wb") as file:
                file.write(salt + nonce + tag + encrypted_private_key)

            os.chmod("data/private.enc", 0o600)

            with open("data/user.json", "w") as file:
                json.dump(user_data, file, indent=4)
                os.chmod("data/user.json", 0o600)

            print("Registration successful!")
            break
        else:
            print("Invalid choice. Please enter y or n.")

user_email, private_key, enc_key = login()
start_listener(user_email, enc_key)
menu(user_email, private_key, enc_key)
