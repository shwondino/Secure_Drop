
from getpass import getpass
from argon2 import PasswordHasher
from Crypto.PublicKey import RSA
from argon2.low_level import hash_secret_raw, Type
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

ph = PasswordHasher()



def derive_encryption_key(password, salt):
    return hash_secret_raw(
        secret = password.encode("utf-8"),
        salt = salt,
        time_cost = 3,
        memory_cost = 65536,
        parallelism = 4,
        hash_len = 32,
        type = Type.ID
    )

def register_user():
    namec = 0
    while namec == 0:
        print("Enter Full Name: ")
        name = input().strip()
        if len(name) > 0:
            namec = 1

    emailc = 0
    while emailc == 0:
        print("Enter Email Address: ")
        email = input().strip()
        if "@" in email and "." in email.split("@")[-1]:
            emailc = 1

    while True:
        print("Enter Password: ")
        password = getpass()

        if len(password) < 12:
            print("Password must be at least 12 characters.")
            continue

        while True:
            print("Re-enter Password: ")
            if getpass() == password:
                print("Passwords Match.")

                salt = get_random_bytes(16)
                enc_key = derive_encryption_key(password, salt)

                cipher = AES.new(enc_key, AES.MODE_GCM)

                password_hash = ph.hash(password)

                key = RSA.generate(3072)
                private_key = key.export_key()
                public_key = key.publickey().export_key()

                encrypted_private_key, tag = cipher.encrypt_and_digest(private_key)
                nonce = cipher.nonce

                return name, email, password_hash, public_key, encrypted_private_key, nonce, tag, salt

            else:
                print("Passwords do not Match. Try again.")


