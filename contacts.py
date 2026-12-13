import json
import os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from validation import is_valid_email

from paths import CONTACTS_FILE
AAD = b"SecureDropContacts"

class ContactsTamperedError(Exception):
    "The contacts file failed and may have been tampered with, corrupted, or has a wrong key."

def load_contacts(enc_key):
    if not os.path.exists(CONTACTS_FILE):
        return {}
    
    with open(CONTACTS_FILE, "rb") as fp:
        file_bytes = fp.read()
    nonce, tag, ciphertext = file_bytes[:16], file_bytes[16:32], file_bytes[32:]
    try:
        cipher = AES.new(enc_key, AES.MODE_GCM, nonce=nonce)
        cipher.update(AAD)
        return json.loads(cipher.decrypt_and_verify(ciphertext, tag))
    except (ValueError, KeyError) as e:
        raise ContactsTamperedError("Contact list failed integrity check") from e
    

def save_contacts(contacts, enc_key):
    nonce = get_random_bytes(16)
    cipher = AES.new(enc_key, AES.MODE_GCM, nonce = nonce)
    cipher.update(AAD)
    ciphertext, tag = cipher.encrypt_and_digest(json.dumps(contacts).encode("utf-8"))

    tmp = CONTACTS_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fp:
        fp.write(nonce + tag + ciphertext)
    os.replace(tmp, CONTACTS_FILE)


def add_contact(enc_key):
    try:
        contacts = load_contacts(enc_key)
    except ContactsTamperedError:
        print("Contact list is corrupted or has been tampered with. Contact not added.")
        return
    
    while True:
        name = input("Enter Full Name: ").strip()
        if name:
            break

    while True:
        email = input("Enter Email Address: ").strip().lower()
        if is_valid_email(email):
            break
        print("Invalid email address.")


    contacts[email] = name
    save_contacts(contacts, enc_key)
    print("Contact Added.")
