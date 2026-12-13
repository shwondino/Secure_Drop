import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("SECUREDROP_DATA_DIR", os.path.join(BASE_DIR, "data"))
CA_DIR = os.path.join(BASE_DIR, "ca")

USER_FILE = os.path.join(DATA_DIR, "user.json")
PRIVATE_KEY_FILE = os.path.join(DATA_DIR, "private.enc")
CERT_FILE = os.path.join(DATA_DIR, "user_cert.pem")
CONTACTS_FILE = os.path.join(DATA_DIR, "contacts.enc")

CA_CERT_FILE = os.path.join(CA_DIR, "ca_cert.pem")
CA_KEY_FILE = os.path.join(CA_DIR, "ca_key.pem")
