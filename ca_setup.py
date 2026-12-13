#Creates CA's private and public key and certificate. Stored in CA directory after first execution.
import datetime, os
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import paths

key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureDrop CA")])
now = datetime.datetime.now(datetime.timezone.utc)

cert = (x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)          # self-signed
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256()))

os.makedirs(paths.CA_DIR, exist_ok=True)
with open(paths.CA_KEY_FILE, "wb") as f:
    f.write(key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))
with open(paths.CA_CERT_FILE, "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))
