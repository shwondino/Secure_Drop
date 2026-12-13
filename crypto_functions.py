import datetime
import hashlib
import os
import time
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

import paths

CA_CERT_PATH = paths.CA_CERT_FILE
MAX_FRAME = 16 * 1024 * 1024
EPHEMERAL_LEN = 32
ROLES = ("initiator", "responder")

class HandshakeError(Exception):
    pass

def verify_cert(cert_pem, ca_cert_path=CA_CERT_PATH):
    with open(ca_cert_path, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        cert.verify_directly_issued_by(ca_cert)
    except (ValueError, TypeError, InvalidSignature) as e:
        raise HandshakeError("Certificate was not issued by the CA") from e

    now = datetime.datetime.now(datetime.timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise HandshakeError("Certificate expired or not yet valid")

    emails = cert.subject.get_attributes_for_oid(NameOID.EMAIL_ADDRESS)
    if len(emails) != 1:
        raise HandshakeError("Certificate must contain exactly one email address")

    public_key = cert.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise HandshakeError("Certificate does not hold an RSA key")

    return emails[0].value.lower(), public_key

_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)

def sign(private_key_pem, data):
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    return key.sign(data, _PSS, hashes.SHA256())

def verify_signature(public_key, signature, data):
    try:
        public_key.verify(signature, data, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False

def handshake_transcript(eph_initiator, eph_responder, role):
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    if len(eph_initiator) != EPHEMERAL_LEN or len(eph_responder) != EPHEMERAL_LEN:
        raise HandshakeError("Bad ephemeral key length")
    return eph_initiator + eph_responder + role.encode("ascii")

def generate_ephemeral():
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw)
    return priv, pub

def derive_session_keys(my_priv, peer_pub_bytes, eph_initiator, eph_responder):
    try:
        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_bytes)
        shared = my_priv.exchange(peer_pub)
    except ValueError as e:
        raise HandshakeError("Unusable ephemeral key") from e

    salt = hashlib.sha256(eph_initiator + eph_responder).digest()
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt,
               info=b"SecureDrop session keys").derive(shared)
    return okm[:32], okm[32:]

def encrypt(key, plaintext, aad=None):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)

def decrypt(key, blob, aad=None):
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)

def send_msg(sock, data):
    sock.sendall(len(data).to_bytes(4, "big") + data)

def recv_msg(sock, max_len=MAX_FRAME, timeout=None):
    deadline = None if timeout is None else time.monotonic() + timeout
    length = int.from_bytes(_recv_exact(sock, 4, deadline), "big")
    if length > max_len:
        raise ConnectionError("Message too large")
    return _recv_exact(sock, length, deadline)

def _recv_exact(sock, n, deadline=None):
    buf = bytearray()
    while len(buf) < n:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for peer")
            sock.settimeout(remaining)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed")
        buf.extend(chunk)
    return bytes(buf)
