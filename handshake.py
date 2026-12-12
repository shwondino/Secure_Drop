from dataclasses import dataclass

from cryptography.exceptions import InvalidTag

from crypto_functions import (
    EPHEMERAL_LEN, HandshakeError, decrypt, derive_session_keys, encrypt,
    generate_ephemeral, handshake_transcript, recv_msg, send_msg, sign,
    verify_cert, verify_signature,
)

HANDSHAKE_TIMEOUT = 5.0
HANDSHAKE_MAX_MSG = 8192
CERT_LEN_BYTES = 2


@dataclass(frozen=True)
class Session:
    peer_email: str
    send_key: bytes
    recv_key: bytes


def run_initiator(sock, cert_pem, private_key_pem, is_contact):
    previous_timeout = sock.gettimeout()
    try:
        my_priv, eph_i = generate_ephemeral()
        _send(sock, eph_i)

        eph_r = _recv(sock)
        _check_ephemeral(eph_r)
        key_i2r, key_r2i = derive_session_keys(my_priv, eph_r, eph_i, eph_r)

        signature = sign(private_key_pem, handshake_transcript(eph_i, eph_r, "initiator"))
        _send(sock, encrypt(key_i2r, _pack(cert_pem, signature)))

        peer_cert, peer_sig = _unpack(_decrypt(key_r2i, _recv(sock)))
        peer_email, peer_public = verify_cert(peer_cert)
        _require_signature(peer_public, peer_sig, handshake_transcript(eph_i, eph_r, "responder"))
        _require_contact(is_contact, peer_email)

        return Session(peer_email, send_key=key_i2r, recv_key=key_r2i)
    finally:
        sock.settimeout(previous_timeout)


def run_responder(sock, cert_pem, private_key_pem, is_contact):
    previous_timeout = sock.gettimeout()
    try:
        eph_i = _recv(sock)
        _check_ephemeral(eph_i)

        my_priv, eph_r = generate_ephemeral()
        _send(sock, eph_r)
        key_i2r, key_r2i = derive_session_keys(my_priv, eph_i, eph_i, eph_r)

        peer_cert, peer_sig = _unpack(_decrypt(key_i2r, _recv(sock)))
        peer_email, peer_public = verify_cert(peer_cert)
        _require_signature(peer_public, peer_sig, handshake_transcript(eph_i, eph_r, "initiator"))
        _require_contact(is_contact, peer_email)

        signature = sign(private_key_pem, handshake_transcript(eph_i, eph_r, "responder"))
        _send(sock, encrypt(key_r2i, _pack(cert_pem, signature)))

        return Session(peer_email, send_key=key_r2i, recv_key=key_i2r)
    finally:
        sock.settimeout(previous_timeout)


def _send(sock, data):
    sock.settimeout(HANDSHAKE_TIMEOUT)
    send_msg(sock, data)


def _recv(sock):
    return recv_msg(sock, max_len=HANDSHAKE_MAX_MSG, timeout=HANDSHAKE_TIMEOUT)


def _check_ephemeral(eph):
    if len(eph) != EPHEMERAL_LEN:
        raise HandshakeError("Bad ephemeral key length")


def _decrypt(key, blob):
    try:
        return decrypt(key, blob)
    except (InvalidTag, ValueError) as e:
        raise HandshakeError("Handshake message failed authentication") from e


def _pack(cert_pem, signature):
    return len(cert_pem).to_bytes(CERT_LEN_BYTES, "big") + cert_pem + signature


def _unpack(data):
    if len(data) < CERT_LEN_BYTES:
        raise HandshakeError("Truncated handshake message")
    cert_len = int.from_bytes(data[:CERT_LEN_BYTES], "big")
    end = CERT_LEN_BYTES + cert_len
    if cert_len == 0 or len(data) <= end:
        raise HandshakeError("Malformed handshake message")
    return data[CERT_LEN_BYTES:end], data[end:]


def _require_signature(public_key, signature, transcript):
    if not verify_signature(public_key, signature, transcript):
        raise HandshakeError("Invalid handshake signature")


def _require_contact(is_contact, email):
    if not is_contact(email):
        raise HandshakeError("Peer is not a contact")
