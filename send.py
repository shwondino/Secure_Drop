import hashlib
import os
import socket

from cryptography.exceptions import InvalidTag

from contacts import ContactsTamperedError
from crypto_functions import HandshakeError, decrypt, encrypt, recv_msg, send_msg
from discovery import find_online_contacts
from handshake import HANDSHAKE_TIMEOUT, run_initiator
from transfer_protocol import (
    ACCEPT, ACCEPT_AAD, ACCEPT_TIMEOUT, ACK_AAD, ACK_OK, CHUNK_SIZE, HEADER_AAD,
    MAX_NAME_BYTES, NAME_LEN_BYTES, SEQ_LEN, SEQ_MOD, SIZE_LEN, SMALL_FRAME,
    TransferDeclined, TransferError,
)

SEND_TIMEOUT = 30.0
ACK_TIMEOUT = 60.0


def send_file(listener, target_email, path):
    name = os.path.basename(path).encode("utf-8")
    if not name or len(name) > MAX_NAME_BYTES:
        print("File name is empty or too long.")
        return False

    try:
        online = find_online_contacts(listener)
    except (ContactsTamperedError, OSError) as e:
        print(f"Could not look for contacts: {e}")
        return False

    address = online.get(target_email)
    if address is None:
        print(f"{target_email} is not online.")
        return False

    try:
        with socket.create_connection(address, timeout=HANDSHAKE_TIMEOUT) as conn:
            session = run_initiator(conn, listener.cert_pem, listener.private_key_pem,
                                    listener.is_contact)
            if session.peer_email != target_email:
                raise HandshakeError("Connected to a different contact than requested")
            conn.settimeout(SEND_TIMEOUT)
            _transfer(conn, session, path, name)
    except TransferDeclined:
        print("Contact has declined the transfer request.")
        return False
    except (HandshakeError, TransferError, ContactsTamperedError, InvalidTag, OSError) as e:
        print(f"Transfer failed: {e}")
        return False

    print("File has been successfully transferred.")
    return True


def _transfer(conn, session, path, name):
    size = os.path.getsize(path)
    seq = int.from_bytes(os.urandom(SEQ_LEN), "big")

    header = (seq.to_bytes(SEQ_LEN, "big")
              + size.to_bytes(SIZE_LEN, "big")
              + len(name).to_bytes(NAME_LEN_BYTES, "big")
              + name)
    send_msg(conn, encrypt(session.send_key, header, HEADER_AAD))

    answer = decrypt(session.recv_key,
                     recv_msg(conn, max_len=SMALL_FRAME, timeout=ACCEPT_TIMEOUT),
                     ACCEPT_AAD)
    if answer != ACCEPT:
        raise TransferDeclined()
    print("Contact has accepted the transfer request.")
    conn.settimeout(SEND_TIMEOUT)

    digest = hashlib.sha256()
    sent = 0
    with open(path, "rb") as fp:
        while True:
            chunk = fp.read(CHUNK_SIZE)
            if not chunk:
                break
            sent += len(chunk)
            if sent > size:
                raise TransferError("File changed while sending")
            digest.update(chunk)
            send_msg(conn, encrypt(session.send_key, chunk, _seq_aad(seq)))
            seq = (seq + 1) % SEQ_MOD

    if sent != size:
        raise TransferError("File changed while sending")

    send_msg(conn, encrypt(session.send_key, digest.digest(), _seq_aad(seq)))

    reply = decrypt(session.recv_key,
                    recv_msg(conn, max_len=SMALL_FRAME, timeout=ACK_TIMEOUT),
                    ACK_AAD)
    if reply != ACK_OK:
        raise TransferError("Receiver reported that the file did not match")


def _seq_aad(seq):
    return seq.to_bytes(SEQ_LEN, "big")
