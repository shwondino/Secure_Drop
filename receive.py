import hashlib
import hmac
import os
import secrets
import shutil

from cryptography.exceptions import InvalidTag

from contacts import ContactsTamperedError, load_contacts
from crypto_functions import decrypt, encrypt, recv_msg, send_msg
from transfer_protocol import (
    ACCEPT, ACCEPT_AAD, ACK_AAD, ACK_FAIL, ACK_OK, DECLINE, DIGEST_FRAME, HEADER_AAD,
    HEADER_MAX_FRAME, MAX_CHUNK_FRAME, MAX_NAME_BYTES, NAME_LEN_BYTES, SEQ_LEN, SEQ_MOD,
    SIZE_LEN, TransferError,
)

HEADER_TIMEOUT = 10.0
CHUNK_TIMEOUT = 30.0
SEND_TIMEOUT = 30.0
ACCEPT_PROMPT_TIMEOUT = 45.0     # these two must add up to less than ACCEPT_TIMEOUT
DIRECTORY_PROMPT_TIMEOUT = 45.0  # in transfer_protocol.py (the sender's wait)
MAX_FILE_SIZE = 4 * 1024 ** 3
FREE_SPACE_MARGIN = 1024 ** 2

O_BINARY = getattr(os, "O_BINARY", 0)
BAD_NAME_CHARS = set('<>:"|?*')
RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL",
                  *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def make_receiver(enc_key, broker):
    """Returns the on_session(session, conn) callback for start_listener."""
    def on_session(session, conn):
        try:
            _handle(session, conn, enc_key, broker)
        except Exception as e:
            broker.notify(f"Unexpected error while receiving a file: {e}")
    return on_session


def _handle(session, conn, enc_key, broker):
    try:
        plain = decrypt(session.recv_key,
                        recv_msg(conn, max_len=HEADER_MAX_FRAME, timeout=HEADER_TIMEOUT),
                        HEADER_AAD)
        seq, size, raw_name = _parse_header(plain)
    except (OSError, InvalidTag, ValueError, TransferError):
        return  # a list probe that just closed, a stalled peer, or garbage

    peer = session.peer_email
    try:
        contacts = load_contacts(enc_key)
    except ContactsTamperedError:
        _reply(conn, session.send_key, ACCEPT_AAD, DECLINE)
        return
    label = f"{contacts.get(peer, peer)} <{peer}>"

    try:
        name = _clean_name(raw_name)
        if size > MAX_FILE_SIZE:
            raise TransferError("file is too large")
    except TransferError as e:
        _reply(conn, session.send_key, ACCEPT_AAD, DECLINE)
        broker.notify(f"Declined a transfer from {label}: {e}.")
        return

    answer = broker.ask(f"Contact '{label}' is sending a file ({_human(size)}). Accept (y/n)? ",
                        ACCEPT_PROMPT_TIMEOUT, _validate_yes_no)
    if answer is None or answer.lower() != "y":
        _reply(conn, session.send_key, ACCEPT_AAD, DECLINE)
        if answer is None:
            broker.notify("Transfer request timed out and was declined.")
        return

    directory = _ask_directory(broker)
    if directory is None:
        _reply(conn, session.send_key, ACCEPT_AAD, DECLINE)
        broker.notify("No save directory chosen. Transfer declined.")
        return
    try:
        free = shutil.disk_usage(directory).free
    except OSError:
        free = 0
    if free < size + FREE_SPACE_MARGIN:
        _reply(conn, session.send_key, ACCEPT_AAD, DECLINE)
        broker.notify(f"Not enough free space in {directory}. Transfer declined.")
        return

    _reply(conn, session.send_key, ACCEPT_AAD, ACCEPT)
    try:
        path = _receive_file(session, conn, directory, name, size, seq)
    except (OSError, InvalidTag, ValueError, TransferError) as e:
        _reply(conn, session.send_key, ACK_AAD, ACK_FAIL)
        broker.notify(f"Transfer from {label} failed: {_describe(e)}")
        return

    _reply(conn, session.send_key, ACK_AAD, ACK_OK)
    broker.notify(f"Received '{name}' from {label}. Saved to {path}")


def _receive_file(session, conn, directory, name, size, seq):
    part = os.path.join(directory, f".securedrop-{secrets.token_hex(8)}.part")
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_BINARY, 0o600)
    final = None
    try:
        digest = hashlib.sha256()
        received = 0
        with os.fdopen(fd, "wb") as out:
            while received < size:
                chunk = _recv_decrypt(conn, session, MAX_CHUNK_FRAME, seq)
                if not chunk or received + len(chunk) > size:
                    raise TransferError("unexpected amount of data")
                out.write(chunk)
                digest.update(chunk)
                received += len(chunk)
                seq = (seq + 1) % SEQ_MOD

            sent_digest = _recv_decrypt(conn, session, DIGEST_FRAME, seq)
            if not hmac.compare_digest(sent_digest, digest.digest()):
                raise TransferError("the received file does not match the file sent")
            out.flush()
            os.fsync(out.fileno())

        final = _reserve(directory, name)
        os.replace(part, final)
        part = None
        return final
    except BaseException:
        if final is not None and part is not None:
            _remove(final)
        raise
    finally:
        if part is not None:
            _remove(part)


def _recv_decrypt(conn, session, max_len, seq):
    blob = recv_msg(conn, max_len=max_len, timeout=CHUNK_TIMEOUT)
    return decrypt(session.recv_key, blob, seq.to_bytes(SEQ_LEN, "big"))


def _reserve(directory, name):
    """Atomically claim a file name, adding (1), (2)... instead of overwriting anything."""
    stem, ext = os.path.splitext(name)
    for i in range(1000):
        candidate = name if i == 0 else f"{stem} ({i}){ext}"
        path = os.path.join(directory, candidate)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_BINARY, 0o600)
        except FileExistsError:
            continue
        os.close(fd)
        return path
    raise TransferError("could not find a free file name")


def _parse_header(data):
    fixed = SEQ_LEN + SIZE_LEN + NAME_LEN_BYTES
    if len(data) < fixed:
        raise TransferError("truncated header")
    seq = int.from_bytes(data[:SEQ_LEN], "big")
    size = int.from_bytes(data[SEQ_LEN:SEQ_LEN + SIZE_LEN], "big")
    name_len = int.from_bytes(data[SEQ_LEN + SIZE_LEN:fixed], "big")
    raw = data[fixed:]
    if name_len == 0 or name_len > MAX_NAME_BYTES or len(raw) != name_len:
        raise TransferError("malformed header")
    return seq, size, raw


def _clean_name(raw):
    """Reduce a peer-supplied name to a safe single file name, or raise TransferError."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise TransferError("file name is not valid text")
    if any(not ch.isprintable() for ch in text):
        raise TransferError("file name contains control characters")
    name = text.replace("\\", "/").split("/")[-1]
    if name in ("", ".", ".."):
        raise TransferError("file name is not usable")
    if any(ch in BAD_NAME_CHARS for ch in name):
        raise TransferError("file name contains characters that are not allowed")
    if name != name.rstrip(" ."):
        raise TransferError("file name ends with a space or dot")
    if name.split(".")[0].strip().upper() in RESERVED_NAMES:
        raise TransferError("file name is reserved by the operating system")
    if len(name.encode("utf-8")) > MAX_NAME_BYTES:
        raise TransferError("file name is too long")
    return name


def _ask_directory(broker):
    default = _default_directory()
    chosen = []

    def validate(answer):
        path = os.path.abspath(os.path.expanduser(answer.strip("'\"") or default))
        if not os.path.isdir(path):
            return "That directory does not exist."
        if not os.access(path, os.W_OK):
            return "That directory is not writable."
        chosen.append(path)
        return None

    answer = broker.ask(f"Save to directory [{default}]: ", DIRECTORY_PROMPT_TIMEOUT, validate)
    return chosen[-1] if answer is not None and chosen else None


def _default_directory():
    downloads = os.path.join(os.path.expanduser("~"), "Downloads")
    return downloads if os.path.isdir(downloads) else os.path.expanduser("~")


def _validate_yes_no(answer):
    return None if answer.lower() in ("y", "n") else "Please enter y or n."


def _reply(conn, key, aad, payload):
    try:
        conn.settimeout(SEND_TIMEOUT)
        send_msg(conn, encrypt(key, payload, aad))
    except OSError:
        pass


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def _describe(error):
    if isinstance(error, (InvalidTag, ValueError)):
        return "a message failed authentication (modified, replayed, or out of order)."
    return f"{error}." if str(error) else f"{type(error).__name__}."


def _human(n):
    size = float(n)
    for unit in ("B", "KB", "MB"):
        if size < 1024:
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"
