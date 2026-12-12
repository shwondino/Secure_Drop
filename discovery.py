import os
import socket
import threading
import time

import handshake
from contacts import ContactsTamperedError
from crypto_functions import HandshakeError
from handshake import run_initiator, run_responder

DISCOVERY_PORT = 50000
DEFAULT_BROADCAST = "255.255.255.255"
BROADCAST_ENV = "SECUREDROP_BROADCAST"
HELLO_MARKER = b"SDHELLO1"
HERE_MARKER = b"SDHERE01"
ID_LEN = 16
PORT_LEN = 2
HELLO_LEN = len(HELLO_MARKER) + ID_LEN
HERE_LEN = len(HERE_MARKER) + ID_LEN + PORT_LEN
RECV_SIZE = 512
POLL_INTERVAL = 0.5
LIST_TIMEOUT = 1.0
LIST_DEADLINE = 10.0
MAX_REPLIES = 32
MAX_CONCURRENT_HANDSHAKES = 16
TCP_BACKLOG = 16
JOIN_TIMEOUT = 2.0


class Listener:
    def __init__(self, cert_pem, private_key_pem, is_contact, on_session, udp_sock, tcp_sock):
        self.instance_id = os.urandom(ID_LEN)
        self.cert_pem = cert_pem
        self.private_key_pem = private_key_pem
        self.is_contact = is_contact
        self.on_session = on_session
        self.udp_sock = udp_sock
        self.tcp_sock = tcp_sock
        self.tcp_port = tcp_sock.getsockname()[1]
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT_HANDSHAKES)
        self.stop_event = threading.Event()
        self.threads = []

    def close(self):
        self.stop_event.set()
        self.udp_sock.close()
        self.tcp_sock.close()
        for thread in self.threads:
            thread.join(JOIN_TIMEOUT)


def start_listener(cert_pem, private_key_pem, is_contact, on_session=None):
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        udp_sock.bind(("", DISCOVERY_PORT))
        udp_sock.settimeout(POLL_INTERVAL)

        tcp_sock.bind(("", 0))
        tcp_sock.listen(TCP_BACKLOG)
        tcp_sock.settimeout(POLL_INTERVAL)
    except OSError:
        udp_sock.close()
        tcp_sock.close()
        raise

    listener = Listener(cert_pem, private_key_pem, is_contact, on_session, udp_sock, tcp_sock)
    for target in (_udp_loop, _tcp_loop):
        thread = threading.Thread(target=target, args=(listener,), daemon=True)
        thread.start()
        listener.threads.append(thread)
    return listener


def _socket_closed(listener, sock):
    return listener.stop_event.is_set() or sock.fileno() == -1


def _udp_loop(listener):
    while not listener.stop_event.is_set():
        try:
            data, addr = listener.udp_sock.recvfrom(RECV_SIZE)
        except socket.timeout:
            continue
        except OSError:
            if _socket_closed(listener, listener.udp_sock):
                break
            continue

        if len(data) != HELLO_LEN or not data.startswith(HELLO_MARKER):
            continue
        hello_id = data[len(HELLO_MARKER):]
        if hello_id == listener.instance_id:
            continue

        reply = HERE_MARKER + hello_id + listener.tcp_port.to_bytes(PORT_LEN, "big")
        try:
            listener.udp_sock.sendto(reply, addr)
        except OSError:
            continue


def _tcp_loop(listener):
    while not listener.stop_event.is_set():
        try:
            conn, _ = listener.tcp_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            if _socket_closed(listener, listener.tcp_sock):
                break
            continue

        if not listener.slots.acquire(blocking=False):
            conn.close()
            continue
        conn.settimeout(None)
        threading.Thread(target=_serve_connection, args=(listener, conn), daemon=True).start()


def _serve_connection(listener, conn):
    try:
        session = run_responder(conn, listener.cert_pem, listener.private_key_pem, listener.is_contact)
        if listener.on_session is not None:
            listener.on_session(session, conn)
    except (HandshakeError, ContactsTamperedError, OSError):
        pass
    finally:
        conn.close()
        listener.slots.release()


def _parse_here(data, instance_id):
    if len(data) != HERE_LEN or not data.startswith(HERE_MARKER):
        return None
    echoed_id = data[len(HERE_MARKER):len(HERE_MARKER) + ID_LEN]
    if echoed_id != instance_id:
        return None
    port = int.from_bytes(data[-PORT_LEN:], "big")
    return port or None


def _broadcast_and_collect(instance_id):
    target = os.environ.get(BROADCAST_ENV, DEFAULT_BROADCAST)
    candidates = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(HELLO_MARKER + instance_id, (target, DISCOVERY_PORT))

        deadline = time.monotonic() + LIST_TIMEOUT
        while len(candidates) < MAX_REPLIES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(RECV_SIZE)
            except socket.timeout:
                break
            port = _parse_here(data, instance_id)
            if port is None:
                continue
            candidate = (addr[0], port)
            if candidate not in candidates:
                candidates.append(candidate)
    return candidates


def _probe(listener, address):
    with socket.create_connection(address, timeout=handshake.HANDSHAKE_TIMEOUT) as conn:
        return run_initiator(conn, listener.cert_pem, listener.private_key_pem, listener.is_contact)


def find_online_contacts(listener):
    candidates = _broadcast_and_collect(listener.instance_id)
    online = {}
    deadline = time.monotonic() + LIST_DEADLINE
    for address in candidates:
        if time.monotonic() >= deadline:
            break
        try:
            session = _probe(listener, address)
        except (HandshakeError, OSError):
            continue
        online.setdefault(session.peer_email, address)
    return online


def list_contacts(listener, contacts):
    if not contacts:
        print("No contacts online.")
        return {}
    try:
        online = find_online_contacts(listener)
    except ContactsTamperedError:
        print("Contact list is corrupted or has been tampered with.")
        return {}
    except OSError as e:
        print(f"Network Error: {e}")
        return {}

    if not online:
        print("No contacts online.")
        return online
    print("The following contacts are online:")
    for email in sorted(online):
        print(f" * {contacts.get(email, email)} <{email}>")
    return online
