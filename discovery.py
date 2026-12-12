import json
import socket
import threading
from contacts import load_contacts, ContactsTamperedError

DISCOVERY_PORT = 50000
BROADCAST_ADDR = "<broadcast>"  # 255.255.255.255
LIST_TIMEOUT = 1.0              # Timeout in seconds for replies
MAX_MSG = 4096



def start_listener(my_email, enc_key):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    try:
        sock.bind(("", DISCOVERY_PORT))
    except OSError as e:
        print(f"Warning: Could not listen on port {DISCOVERY_PORT}: ({e}). Contacts will not see you online.")
        return
    
    # Deamon is set to True so that the thread ends with the program, so exit will still work
    threading.Thread(target=listen_for_disc, args=(sock, my_email, enc_key), daemon=True).start()



def listen_for_disc(sock, my_email, enc_key):
    while True:
        data, addr = sock.recvfrom(MAX_MSG)
        msg = _parse(data)

        if not msg or msg.get("type") != "hello":
            continue
        sender = msg.get("email")
        if sender == my_email:
            continue  # our own broadcast, so it get ignored
        try:
            contacts = load_contacts(enc_key)  # reload contacts each time in case they have changed since last login
        except ContactsTamperedError:
            continue
        if sender in contacts:
            reply = json.dumps({"type": "here", "email": my_email}).encode("utf-8")
            sock.sendto(reply, addr)  # reply to the sender only


def find_online_contacts(my_email, enc_key):
    contacts = load_contacts(enc_key)
    online = {}

    if not contacts:
        return contacts, online
    
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(LIST_TIMEOUT)
        hello_msg = json.dumps({"type": "hello", "email": my_email}).encode("utf-8")
        sock.sendto(hello_msg, (BROADCAST_ADDR, DISCOVERY_PORT))

        while True:
            try:
                data, addr = sock.recvfrom(MAX_MSG)
            except socket.timeout:
                break
            msg = _parse(data)
            if msg and msg.get("type") == "here" and msg.get("email") in contacts: online[msg["email"]] = addr[0]
    return contacts, online


def list_contacts(my_email, enc_key):
    try:
        contacts, online = find_online_contacts(my_email, enc_key)
    except ContactsTamperedError:
        print("Contact list is corrupted or has been tampered with.")
        return
    except OSError as e:
        print(f"Network Error: {e}")
        return
    
    if not online:
        print("No contacts online.")
        return
    print("The following contacts are online:")
    for email in sorted(online):
        print(f" * {contacts[email]} <{email}>")


def _parse(data):
    try:
        msg = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return msg if isinstance(msg, dict) else None
 