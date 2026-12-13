import os

from contacts import ContactsTamperedError, add_contact, load_contacts
from discovery import list_contacts
from send import send_file
from validation import is_valid_email

PROMPT = "secure_drop> "
HELP_TEXT = (
    '  "add"  -> Add a new contact\n'
    '  "list" -> List all online contacts\n'
    '  "send" -> Transfer file to contact\n'
    '  "exit" -> Exit SecureDrop'
)
SEND_USAGE = "Usage: send <email address> <file path>"
CORRUPTED_MESSAGE = "Contact list is corrupted or has been tampered with."

def run_menu(enc_key, listener, broker):
    print("Welcome to SecureDrop.")
    print('Type "help" For Commands.')
    print()
    while True:
        try:
            line = broker.read_line(PROMPT)
            if line is None:
                continue  # that line answered a pending question
            line = line.strip()
            if not line:
                continue
            command = line.split(None, 1)[0].lower()
            if command == "exit":
                break
            _dispatch(command, line, enc_key, listener)
        except (EOFError, KeyboardInterrupt):
            print()
            break
    print("Exiting SecureDrop.")

def _dispatch(command, line, enc_key, listener):
    if command == "help":
        print(HELP_TEXT)
    elif command == "add":
        _add(enc_key)
    elif command == "list":
        _list(enc_key, listener)
    elif command == "send":
        _send(line, enc_key, listener)
    else:
        print('Unknown command. Type "help" for commands.')

def _add(enc_key):
    add_contact(enc_key)

def _list(enc_key, listener):
    try:
        contacts = load_contacts(enc_key)
    except ContactsTamperedError:
        print(CORRUPTED_MESSAGE)
        return
    list_contacts(listener, contacts)

def _send(line, enc_key, listener):
    parts = line.split(None, 2)
    if len(parts) != 3:
        print(SEND_USAGE)
        return
    email = parts[1].lower()
    path = os.path.expanduser(parts[2].strip().strip("'\""))

    if not is_valid_email(email):
        print("Invalid email address.")
        return
    if not os.path.isfile(path) or not os.access(path, os.R_OK):
        print("File not found or not readable.")
        return
    try:
        contacts = load_contacts(enc_key)
    except ContactsTamperedError:
        print(CORRUPTED_MESSAGE)
        return
    if email not in contacts:
        print(f"{email} is not in your contacts.")
        return
    send_file(listener, email, path)
