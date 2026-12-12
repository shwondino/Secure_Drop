import json
from getpass import getpass
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from Crypto.Cipher import AES
from registration import derive_encryption_key
from contacts import add_contact
from discovery import list_contacts


ph = PasswordHasher()



def login():
    with open("data/user.json") as fp:
                user_data = json.load(fp)

    Valid = False
    while(not Valid):
        print("Enter Email Address: ")
        enteredEmail = input().lower().strip()
        print("Enter Password: ")
        enteredPassword = getpass()

        email_valid = True
        password_valid = True

        if enteredEmail != user_data["email"].lower():
            email_valid = False

        try:
            ph.verify(user_data["password_hash"], enteredPassword)
        except VerifyMismatchError:
            password_valid = False

        if email_valid and password_valid:
             Valid = True
        else:
             print("Email and Password Combination Invalid.")

    with open("data/private.enc", "rb") as fp:
        file = fp.read()  # file we wrote the user_data to in secure.py line 41

    salt, nonce, tag, ciphertext = file[0:16], file[16:32], file[32:48], file[48:]  # each component is 16 bytes long in the file

    enc_key = derive_encryption_key(enteredPassword, salt)
    cipher = AES.new(enc_key, AES.MODE_GCM, nonce=nonce)
    private_key = cipher.decrypt_and_verify(ciphertext, tag)  # rebuild enc_key in order to rebuild cipher and return it along with private key for use in menu() function

    del enteredPassword
    return enteredEmail, private_key, enc_key
    



def menu(user_email, private_key, enc_key):
    print("Welcome to Secure Drop.")
    while(True):
        print("Type \"help\" For Commands.")
        userInput = input().strip()

        match userInput:
            case "help":
                print('\t"add"\t -> Add a new contact\n'
                '\t"list"\t -> List all online contacts\n'
                '\t"send"\t -> Transfer file to contact\n'
                '\t"exit"\t -> Exit SecureDrop\n')
            case "add":
                print("adding")
                add_contact(enc_key)
            case "list":
                print("listing")
                list_contacts(user_email, enc_key)
            case "send":
                print("sending")
                #MILESTONE 5 IMPLEMENTATION
            case "exit":
                print("Exiting SecureDrop.")
                exit(0)
            case _:
                print("Unknown command. Type \"help\" for commands.")
