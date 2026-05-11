"""Interactive command-line SecureChat client."""

from SecureChat.ca.certificate import CertificateAuthority
from SecureChat.core import messenger, storage
from SecureChat.network.server import SecureChatServer

CLIENT_KEY_BITS = 256


def start_chat_cli():
    """Start an interactive SecureChat command-line client.

    Parameters:
        None.
    Returns:
        None.
    Cryptographic step:
        Drives registration, key exchange, encrypted sends, and history reads.
    """
    ca = CertificateAuthority()
    server = SecureChatServer()
    msg = messenger.Messenger(server, ca)
    current_user = None
    users = {}
    print("SecureChat CLI. Commands: register, login, send, inbox, users, keys, exit")
    while True:
        try:
            command = input("securechat> ").strip().lower()
            if command == "register":
                user_id = input("user id: ").strip()
                current_user = messenger.create_user(user_id, ca, server, CLIENT_KEY_BITS)
                users[user_id] = current_user
                print(f"registered {user_id}")
            elif command == "login":
                user_id = input("user id: ").strip()
                current_user = users.get(user_id)
                print("logged in" if current_user else "user exists only in this demo session")
            elif command == "send":
                if current_user is None:
                    print("login or register first")
                    continue
                receiver = input("to: ").strip()
                text = input("message: ")
                msg.send_message(current_user, receiver, text)
                print("sent encrypted package")
            elif command == "inbox":
                if current_user is None:
                    print("login or register first")
                    continue
                for package in server.fetch_inbox(current_user.user_id):
                    print(msg.receive_message(current_user, package))
                print("history:")
                for item in storage.load_history(current_user.user_id, current_user.storage_key):
                    print(" ", item)
            elif command == "users":
                print(", ".join(server.list_online_users()))
            elif command == "keys":
                if current_user:
                    print("public key:", current_user.public_key)
                    print("private key x:", current_user.private_key[2])
                else:
                    print("login or register first")
            elif command == "exit":
                break
            else:
                print("commands: register, login, send, inbox, users, keys, exit")
        except Exception as exc:
            print(f"error: {exc}")

