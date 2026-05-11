"""SecureChat entry point."""

import os
import sys

if __package__ is None or __package__ == "":
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from SecureChat.algorithms import elgamal, rc4
from SecureChat.ca.certificate import CertificateAuthority
from SecureChat.client.chat import start_chat_cli
from SecureChat.core import key_manager, messenger, storage
from SecureChat.network.server import SecureChatServer, start_socket_server
from SecureChat.tests import test_blowfish, test_elgamal, test_performance, test_rc4
from SecureChat.web_app import start_web_app

DEMO_BITS = 256
DEMO_MESSAGE = "Hello Bob, this is a secret message"


def _hex_spaced(data: bytes) -> str:
    """Format bytes as spaced hexadecimal.

    Parameters:
        data (bytes): Bytes to format.
    Returns:
        str: Hex bytes separated by spaces.
    Cryptographic step:
        Display helper for RC4 and Blowfish ciphertext.
    """
    return " ".join(f"{byte:02x}" for byte in data)


def run_all_tests():
    """Run algorithm tests and performance benchmarks.

    Parameters:
        None.
    Returns:
        bool: True if all tests pass.
    Cryptographic step:
        Verifies all implemented cryptographic components.
    """
    results = [
        test_rc4.run_tests(),
        test_blowfish.run_tests(),
        test_elgamal.run_tests(),
        test_performance.run_tests(),
    ]
    ok = all(results)
    print("All tests: PASS" if ok else "All tests: FAIL")
    return ok


def run_demo():
    """Run a complete Alice-to-Bob SecureChat demo.

    Parameters:
        None.
    Returns:
        None.
    Cryptographic step:
        Demonstrates CA registration, ElGamal key exchange, RC4 transit
        encryption, and Blowfish at-rest storage.
    """
    ca = CertificateAuthority(DEMO_BITS)
    server = SecureChatServer()
    msg = messenger.Messenger(server, ca)

    print("[REGISTRATION]")
    print("Alice generates ElGamal keys...")
    alice = messenger.create_user("alice", ca, server, DEMO_BITS)
    print(f"  Public key (p, g, y): {alice.public_key}")
    print(f"  Private key x: {alice.private_key[2]}")
    print("CA issues certificate for Alice [OK]")
    print("Bob generates ElGamal keys...")
    bob = messenger.create_user("bob", ca, server, DEMO_BITS)
    print(f"  Public key (p, g, y): {bob.public_key}")
    print(f"  Private key x: {bob.private_key[2]}")
    print("CA issues certificate for Bob [OK]")

    print("\n[KEY EXCHANGE]")
    session_key = alice.keys.next_session_key()
    encrypted_k = elgamal.encrypt_session_key(session_key, bob.public_key)
    print(f"Alice generates session key K = {session_key}")
    print("ElGamal encrypts K with Bob's public key...")
    print(f"  Encrypted K: (c1={encrypted_k[0]}, c2={encrypted_k[1]})")

    print("\n[MESSAGE ENCRYPTION - RC4]")
    rc4_key = key_manager.int_to_key_bytes(session_key)
    rc4_ciphertext = rc4.encrypt(DEMO_MESSAGE, rc4_key)
    print(f'Plaintext: "{DEMO_MESSAGE}"')
    print(f"Session key K: {session_key}")
    print(f"RC4 Ciphertext (hex): {_hex_spaced(rc4_ciphertext)}")

    package = {
        "encrypted_K": encrypted_k,
        "rc4_ciphertext": rc4_ciphertext,
        "sender_cert": alice.certificate,
    }
    server.route_message("alice", "bob", package)
    storage.save_message("alice", f"To bob: {DEMO_MESSAGE}", alice.storage_key)

    print("\n[MESSAGE STORAGE - BLOWFISH]")
    storage_ciphertext = storage.save_message("bob", f"From alice: {DEMO_MESSAGE}", bob.storage_key)
    print("Blowfish encrypts message for storage...")
    print(f"  Storage ciphertext (hex): {_hex_spaced(storage_ciphertext)}")
    print("  Saved to: data/bob_messages.dat")

    print("\n[DECRYPTION]")
    print("Bob receives encrypted package")
    received = server.fetch_inbox("bob")[0]
    decrypted_k = elgamal.decrypt_session_key(received["encrypted_K"], bob.private_key)
    plaintext = rc4.decrypt(received["rc4_ciphertext"], key_manager.int_to_key_bytes(decrypted_k))
    print(f"ElGamal decrypts session key K = {decrypted_k} [OK]")
    print(f'RC4 decrypts message: "{plaintext}" [OK]')
    print("\n[MESSENGER FLOW CHECK]")
    msg.send_message(alice, "bob", "Second encrypted message through Messenger")
    second = server.fetch_inbox("bob")[0]
    print(f'Bob reads: "{msg.receive_message(bob, second)}" [OK]')


def main(argv=None):
    """Dispatch SecureChat modes.

    Parameters:
        argv (list): Command-line arguments.
    Returns:
        int: Process exit code.
    Cryptographic step:
        Entry point for server, client, test, and demo modes.
    """
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print("Usage: python main.py server|client|web|test|demo")
        return 1
    mode = args[0].lower()
    if mode == "server":
        start_socket_server()
    elif mode == "client":
        start_chat_cli()
    elif mode == "web":
        start_web_app()
    elif mode == "test":
        return 0 if run_all_tests() else 1
    elif mode == "demo":
        run_demo()
    else:
        print("Usage: python main.py server|client|web|test|demo")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
