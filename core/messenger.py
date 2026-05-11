"""End-to-end SecureChat message flow."""

from SecureChat.algorithms import elgamal, rc4
from SecureChat.core import key_manager, storage


class User:
    """SecureChat user account with keys and certificate."""

    def __init__(self, user_id, public_key, private_key, certificate, storage_key):
        """Create a user account object.

        Parameters:
            user_id (str): User identifier.
            public_key (tuple): ElGamal public key.
            private_key (tuple): ElGamal private key.
            certificate (dict): CA-issued certificate.
            storage_key (bytes): Blowfish local storage key.
        Returns:
            None.
        Cryptographic step:
            Holds asymmetric identity keys and symmetric at-rest key.
        """
        self.user_id = user_id
        self.public_key = public_key
        self.private_key = private_key
        self.certificate = certificate
        self.storage_key = storage_key
        self.keys = key_manager.KeyManager()


class Messenger:
    """Coordinate CA verification, ElGamal, RC4, and Blowfish storage."""

    def __init__(self, server, certificate_authority):
        """Create a messenger bound to a relay server and CA.

        Parameters:
            server: Server-like object with registry and route methods.
            certificate_authority: CertificateAuthority instance.
        Returns:
            None.
        Cryptographic step:
            Connects identity verification to message encryption.
        """
        self.server = server
        self.ca = certificate_authority

    def send_message(self, sender, receiver, plaintext):
        """Send an end-to-end encrypted message.

        Parameters:
            sender (User): Sender account.
            receiver (str): Receiver user id.
            plaintext (str): Message text.
        Returns:
            dict: Encrypted package sent to the server.
        Cryptographic step:
            Verifies receiver cert, ElGamal-encrypts K, RC4-encrypts message,
            and Blowfish-encrypts local sent history.
        """
        receiver_key = self.server.get_public_key(receiver)
        receiver_cert = self.server.get_certificate(receiver)
        if not self.ca.verify_certificate(receiver_cert):
            raise ValueError("receiver certificate is invalid")

        session_key = sender.keys.next_session_key()
        encrypted_k = elgamal.encrypt_session_key(session_key, receiver_key)
        rc4_key = key_manager.int_to_key_bytes(session_key)
        rc4_ciphertext = rc4.encrypt(plaintext, rc4_key)
        package = {
            "encrypted_K": encrypted_k,
            "rc4_ciphertext": rc4_ciphertext,
            "sender_cert": sender.certificate,
        }
        self.server.route_message(sender.user_id, receiver, package)
        storage.save_message(sender.user_id, f"To {receiver}: {plaintext}", sender.storage_key)
        return package

    def receive_message(self, receiver, package):
        """Receive and decrypt an encrypted package.

        Parameters:
            receiver (User): Receiver account.
            package (dict): Package containing encrypted_K, rc4_ciphertext, sender_cert.
        Returns:
            str: Decrypted plaintext.
        Cryptographic step:
            Verifies sender cert, ElGamal-decrypts K, RC4-decrypts message,
            and Blowfish-encrypts received history.
        """
        if not self.ca.verify_certificate(package["sender_cert"]):
            raise ValueError("sender certificate is invalid")
        session_key = elgamal.decrypt_session_key(package["encrypted_K"], receiver.private_key)
        plaintext = rc4.decrypt(package["rc4_ciphertext"], key_manager.int_to_key_bytes(session_key))
        sender_id = package["sender_cert"]["user_id"]
        storage.save_message(receiver.user_id, f"From {sender_id}: {plaintext}", receiver.storage_key)
        return plaintext


def create_user(user_id, ca, server, bits=256):
    """Create keys, certificate, storage key, and register a user.

    Parameters:
        user_id (str): User identifier.
        ca: CertificateAuthority instance.
        server: SecureChatServer instance.
        bits (int): ElGamal modulus size.
    Returns:
        User: Registered user object.
    Cryptographic step:
        Account registration and CA certificate issuance.
    """
    public_key, private_key = elgamal.generate_keys(bits)
    certificate = ca.issue_certificate(user_id, public_key)
    storage_key = key_manager.generate_storage_key()
    user = User(user_id, public_key, private_key, certificate, storage_key)
    server.register_user(user_id, public_key, certificate)
    return user

