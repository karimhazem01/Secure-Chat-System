"""Simple SecureChat relay server.

The server stores public keys and relays opaque encrypted packages. It never
decrypts RC4 ciphertext or ElGamal-encrypted session keys.
"""

import socket

HOST = "127.0.0.1"
PORT = 5050
BUFFER_SIZE = 4096
ENCODING = "utf-8"


class SecureChatServer:
    """In-memory user registry and message router."""

    def __init__(self):
        """Initialize server registries.

        Parameters:
            None.
        Returns:
            None.
        Cryptographic step:
            Stores public identity data without plaintext message access.
        """
        self.users = {}
        self.inboxes = {}

    def register_user(self, user_id, public_key, certificate):
        """Register a user's public key and certificate.

        Parameters:
            user_id (str): User identifier.
            public_key (tuple): ElGamal public key.
            certificate (dict): CA certificate.
        Returns:
            bool: True when registration succeeds.
        Cryptographic step:
            Publishes the public key used for ElGamal session-key exchange.
        """
        self.users[user_id] = {"public_key": public_key, "certificate": certificate}
        self.inboxes.setdefault(user_id, [])
        return True

    def get_public_key(self, user_id) -> tuple:
        """Return a registered user's public key.

        Parameters:
            user_id (str): User identifier.
        Returns:
            tuple: ElGamal public key.
        Cryptographic step:
            Retrieves the key used to encrypt an RC4 session key.
        """
        return self.users[user_id]["public_key"]

    def get_certificate(self, user_id) -> dict:
        """Return a registered user's certificate.

        Parameters:
            user_id (str): User identifier.
        Returns:
            dict: Certificate.
        Cryptographic step:
            Retrieves the identity certificate needed before key exchange.
        """
        return self.users[user_id]["certificate"]

    def route_message(self, sender, receiver, package):
        """Route an encrypted message package.

        Parameters:
            sender (str): Sender id.
            receiver (str): Receiver id.
            package (dict): Opaque encrypted package.
        Returns:
            bool: True if queued.
        Cryptographic step:
            Relays end-to-end encrypted data without decryption.
        """
        if receiver not in self.inboxes:
            raise ValueError("receiver is not online")
        wrapped = dict(package)
        wrapped["sender"] = sender
        wrapped["receiver"] = receiver
        self.inboxes[receiver].append(wrapped)
        return True

    def list_online_users(self) -> list:
        """List online registered users.

        Parameters:
            None.
        Returns:
            list: User ids.
        Cryptographic step:
            Public routing metadata only.
        """
        return sorted(self.users.keys())

    def fetch_inbox(self, user_id) -> list:
        """Fetch and clear queued packages for a user.

        Parameters:
            user_id (str): User identifier.
        Returns:
            list: Encrypted message packages.
        Cryptographic step:
            Moves opaque ciphertext packages to the recipient.
        """
        packages = self.inboxes.get(user_id, [])
        self.inboxes[user_id] = []
        return packages


_server = SecureChatServer()


def register_user(user_id, public_key, certificate):
    """Register a user with the default relay server.

    Parameters:
        user_id (str): User id.
        public_key (tuple): Public key.
        certificate (dict): CA certificate.
    Returns:
        bool: Registration result.
    Cryptographic step:
        Server-side public-key publication.
    """
    return _server.register_user(user_id, public_key, certificate)


def get_public_key(user_id) -> tuple:
    """Get a user's public key from the default server.

    Parameters:
        user_id (str): User id.
    Returns:
        tuple: Public key.
    Cryptographic step:
        Public-key lookup before ElGamal encryption.
    """
    return _server.get_public_key(user_id)


def route_message(sender, receiver, package):
    """Route a package through the default server.

    Parameters:
        sender (str): Sender id.
        receiver (str): Receiver id.
        package (dict): Encrypted package.
    Returns:
        bool: Routing result.
    Cryptographic step:
        End-to-end encrypted relay.
    """
    return _server.route_message(sender, receiver, package)


def list_online_users() -> list:
    """List users on the default server.

    Parameters:
        None.
    Returns:
        list: Online users.
    Cryptographic step:
        Routing metadata.
    """
    return _server.list_online_users()


def start_socket_server(host: str = HOST, port: int = PORT):
    """Start a small text socket server.

    Parameters:
        host (str): Bind host.
        port (int): Bind port.
    Returns:
        None.
    Cryptographic step:
        Demonstrates that the network layer only handles text commands.
    """
    print(f"SecureChat relay listening on {host}:{port}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.listen()
        while True:
            conn, addr = sock.accept()
            with conn:
                conn.sendall(b"SecureChat relay ready. Commands: USERS or EXIT\n")
                while True:
                    data = conn.recv(BUFFER_SIZE)
                    if not data:
                        break
                    command = data.decode(ENCODING).strip().upper()
                    if command == "USERS":
                        conn.sendall(("Online: " + ", ".join(list_online_users()) + "\n").encode(ENCODING))
                    elif command == "EXIT":
                        conn.sendall(b"Goodbye\n")
                        break
                    else:
                        conn.sendall(b"This demo socket server routes packages through Python APIs.\n")

