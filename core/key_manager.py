"""Session and storage key management for SecureChat."""

import random

SESSION_KEY_BITS = 128
STORAGE_KEY_BYTES = 16
ROTATION_INTERVAL_MESSAGES = 10
BYTE_MASK = 0xFF


class KeyManager:
    """Manage message session keys and automatic rotation."""

    def __init__(self):
        """Create a key manager with a fresh session key.

        Parameters:
            None.
        Returns:
            None.
        Cryptographic step:
            Initializes the symmetric key used by RC4 in transit.
        """
        self.message_count = 0
        self.current_session_key = generate_session_key()

    def next_session_key(self) -> int:
        """Return the current session key and rotate every ten messages.

        Parameters:
            None.
        Returns:
            int: 128-bit session key integer.
        Cryptographic step:
            Session-key rotation for RC4 transport encryption.
        """
        if self.message_count > 0 and self.message_count % ROTATION_INTERVAL_MESSAGES == 0:
            self.current_session_key = rotate_session_key()
        self.message_count += 1
        return self.current_session_key


def generate_session_key() -> int:
    """Generate a random 128-bit integer session key.

    Parameters:
        None.
    Returns:
        int: Random 128-bit integer.
    Cryptographic step:
        Creates the RC4 key transported by ElGamal.
    """
    return random.getrandbits(SESSION_KEY_BITS)


def generate_storage_key() -> bytes:
    """Generate a random 16-byte Blowfish storage key.

    Parameters:
        None.
    Returns:
        bytes: Random 16-byte key.
    Cryptographic step:
        Creates the symmetric key for Blowfish at-rest encryption.
    """
    return bytes(random.randrange(0, BYTE_MASK + 1) for _ in range(STORAGE_KEY_BYTES))


def rotate_session_key() -> int:
    """Generate a replacement session key.

    Parameters:
        None.
    Returns:
        int: New 128-bit session key.
    Cryptographic step:
        Automatic key rotation after the configured message interval.
    """
    return generate_session_key()


def int_to_key_bytes(value: int) -> bytes:
    """Convert a session-key integer to bytes.

    Parameters:
        value (int): Session key integer.
    Returns:
        bytes: Big-endian key bytes.
    Cryptographic step:
        Converts ElGamal integer key material into RC4 key bytes.
    """
    byte_len = max(1, (value.bit_length() + 7) // 8)
    return bytes((value >> (8 * (byte_len - 1 - i))) & BYTE_MASK for i in range(byte_len))

