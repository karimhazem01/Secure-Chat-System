"""Encrypted local message storage using Blowfish at rest."""

import os
from SecureChat.algorithms import blowfish

DATA_DIR = "data"
HEX_CHUNK_SIZE = 2


def _ensure_data_dir() -> None:
    """Create the data directory if it does not exist.

    Parameters:
        None.
    Returns:
        None.
    Cryptographic step:
        Storage helper around Blowfish ciphertext files.
    """
    os.makedirs(DATA_DIR, exist_ok=True)


def _path_for(user_id: str) -> str:
    """Build the message-history path for a user.

    Parameters:
        user_id (str): User identifier.
    Returns:
        str: File path data/{user_id}_messages.dat.
    Cryptographic step:
        Storage path for Blowfish encrypted messages.
    """
    safe_id = "".join(ch for ch in user_id if ch.isalnum() or ch in ("_", "-"))
    return os.path.join(DATA_DIR, f"{safe_id}_messages.dat")


def save_message(user_id, message, storage_key):
    """Encrypt and append a message to local history.

    Parameters:
        user_id (str): Owner of the message history.
        message (str): Plaintext message to store.
        storage_key (bytes): Blowfish storage key.
    Returns:
        bytes: Blowfish ciphertext written to disk.
    Cryptographic step:
        Blowfish at-rest encryption before persistence.
    """
    try:
        _ensure_data_dir()
        ciphertext = blowfish.encrypt(message, storage_key)
        with open(_path_for(user_id), "a", encoding="utf-8") as handle:
            handle.write(ciphertext.hex() + "\n")
        return ciphertext
    except OSError as exc:
        raise RuntimeError(f"could not save message: {exc}") from exc


def load_history(user_id, storage_key):
    """Load and decrypt a user's message history.

    Parameters:
        user_id (str): Owner of the message history.
        storage_key (bytes): Blowfish storage key.
    Returns:
        list: Decrypted plaintext messages.
    Cryptographic step:
        Blowfish at-rest decryption of stored message entries.
    """
    path = _path_for(user_id)
    messages = []
    if not os.path.exists(path):
        return messages
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                clean = line.strip()
                if clean:
                    messages.append(blowfish.decrypt(bytes.fromhex(clean), storage_key))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"could not load history: {exc}") from exc
    return messages

