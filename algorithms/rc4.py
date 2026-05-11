"""RC4 stream cipher implemented from scratch for in-transit messages."""

SBOX_SIZE = 256
BYTE_MASK = 0xFF


def _require_key(key: bytes) -> None:
    """Validate an RC4 key.

    Parameters:
        key (bytes): Secret key bytes.
    Returns:
        None. Raises ValueError on invalid input.
    Cryptographic step:
        Input validation before RC4 KSA.
    """
    if not isinstance(key, bytes) or len(key) == 0:
        raise ValueError("RC4 key must be non-empty bytes")


def ksa(key: bytes) -> list:
    """Run the RC4 Key Scheduling Algorithm.

    Parameters:
        key (bytes): Secret key material.
    Returns:
        list: A permuted S-box containing 256 integers.
    Cryptographic step:
        RC4 KSA initializes S = [0..255] and shuffles it with key bytes.
    """
    _require_key(key)
    s_box = list(range(SBOX_SIZE))
    j = 0
    for i in range(SBOX_SIZE):
        # j = j + S[i] + key[i mod key_length] mod 256
        j = (j + s_box[i] + key[i % len(key)]) % SBOX_SIZE
        s_box[i], s_box[j] = s_box[j], s_box[i]
    return s_box


def prga(S: list):
    """Generate RC4 keystream bytes with PRGA.

    Parameters:
        S (list): Permuted S-box from ksa().
    Returns:
        generator: Infinite generator yielding keystream bytes.
    Cryptographic step:
        RC4 PRGA updates i and j, swaps S entries, and emits K bytes.
    """
    if len(S) != SBOX_SIZE:
        raise ValueError("RC4 S-box must contain 256 entries")
    i = 0
    j = 0
    while True:
        i = (i + 1) % SBOX_SIZE
        j = (j + S[i]) % SBOX_SIZE
        S[i], S[j] = S[j], S[i]
        # K = S[(S[i] + S[j]) mod 256]
        k = S[(S[i] + S[j]) % SBOX_SIZE]
        yield k & BYTE_MASK


def _crypt(data: bytes, key: bytes) -> bytes:
    """XOR bytes with the RC4 keystream.

    Parameters:
        data (bytes): Plaintext or ciphertext bytes.
        key (bytes): Secret key bytes.
    Returns:
        bytes: Transformed bytes.
    Cryptographic step:
        RC4 encryption/decryption is XOR with generated keystream bytes.
    """
    stream = prga(ksa(key))
    return bytes((byte ^ next(stream)) & BYTE_MASK for byte in data)


def encrypt(plaintext: str, key: bytes) -> bytes:
    """Encrypt text with RC4.

    Parameters:
        plaintext (str): Message to encrypt.
        key (bytes): RC4 key bytes.
    Returns:
        bytes: Ciphertext bytes.
    Cryptographic step:
        RC4 in-transit encryption: UTF-8 bytes XOR keystream.
    """
    if not isinstance(plaintext, str):
        raise TypeError("plaintext must be a string")
    return _crypt(plaintext.encode("utf-8"), key)


def decrypt(ciphertext: bytes, key: bytes) -> str:
    """Decrypt RC4 ciphertext.

    Parameters:
        ciphertext (bytes): Ciphertext bytes.
        key (bytes): RC4 key bytes.
    Returns:
        str: Decrypted UTF-8 plaintext.
    Cryptographic step:
        RC4 decryption reuses XOR with the same keystream.
    """
    if not isinstance(ciphertext, bytes):
        raise TypeError("ciphertext must be bytes")
    return _crypt(ciphertext, key).decode("utf-8")

