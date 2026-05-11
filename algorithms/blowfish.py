"""Educational Blowfish block cipher implemented with pure integer math."""

BLOWFISH_ROUNDS = 16
BLOCK_BYTES = 8
WORD_MASK = 0xFFFFFFFF
BYTE_MASK = 0xFF
P_ARRAY_SIZE = BLOWFISH_ROUNDS + 2
SBOX_COUNT = 4
SBOX_SIZE = 256

INITIAL_P_ARRAY = [
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0,
    0x082EFA98, 0xEC4E6C89, 0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C,
    0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917, 0x9216D5D9, 0x8979FB1B,
]

SBOX_SEED = 0xD1310BA6
LCG_A = 1103515245
LCG_C = 12345


def _initial_sboxes() -> list:
    """Create deterministic initial Blowfish S-boxes.

    Parameters:
        None.
    Returns:
        list: Four lists of 256 32-bit words.
    Cryptographic step:
        Blowfish starts from fixed P-array and S-box constants before key mixing.
    """
    value = SBOX_SEED
    boxes = []
    for _ in range(SBOX_COUNT):
        box = []
        for _ in range(SBOX_SIZE):
            # Deterministic 32-bit recurrence supplies fixed educational constants.
            value = (LCG_A * value + LCG_C) & WORD_MASK
            box.append(value)
        boxes.append(box)
    return boxes


def _bytes_to_int(data: bytes) -> int:
    """Convert bytes to a big-endian integer.

    Parameters:
        data (bytes): Bytes to convert.
    Returns:
        int: Big-endian integer.
    Cryptographic step:
        Block ciphers operate on integer halves of a byte block.
    """
    value = 0
    for byte in data:
        value = ((value << 8) | byte) & ((1 << (8 * len(data))) - 1)
    return value


def _int_to_bytes(value: int, length: int) -> bytes:
    """Convert an integer to fixed-length big-endian bytes.

    Parameters:
        value (int): Integer value.
        length (int): Number of output bytes.
    Returns:
        bytes: Big-endian byte string.
    Cryptographic step:
        Converts Blowfish block integers back to bytes.
    """
    return bytes((value >> (8 * (length - 1 - i))) & BYTE_MASK for i in range(length))


def _pad(data: bytes) -> bytes:
    """Apply PKCS-style padding to an 8-byte block boundary.

    Parameters:
        data (bytes): Plaintext bytes.
    Returns:
        bytes: Padded bytes.
    Cryptographic step:
        Blowfish encrypts exact 64-bit blocks, so plaintext must be padded.
    """
    pad_len = BLOCK_BYTES - (len(data) % BLOCK_BYTES)
    return data + bytes([pad_len] * pad_len)


def _unpad(data: bytes) -> bytes:
    """Remove PKCS-style block padding.

    Parameters:
        data (bytes): Decrypted padded bytes.
    Returns:
        bytes: Original unpadded plaintext bytes.
    Cryptographic step:
        Reverses the block padding added before Blowfish encryption.
    """
    if not data:
        raise ValueError("cannot unpad empty data")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_BYTES or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("invalid Blowfish padding")
    return data[:-pad_len]


class BlowfishCipher:
    """Stateful Blowfish cipher holding expanded P-array and S-boxes."""

    def __init__(self, key: bytes):
        """Initialize a Blowfish cipher with expanded subkeys.

        Parameters:
            key (bytes): Secret Blowfish key.
        Returns:
            None.
        Cryptographic step:
            Runs Blowfish key expansion before block encryption/decryption.
        """
        self.P, self.S = generate_subkeys(key)

    def f_function(self, x: int) -> int:
        """Compute Blowfish F(x).

        Parameters:
            x (int): 32-bit input word.
        Returns:
            int: 32-bit F-function output.
        Cryptographic step:
            Splits x into bytes a,b,c,d and combines S-box lookups.
        """
        a = (x >> 24) & BYTE_MASK
        b = (x >> 16) & BYTE_MASK
        c = (x >> 8) & BYTE_MASK
        d = x & BYTE_MASK
        # F = ((S0[a] + S1[b]) XOR S2[c]) + S3[d] mod 2^32
        mixed = (((self.S[0][a] + self.S[1][b]) & WORD_MASK) ^ self.S[2][c]) & WORD_MASK
        return (mixed + self.S[3][d]) & WORD_MASK

    def encrypt_block(self, block: int) -> int:
        """Encrypt a single 64-bit Blowfish block.

        Parameters:
            block (int): 64-bit plaintext block.
        Returns:
            int: 64-bit ciphertext block.
        Cryptographic step:
            16-round Feistel network with final P-array whitening.
        """
        left = (block >> 32) & WORD_MASK
        right = block & WORD_MASK
        for i in range(BLOWFISH_ROUNDS):
            left = (left ^ self.P[i]) & WORD_MASK
            right = (right ^ self.f_function(left)) & WORD_MASK
            left, right = right, left
        left, right = right, left
        right = (right ^ self.P[BLOWFISH_ROUNDS]) & WORD_MASK
        left = (left ^ self.P[BLOWFISH_ROUNDS + 1]) & WORD_MASK
        return ((left << 32) | right) & 0xFFFFFFFFFFFFFFFF

    def decrypt_block(self, block: int) -> int:
        """Decrypt a single 64-bit Blowfish block.

        Parameters:
            block (int): 64-bit ciphertext block.
        Returns:
            int: 64-bit plaintext block.
        Cryptographic step:
            Applies the Blowfish Feistel network with P-array in reverse order.
        """
        left = (block >> 32) & WORD_MASK
        right = block & WORD_MASK
        for i in range(BLOWFISH_ROUNDS + 1, 1, -1):
            left = (left ^ self.P[i]) & WORD_MASK
            right = (right ^ self.f_function(left)) & WORD_MASK
            left, right = right, left
        left, right = right, left
        right = (right ^ self.P[1]) & WORD_MASK
        left = (left ^ self.P[0]) & WORD_MASK
        return ((left << 32) | right) & 0xFFFFFFFFFFFFFFFF


def generate_subkeys(key: bytes):
    """Expand a key into Blowfish P-array and S-boxes.

    Parameters:
        key (bytes): Secret key bytes.
    Returns:
        tuple: (P-array list, S-box list).
    Cryptographic step:
        XORs P-array with key words, then repeatedly encrypts zero to fill P and S.
    """
    if not isinstance(key, bytes) or len(key) == 0:
        raise ValueError("Blowfish key must be non-empty bytes")
    p_array = INITIAL_P_ARRAY[:]
    s_boxes = _initial_sboxes()
    key_index = 0
    for i in range(P_ARRAY_SIZE):
        word = 0
        for _ in range(4):
            word = ((word << 8) | key[key_index]) & WORD_MASK
            key_index = (key_index + 1) % len(key)
        # P[i] = P[i] XOR key_word
        p_array[i] = (p_array[i] ^ word) & WORD_MASK

    cipher = object.__new__(BlowfishCipher)
    cipher.P = p_array
    cipher.S = s_boxes
    block = 0
    for i in range(0, P_ARRAY_SIZE, 2):
        block = cipher.encrypt_block(block)
        p_array[i] = (block >> 32) & WORD_MASK
        p_array[i + 1] = block & WORD_MASK
    for box_index in range(SBOX_COUNT):
        for entry in range(0, SBOX_SIZE, 2):
            block = cipher.encrypt_block(block)
            s_boxes[box_index][entry] = (block >> 32) & WORD_MASK
            s_boxes[box_index][entry + 1] = block & WORD_MASK
    return p_array, s_boxes


_default_cipher = None


def _get_default_cipher() -> BlowfishCipher:
    """Return a module-level demo cipher for required block helper functions.

    Parameters:
        None.
    Returns:
        BlowfishCipher: Cipher initialized with a fixed demo key.
    Cryptographic step:
        Supports encrypt_block/decrypt_block wrappers required by the assignment.
    """
    global _default_cipher
    if _default_cipher is None:
        _default_cipher = BlowfishCipher(b"SecureChatDemoKey")
    return _default_cipher


def f_function(x: int) -> int:
    """Compute F(x) with the module-level demo Blowfish subkeys.

    Parameters:
        x (int): 32-bit input word.
    Returns:
        int: 32-bit output word.
    Cryptographic step:
        Blowfish F-function wrapper.
    """
    return _get_default_cipher().f_function(x)


def encrypt_block(block: int) -> int:
    """Encrypt a 64-bit block with the module-level demo Blowfish key.

    Parameters:
        block (int): 64-bit plaintext block.
    Returns:
        int: 64-bit ciphertext block.
    Cryptographic step:
        Blowfish block encryption wrapper.
    """
    return _get_default_cipher().encrypt_block(block)


def decrypt_block(block: int) -> int:
    """Decrypt a 64-bit block with the module-level demo Blowfish key.

    Parameters:
        block (int): 64-bit ciphertext block.
    Returns:
        int: 64-bit plaintext block.
    Cryptographic step:
        Blowfish block decryption wrapper.
    """
    return _get_default_cipher().decrypt_block(block)


def encrypt(plaintext: str, key: bytes) -> bytes:
    """Encrypt a UTF-8 string with Blowfish.

    Parameters:
        plaintext (str): Text to encrypt for storage.
        key (bytes): Blowfish storage key.
    Returns:
        bytes: Ciphertext bytes.
    Cryptographic step:
        Blowfish at-rest encryption over padded 64-bit blocks.
    """
    cipher = BlowfishCipher(key)
    padded = _pad(plaintext.encode("utf-8"))
    output = bytearray()
    for offset in range(0, len(padded), BLOCK_BYTES):
        block = _bytes_to_int(padded[offset:offset + BLOCK_BYTES])
        output.extend(_int_to_bytes(cipher.encrypt_block(block), BLOCK_BYTES))
    return bytes(output)


def decrypt(ciphertext: bytes, key: bytes) -> str:
    """Decrypt Blowfish ciphertext into a UTF-8 string.

    Parameters:
        ciphertext (bytes): Ciphertext bytes whose length is a multiple of 8.
        key (bytes): Blowfish storage key.
    Returns:
        str: Decrypted plaintext.
    Cryptographic step:
        Blowfish at-rest decryption over 64-bit blocks and padding removal.
    """
    if len(ciphertext) % BLOCK_BYTES != 0:
        raise ValueError("Blowfish ciphertext length must be a multiple of 8")
    cipher = BlowfishCipher(key)
    output = bytearray()
    for offset in range(0, len(ciphertext), BLOCK_BYTES):
        block = _bytes_to_int(ciphertext[offset:offset + BLOCK_BYTES])
        output.extend(_int_to_bytes(cipher.decrypt_block(block), BLOCK_BYTES))
    return _unpad(bytes(output)).decode("utf-8")
