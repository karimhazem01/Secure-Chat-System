"""Blowfish tests for SecureChat."""

from SecureChat.algorithms import blowfish


def run_tests():
    """Run Blowfish correctness tests.

    Parameters:
        None.
    Returns:
        bool: True if all tests pass.
    Cryptographic step:
        Verifies block encryption/decryption and padded message storage mode.
    """
    try:
        key = b"storage-test-key"
        plaintext = "Blowfish protects messages at rest."
        ciphertext = blowfish.encrypt(plaintext, key)
        recovered = blowfish.decrypt(ciphertext, key)
        cipher = blowfish.BlowfishCipher(key)
        block = 0x0123456789ABCDEF
        block_ok = cipher.decrypt_block(cipher.encrypt_block(block)) == block
        ok = recovered == plaintext and block_ok and ciphertext != plaintext.encode("utf-8")
        print("Blowfish test: PASS" if ok else "Blowfish test: FAIL")
        return ok
    except Exception as exc:
        print(f"Blowfish test: FAIL ({exc})")
        return False


if __name__ == "__main__":
    run_tests()

