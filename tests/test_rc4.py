"""RC4 tests for SecureChat."""

from SecureChat.algorithms import rc4


def run_tests():
    """Run RC4 correctness tests.

    Parameters:
        None.
    Returns:
        bool: True if all tests pass.
    Cryptographic step:
        Verifies KSA/PRGA encryption and decryption symmetry.
    """
    try:
        key = b"Key"
        plaintext = "Plaintext"
        ciphertext = rc4.encrypt(plaintext, key)
        recovered = rc4.decrypt(ciphertext, key)
        ok = recovered == plaintext and ciphertext.hex().startswith("bbf316e8d940")
        print("RC4 test: PASS" if ok else "RC4 test: FAIL")
        return ok
    except Exception as exc:
        print(f"RC4 test: FAIL ({exc})")
        return False


if __name__ == "__main__":
    run_tests()

