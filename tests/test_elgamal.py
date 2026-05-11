"""ElGamal tests for SecureChat."""

from SecureChat.algorithms import elgamal


def run_tests():
    """Run ElGamal correctness tests.

    Parameters:
        None.
    Returns:
        bool: True if all tests pass.
    Cryptographic step:
        Verifies Miller-Rabin, key generation, encryption, and decryption.
    """
    try:
        prime_ok = elgamal.is_prime(23) and not elgamal.is_prime(21)
        public_key, private_key = elgamal.generate_keys(64)
        message = 123456789
        ciphertext = elgamal.encrypt(message, public_key)
        recovered = elgamal.decrypt(ciphertext, private_key)
        ok = prime_ok and recovered == message
        print("ElGamal test: PASS" if ok else "ElGamal test: FAIL")
        return ok
    except Exception as exc:
        print(f"ElGamal test: FAIL ({exc})")
        return False


if __name__ == "__main__":
    run_tests()

