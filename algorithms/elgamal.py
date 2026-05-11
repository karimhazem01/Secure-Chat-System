"""ElGamal public-key cryptography implemented from scratch."""

import random

DEFAULT_PRIME_BITS = 256
MILLER_RABIN_ROUNDS = 16
SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]


def gcd(a: int, b: int) -> int:
    """Compute the greatest common divisor.

    Parameters:
        a (int): First integer.
        b (int): Second integer.
    Returns:
        int: gcd(a, b).
    Cryptographic step:
        Number-theory helper for modular inverses and primitive roots.
    """
    while b:
        a, b = b, a % b
    return abs(a)


def extended_gcd(a: int, b: int) -> tuple:
    """Run the extended Euclidean algorithm.

    Parameters:
        a (int): First integer.
        b (int): Second integer.
    Returns:
        tuple: (g, x, y) where ax + by = g = gcd(a, b).
    Cryptographic step:
        Computes coefficients needed for modular inverses.
    """
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def mod_inverse(value: int, modulus: int) -> int:
    """Compute a modular inverse.

    Parameters:
        value (int): Value to invert.
        modulus (int): Modulus.
    Returns:
        int: Inverse such that value * inverse = 1 mod modulus.
    Cryptographic step:
        Used in ElGamal decryption to divide by the shared secret.
    """
    g, x, _ = extended_gcd(value, modulus)
    if g != 1:
        raise ValueError("modular inverse does not exist")
    return x % modulus


def is_prime(n: int) -> bool:
    """Test primality using Miller-Rabin.

    Parameters:
        n (int): Candidate integer.
    Returns:
        bool: True if n is probably prime, False if composite.
    Cryptographic step:
        Manual Miller-Rabin test for ElGamal prime generation.
    """
    if n < 2:
        return False
    for prime in SMALL_PRIMES:
        if n == prime:
            return True
        if n % prime == 0:
            return False

    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(MILLER_RABIN_ROUNDS):
        a = random.randrange(2, n - 2)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        witness_found = True
        for _ in range(r - 1):
            # x = x^2 mod n
            x = pow(x, 2, n)
            if x == n - 1:
                witness_found = False
                break
        if witness_found:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Generate a probable prime with the requested bit length.

    Parameters:
        bits (int): Desired bit length.
    Returns:
        int: Probable prime p.
    Cryptographic step:
        ElGamal modulus generation using random odd candidates and Miller-Rabin.
    """
    if bits < 16:
        raise ValueError("prime size must be at least 16 bits")
    while True:
        candidate = random.getrandbits(bits)
        candidate |= (1 << (bits - 1))
        candidate |= 1
        if is_prime(candidate):
            return candidate


def generate_safe_prime(bits: int) -> int:
    """Generate a safe prime p = 2q + 1.

    Parameters:
        bits (int): Desired bit length for p.
    Returns:
        int: Safe prime p.
    Cryptographic step:
        Makes primitive-root search practical for ElGamal demos.
    """
    while True:
        q = generate_prime(bits - 1)
        p = (2 * q) + 1
        if p.bit_length() == bits and is_prime(p):
            return p


def find_primitive_root(p: int) -> int:
    """Find a primitive root modulo a safe prime.

    Parameters:
        p (int): Prime modulus.
    Returns:
        int: Generator g of the multiplicative group modulo p.
    Cryptographic step:
        Finds ElGamal generator where g^2 != 1 and g^q != 1 for p = 2q + 1.
    """
    if not is_prime(p):
        raise ValueError("p must be prime")
    q = (p - 1) // 2
    for g in range(2, min(p - 1, 1000)):
        if pow(g, 2, p) != 1 and pow(g, q, p) != 1:
            return g
    while True:
        g = random.randrange(2, p - 1)
        if pow(g, 2, p) != 1 and pow(g, q, p) != 1:
            return g


def generate_keys(bits: int = DEFAULT_PRIME_BITS) -> tuple:
    """Generate an ElGamal public/private key pair.

    Parameters:
        bits (int): Prime modulus size in bits.
    Returns:
        tuple: ((p, g, y), (p, g, x)) public and private keys.
    Cryptographic step:
        Chooses x and computes y = g^x mod p.
    """
    p = generate_safe_prime(bits)
    g = find_primitive_root(p)
    x = random.randrange(2, p - 2)
    # y = g^x mod p
    y = pow(g, x, p)
    return (p, g, y), (p, g, x)


def encrypt(message: int, public_key: tuple) -> tuple:
    """Encrypt an integer with ElGamal.

    Parameters:
        message (int): Integer message where 0 <= message < p.
        public_key (tuple): Public key (p, g, y).
    Returns:
        tuple: Ciphertext (c1, c2).
    Cryptographic step:
        c1 = g^k mod p and c2 = m * y^k mod p.
    """
    p, g, y = public_key
    if not 0 <= message < p:
        raise ValueError("ElGamal message must satisfy 0 <= message < p")
    k = random.randrange(2, p - 2)
    # c1 = g^k mod p
    c1 = pow(g, k, p)
    # c2 = m * y^k mod p
    c2 = (message * pow(y, k, p)) % p
    return c1, c2


def decrypt(ciphertext: tuple, private_key: tuple) -> int:
    """Decrypt an ElGamal ciphertext.

    Parameters:
        ciphertext (tuple): Pair (c1, c2).
        private_key (tuple): Private key (p, g, x).
    Returns:
        int: Decrypted integer message.
    Cryptographic step:
        Computes shared secret s = c1^x mod p and multiplies by s inverse.
    """
    p, _g, x = private_key
    c1, c2 = ciphertext
    # s = c1^x mod p
    s = pow(c1, x, p)
    s_inv = mod_inverse(s, p)
    # m = c2 * s^-1 mod p
    return (c2 * s_inv) % p


def encrypt_session_key(session_key: int, pub_key: tuple) -> tuple:
    """Encrypt a session key integer with ElGamal.

    Parameters:
        session_key (int): 128-bit session key integer.
        pub_key (tuple): Receiver public key.
    Returns:
        tuple: ElGamal ciphertext.
    Cryptographic step:
        Key exchange encryption for the RC4 session key.
    """
    return encrypt(session_key, pub_key)


def decrypt_session_key(ciphertext: tuple, priv_key: tuple) -> int:
    """Decrypt an ElGamal-encrypted session key.

    Parameters:
        ciphertext (tuple): ElGamal encrypted session key.
        priv_key (tuple): Receiver private key.
    Returns:
        int: Session key integer.
    Cryptographic step:
        Key exchange decryption before RC4 message decryption.
    """
    return decrypt(ciphertext, priv_key)

