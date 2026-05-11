"""Educational Certificate Authority for SecureChat identities."""

import random
from SecureChat.algorithms import elgamal

CERT_VALID_SECONDS = 60 * 60 * 24
HASH_MODULUS_BITS = 240
DEFAULT_CA_BITS = 256


_clock = 1_800_000_000


def _now() -> int:
    """Return a simple integer timestamp.

    Parameters:
        None.
    Returns:
        int: Pseudo timestamp.
    Cryptographic step:
        Certificate validity metadata helper.
    """
    global _clock
    # Avoid importing time; advance a deterministic educational timestamp.
    _clock += 1
    return _clock


def simple_hash(value) -> int:
    """Hash certificate fields with a handmade rolling integer hash.

    Parameters:
        value: Object to serialize and hash.
    Returns:
        int: Deterministic non-cryptographic hash integer.
    Cryptographic step:
        Educational stand-in for the certificate digest required before signing.
    """
    text = repr(value)
    h = 2166136261
    for ch in text:
        # h = (h XOR byte) * FNV-like prime mod 2^240
        h = ((h ^ ord(ch)) * 16777619) % (1 << HASH_MODULUS_BITS)
    return h


class CertificateAuthority:
    """Simulated CA that issues, verifies, and revokes certificates."""

    def __init__(self, bits: int = DEFAULT_CA_BITS):
        """Create a CA with its own ElGamal key pair.

        Parameters:
            bits (int): CA prime size in bits.
        Returns:
            None.
        Cryptographic step:
            Generates CA ElGamal keys used for certificate signatures.
        """
        self.public_key, self.private_key = elgamal.generate_keys(bits)
        self.issued = {}
        self.revoked = set()

    def _signature(self, cert_body: dict) -> tuple:
        """Create an educational CA signature over a certificate body.

        Parameters:
            cert_body (dict): Certificate fields without signature.
        Returns:
            tuple: (digest, signature integer).
        Cryptographic step:
            Simulates signing by applying the CA private exponent to the digest.
        """
        p, _g, x = self.private_key
        digest = simple_hash(cert_body) % p
        # signature = digest^x mod p, an educational private-key transform.
        signature = pow(digest, x, p)
        return digest, signature

    def issue_certificate(self, user_id, public_key) -> dict:
        """Issue a signed certificate for a user.

        Parameters:
            user_id (str): User identifier.
            public_key (tuple): User ElGamal public key.
        Returns:
            dict: Certificate containing identity, key, timestamps, and signature.
        Cryptographic step:
            CA binds a user id to an ElGamal public key.
        """
        timestamp = _now()
        body = {
            "user_id": user_id,
            "public_key": public_key,
            "timestamp": timestamp,
            "expiry": timestamp + CERT_VALID_SECONDS,
        }
        digest, signature = self._signature(body)
        cert = dict(body)
        cert["signature"] = signature
        cert["digest"] = digest
        self.issued[user_id] = cert
        return cert

    def verify_certificate(self, cert: dict) -> bool:
        """Verify a certificate's digest, signature, expiry, and revocation state.

        Parameters:
            cert (dict): Certificate to verify.
        Returns:
            bool: True if the certificate is accepted.
        Cryptographic step:
            CA signature verification and expiry checking.
        """
        try:
            user_id = cert["user_id"]
            if user_id in self.revoked:
                return False
            if cert["expiry"] < _now():
                return False
            body = {
                "user_id": cert["user_id"],
                "public_key": cert["public_key"],
                "timestamp": cert["timestamp"],
                "expiry": cert["expiry"],
            }
            digest, expected_signature = self._signature(body)
            return cert.get("digest") == digest and cert.get("signature") == expected_signature
        except (KeyError, TypeError):
            return False

    def revoke_certificate(self, user_id):
        """Revoke a user's certificate.

        Parameters:
            user_id (str): User identifier to revoke.
        Returns:
            None.
        Cryptographic step:
            Identity verification control for certificate revocation.
        """
        self.revoked.add(user_id)


_default_ca = None


def _ca() -> CertificateAuthority:
    """Return the default process-local CA.

    Parameters:
        None.
    Returns:
        CertificateAuthority: Shared CA instance.
    Cryptographic step:
        Provides module-level functions requested by the assignment.
    """
    global _default_ca
    if _default_ca is None:
        _default_ca = CertificateAuthority()
    return _default_ca


def issue_certificate(user_id, public_key) -> dict:
    """Issue a certificate using the default CA.

    Parameters:
        user_id (str): User identifier.
        public_key (tuple): User ElGamal public key.
    Returns:
        dict: Signed certificate.
    Cryptographic step:
        Module-level certificate issuance wrapper.
    """
    return _ca().issue_certificate(user_id, public_key)


def verify_certificate(cert: dict) -> bool:
    """Verify a certificate using the default CA.

    Parameters:
        cert (dict): Certificate.
    Returns:
        bool: Verification result.
    Cryptographic step:
        Module-level certificate verification wrapper.
    """
    return _ca().verify_certificate(cert)


def revoke_certificate(user_id):
    """Revoke a certificate using the default CA.

    Parameters:
        user_id (str): User identifier.
    Returns:
        None.
    Cryptographic step:
        Module-level certificate revocation wrapper.
    """
    _ca().revoke_certificate(user_id)
