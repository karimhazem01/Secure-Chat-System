"""Performance and communication-cost measurements for SecureChat."""

import sys
import tracemalloc
from time import perf_counter
from SecureChat.algorithms import blowfish, elgamal, rc4
from SecureChat.core import key_manager

SIZES = [1024, 10 * 1024, 100 * 1024]
PERF_KEY = b"performance-key"
SESSION_VALUE = 12345678901234567890


def _measure(func):
    """Measure runtime and peak memory for a callable.

    Parameters:
        func (callable): Operation to execute.
    Returns:
        tuple: (result, milliseconds, peak_bytes).
    Cryptographic step:
        Benchmarks cryptographic operations for computation cost.
    """
    tracemalloc.start()
    start = perf_counter()
    result = func()
    elapsed_ms = (perf_counter() - start) * 1000
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return result, elapsed_ms, peak


def _format_table(rows):
    """Format a performance table.

    Parameters:
        rows (list): Row dictionaries.
    Returns:
        str: Plain-text comparison table.
    Cryptographic step:
        Reports encryption cost and ciphertext overhead.
    """
    encoding = (sys.stdout.encoding or "").lower()
    if "utf" not in encoding:
        lines = [
            "+-------------+----------+----------+-----------+",
            "| Algorithm   | 1KB time | 10KB time| Ciphertext|",
            "+-------------+----------+----------+-----------+",
        ]
        for row in rows:
            lines.append(
                f"| {row['algorithm']:<11} | {row['1kb']:<8} | {row['10kb']:<8}| {row['ciphertext']:<9} |"
            )
        lines.append("+-------------+----------+----------+-----------+")
        return "\n".join(lines)

    header = "┌─────────────┬──────────┬──────────┬───────────┐\n"
    header += "│ Algorithm   │ 1KB time │ 10KB time│ Ciphertext│\n"
    header += "├─────────────┼──────────┼──────────┼───────────┤"
    lines = [header]
    for row in rows:
        lines.append(
            f"│ {row['algorithm']:<11} │ {row['1kb']:<8} │ {row['10kb']:<8}│ {row['ciphertext']:<9} │"
        )
    lines.append("└─────────────┴──────────┴──────────┴───────────┘")
    return "\n".join(lines)


def run_benchmarks():
    """Run all required performance benchmarks.

    Parameters:
        None.
    Returns:
        dict: Benchmark results and comparison table.
    Cryptographic step:
        Measures RC4, Blowfish, and ElGamal computation and communication cost.
    """
    results = {"rc4": {}, "blowfish": {}, "elgamal": {}}
    for size in SIZES:
        text = "A" * size
        rc4_key = key_manager.int_to_key_bytes(SESSION_VALUE)
        rc4_cipher, enc_ms, enc_mem = _measure(lambda: rc4.encrypt(text, rc4_key))
        _plain, dec_ms, dec_mem = _measure(lambda: rc4.decrypt(rc4_cipher, rc4_key))
        results["rc4"][size] = {
            "encrypt_ms": enc_ms,
            "decrypt_ms": dec_ms,
            "peak_memory": max(enc_mem, dec_mem),
            "ciphertext_size": len(rc4_cipher),
        }

        bf_cipher, bf_enc_ms, bf_enc_mem = _measure(lambda: blowfish.encrypt(text, PERF_KEY))
        _bf_plain, bf_dec_ms, bf_dec_mem = _measure(lambda: blowfish.decrypt(bf_cipher, PERF_KEY))
        results["blowfish"][size] = {
            "encrypt_ms": bf_enc_ms,
            "decrypt_ms": bf_dec_ms,
            "peak_memory": max(bf_enc_mem, bf_dec_mem),
            "ciphertext_size": len(bf_cipher),
        }

    public_key, keygen_ms, keygen_mem = _measure(lambda: elgamal.generate_keys(128))
    pub, priv = public_key
    cipher, eg_enc_ms, eg_enc_mem = _measure(lambda: elgamal.encrypt_session_key(SESSION_VALUE, pub))
    _session, eg_dec_ms, eg_dec_mem = _measure(lambda: elgamal.decrypt_session_key(cipher, priv))
    results["elgamal"] = {
        "keygen_ms": keygen_ms,
        "encrypt_ms": eg_enc_ms,
        "decrypt_ms": eg_dec_ms,
        "peak_memory": max(keygen_mem, eg_enc_mem, eg_dec_mem),
        "ciphertext_size": len(str(cipher).encode("utf-8")),
    }

    rows = [
        {
            "algorithm": "RC4",
            "1kb": f"{results['rc4'][1024]['encrypt_ms']:.2f} ms",
            "10kb": f"{results['rc4'][10 * 1024]['encrypt_ms']:.2f} ms",
            "ciphertext": f"{results['rc4'][1024]['ciphertext_size']} bytes",
        },
        {
            "algorithm": "Blowfish",
            "1kb": f"{results['blowfish'][1024]['encrypt_ms']:.2f} ms",
            "10kb": f"{results['blowfish'][10 * 1024]['encrypt_ms']:.2f} ms",
            "ciphertext": f"{results['blowfish'][1024]['ciphertext_size']} bytes",
        },
        {
            "algorithm": "ElGamal",
            "1kb": "N/A",
            "10kb": "N/A",
            "ciphertext": f"{results['elgamal']['ciphertext_size']} bytes",
        },
    ]
    table = _format_table(rows)
    print(table)
    print("\nDetailed memory peaks:")
    print(f"RC4 100KB peak: {results['rc4'][100 * 1024]['peak_memory']} bytes")
    print(f"Blowfish 100KB peak: {results['blowfish'][100 * 1024]['peak_memory']} bytes")
    print(f"ElGamal peak: {results['elgamal']['peak_memory']} bytes")
    results["table"] = table
    return results


def run_tests():
    """Run performance benchmark test wrapper.

    Parameters:
        None.
    Returns:
        bool: True when benchmarks complete.
    Cryptographic step:
        Required performance analysis execution.
    """
    try:
        run_benchmarks()
        print("Performance test: PASS")
        return True
    except Exception as exc:
        print(f"Performance test: FAIL ({exc})")
        return False


if __name__ == "__main__":
    run_tests()
