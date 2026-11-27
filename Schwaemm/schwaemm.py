
import ctypes
import os
import time
from pathlib import Path


# --------------------------------------------------
# Configuration
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "test.txt"
OUTPUT_DIR = BASE_DIR / "results"
OUTPUT_DIR.mkdir(exist_ok=True)

# Variant: library, key size, nonce size, tag size
VARIANTS = {
    "Schwaemm256-128": {
        "library": BASE_DIR / "sparkle/software/schwaemm/src/libschwaemm256128.so",
        "key_size": 16,
        "nonce_size": 32,
        "tag_size": 16,
    },
    "Schwaemm256-256": {
        "library": BASE_DIR / "sparkle/software/schwaemm/src/libschwaemm256256.so",
        "key_size": 32,
        "nonce_size": 32,
        "tag_size": 32,
    },
}


# --------------------------------------------------
# Load the C library
# --------------------------------------------------

def load_library(library_path):
    lib = ctypes.CDLL(str(library_path))

    ULL = ctypes.c_ulonglong
    PTR = ctypes.c_void_p

    lib.crypto_aead_encrypt.argtypes = [
        PTR, ctypes.POINTER(ULL),
        PTR, ULL,
        PTR, ULL,
        PTR, PTR, PTR
    ]
    lib.crypto_aead_encrypt.restype = ctypes.c_int

    lib.crypto_aead_decrypt.argtypes = [
        PTR, ctypes.POINTER(ULL),
        PTR, PTR, ULL,
        PTR, ULL,
        PTR, PTR
    ]
    lib.crypto_aead_decrypt.restype = ctypes.c_int

    return lib


# --------------------------------------------------
# Encrypt
# --------------------------------------------------

def encrypt(lib, plaintext, key, nonce, tag_size):
    ULL = ctypes.c_ulonglong

    plaintext_buffer = ctypes.create_string_buffer(
        plaintext, max(1, len(plaintext))
    )
    ciphertext_buffer = ctypes.create_string_buffer(
        len(plaintext) + tag_size
    )

    ciphertext_length = ULL(0)

    result = lib.crypto_aead_encrypt(
        ciphertext_buffer,
        ctypes.byref(ciphertext_length),
        plaintext_buffer,
        ULL(len(plaintext)),
        None,                  # No associated data
        ULL(0),
        None,                  # No secret nonce
        ctypes.c_char_p(nonce),
        ctypes.c_char_p(key)
    )

    if result != 0:
        raise RuntimeError("Schwaemm encryption failed")

    ciphertext = ciphertext_buffer.raw[:ciphertext_length.value]

    return ciphertext


# --------------------------------------------------
# Decrypt and authenticate
# --------------------------------------------------

def decrypt(lib, ciphertext, key, nonce, tag_size):
    ULL = ctypes.c_ulonglong

    ciphertext_buffer = ctypes.create_string_buffer(
        ciphertext, len(ciphertext)
    )
    plaintext_buffer = ctypes.create_string_buffer(
        max(1, len(ciphertext) - tag_size)
    )

    plaintext_length = ULL(0)

    result = lib.crypto_aead_decrypt(
        plaintext_buffer,
        ctypes.byref(plaintext_length),
        None,                  # No secret nonce
        ciphertext_buffer,
        ULL(len(ciphertext)),
        None,                  # No associated data
        ULL(0),
        ctypes.c_char_p(nonce),
        ctypes.c_char_p(key)
    )

    if result != 0:
        raise ValueError("Authentication failed: ciphertext is invalid!")

    return plaintext_buffer.raw[:plaintext_length.value]


# --------------------------------------------------
# Run one variant
# --------------------------------------------------

def run_variant(name, config, plaintext):

    print("\n" + "=" * 55)
    print(name)
    print("=" * 55)

    lib = load_library(config["library"])

    key = os.urandom(config["key_size"])
    nonce = os.urandom(config["nonce_size"])
    tag_size = config["tag_size"]

    key_file = OUTPUT_DIR / f"{name}_key.bin"
    encrypted_file = OUTPUT_DIR / f"{name}_encrypted.bin"
    decrypted_file = OUTPUT_DIR / f"{name}_decrypted.txt"

    # Encryption
    start = time.perf_counter()

    ciphertext = encrypt(
        lib, plaintext, key, nonce, tag_size
    )

    encryption_time = time.perf_counter() - start

    # Store key and encrypted data
    key_file.write_bytes(key)
    encrypted_file.write_bytes(nonce + ciphertext)

    print("Encryption completed.")
    print(f"Original size: {len(plaintext)} bytes")
    print(f"Encrypted size: {len(nonce) + len(ciphertext)} bytes")
    print(f"Encryption time: {encryption_time * 1000:.3f} ms")

    # Tampering test
    tampered = bytearray(ciphertext)

    if tampered:
        tampered[0] ^= 0x01

        try:
            decrypt(
                lib, bytes(tampered), key, nonce, tag_size
            )
            print("Tampering test: FAILED (modified data accepted)")
        except ValueError:
            print("Tampering test: PASSED (modified data rejected)")

    # Normal decryption
    start = time.perf_counter()

    recovered = decrypt(
        lib, ciphertext, key, nonce, tag_size
    )

    decryption_time = time.perf_counter() - start

    if recovered == plaintext:
        decrypted_file.write_bytes(recovered)
        print("Decryption completed successfully.")
        print("Authentication: PASSED")
        print("Verification: PASSED — original and decrypted data match.")
    else:
        raise RuntimeError("Decrypted data does not match the original!")

    print(f"Decryption time: {decryption_time * 1000:.3f} ms")


# --------------------------------------------------
# Main
# --------------------------------------------------

def main():

    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input file not found: {INPUT_FILE}"
        )

    plaintext = INPUT_FILE.read_bytes()

    for name, config in VARIANTS.items():
        run_variant(name, config, plaintext)


if __name__ == "__main__":
    main()
