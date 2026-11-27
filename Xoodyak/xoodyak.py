
import os
import ctypes
import hmac
from pathlib import Path

# Project paths
BASE_DIR = Path(__file__).resolve().parent
print(f"Base directory: {BASE_DIR}")
INPUT_FILE = BASE_DIR / "test.txt"
OUTPUT_DIR = BASE_DIR
ENCRYPTED_FILE = OUTPUT_DIR / "encrypted.bin"
DECRYPTED_FILE = OUTPUT_DIR / "decrypted.txt"
KEY_FILE = OUTPUT_DIR / "xoodyak_key.bin"

# Official XKCP shared library
LIBRARY_PATH = (
    BASE_DIR / "external" / "XKCP" / "libxoodyak.so"
)

# Xoodyak parameters
KEY_SIZE = 16       # 16 bytes = 128 bits
NONCE_SIZE = 16     # 16 bytes = 128 bits
TAG_SIZE = 16       # 16 bytes = 128 bits

# Load the compiled C library
xoodyak = ctypes.CDLL(str(LIBRARY_PATH))

# Configure encryption function
xoodyak.xoodyak_encrypt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_void_p
]
xoodyak.xoodyak_encrypt.restype = ctypes.c_int

# Configure decryption function
xoodyak.xoodyak_decrypt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_void_p
]
xoodyak.xoodyak_decrypt.restype = ctypes.c_int


def main():

    # 1. Check that the input file exists
    if not INPUT_FILE.exists():
        raise FileNotFoundError("test.txt was not found.")

    # 2. Read the original file
    plaintext = INPUT_FILE.read_bytes()

    # 3. Generate a random key and nonce
    key = os.urandom(KEY_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    # 4. Prepare output buffers
    ciphertext = ctypes.create_string_buffer(len(plaintext))
    tag = ctypes.create_string_buffer(TAG_SIZE)

    plaintext_buffer = ctypes.create_string_buffer(
        plaintext, len(plaintext)
    )

    key_buffer = ctypes.create_string_buffer(key, KEY_SIZE)
    nonce_buffer = ctypes.create_string_buffer(nonce, NONCE_SIZE)

    # 5. Encrypt the original data
    result = xoodyak.xoodyak_encrypt(
        key_buffer,
        nonce_buffer,
        plaintext_buffer,
        len(plaintext),
        ciphertext,
        tag
    )

    if result != 0:
        raise RuntimeError("Xoodyak encryption failed.")

    ciphertext_bytes = ciphertext.raw[:len(plaintext)]
    tag_bytes = tag.raw[:TAG_SIZE]

    # 6. Save the key and encrypted data
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    KEY_FILE.write_bytes(key)
    ENCRYPTED_FILE.write_bytes(nonce + ciphertext_bytes + tag_bytes)

    print("Encryption completed.")
    print(f"Original size: {len(plaintext)} bytes")
    print(f"Encrypted size: {len(nonce + ciphertext_bytes + tag_bytes)} bytes")

    # 7. Read encrypted data and recover nonce, ciphertext and tag
    encrypted_data = ENCRYPTED_FILE.read_bytes()

    stored_nonce = encrypted_data[:NONCE_SIZE]
    stored_ciphertext = encrypted_data[
        NONCE_SIZE:-TAG_SIZE
    ]
    stored_tag = encrypted_data[-TAG_SIZE:]

    # 8. Load the key and prepare decryption buffers
    loaded_key = KEY_FILE.read_bytes()

    if len(loaded_key) != KEY_SIZE:
        raise ValueError("Invalid Xoodyak key size.")

    decrypted = ctypes.create_string_buffer(len(stored_ciphertext))

    loaded_key_buffer = ctypes.create_string_buffer(
        loaded_key, KEY_SIZE
    )
    stored_nonce_buffer = ctypes.create_string_buffer(
        stored_nonce, NONCE_SIZE
    )
    ciphertext_buffer = ctypes.create_string_buffer(
        stored_ciphertext, len(stored_ciphertext)
    )
    tag_buffer = ctypes.create_string_buffer(
        stored_tag, TAG_SIZE
    )
    # Test authentication by modifying one ciphertext byte
    tampered = bytearray(stored_ciphertext)

    if tampered:
        tampered[0] ^= 0x01

        tampered_buffer = ctypes.create_string_buffer(bytes(tampered))
        tampered_output = ctypes.create_string_buffer(len(tampered))

        test_result = xoodyak.xoodyak_decrypt(
            loaded_key_buffer,
            stored_nonce_buffer,
            tampered_buffer,
            len(tampered),
            tag_buffer,
            tampered_output
        )

        if test_result == -2:
            print("Tampering test: PASSED")
        else:
            raise RuntimeError("Tampering test FAILED.")
    # 9. Decrypt and authenticate
    result = xoodyak.xoodyak_decrypt(
        loaded_key_buffer,
        stored_nonce_buffer,
        ciphertext_buffer,
        len(stored_ciphertext),
        tag_buffer,
        decrypted
    )

    if result == -2:
        raise ValueError("Authentication failed: data was modified.")

    if result != 0:
        raise RuntimeError("Xoodyak decryption failed.")

    recovered_data = decrypted.raw[:len(stored_ciphertext)]

    # 10. Save recovered data
    DECRYPTED_FILE.write_bytes(recovered_data)

    # 11. Verify correctness
    if recovered_data == plaintext:
        print("Decryption completed successfully.")
        print("Authentication: PASSED")
        print("Verification: PASSED — original and decrypted data match.")
    else:
        print("Verification: FAILED — data does not match.")


if __name__ == "__main__":
    main()
