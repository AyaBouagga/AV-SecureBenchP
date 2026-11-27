
import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


INPUT_FILE = Path(__file__).resolve().parent.parent / "test.txt"
ENCRYPTED_FILE = Path("ChaCha20-Poly1305/encrypted.bin")
DECRYPTED_FILE = Path("ChaCha20-Poly1305/decrypted.txt")
KEY_FILE = Path("ChaCha20-Poly1305/chacha_key.bin")

# ChaCha20-Poly1305 parameters
NONCE_SIZE = 12  # 96 bits
KEY_SIZE = 32    # 256 bits

def main():

    # 1. Check that the input file exists
    if not INPUT_FILE.exists():
        raise FileNotFoundError("test.txt was not found.")

    # 2. Read the original data
    plaintext = INPUT_FILE.read_bytes()

    # 3. Generate a random 256-bit key and a 96-bit nonce
    key = ChaCha20Poly1305.generate_key()
    nonce = os.urandom(NONCE_SIZE)

    # 4. Create the ChaCha20-Poly1305 cipher
    cipher = ChaCha20Poly1305(key)

    # 5. Encrypt the original data
    ciphertext = cipher.encrypt(nonce, plaintext, None)

    # 6. Save the key and encrypted data
    KEY_FILE.write_bytes(key)

    # Store nonce + ciphertext (including authentication tag)
    ENCRYPTED_FILE.write_bytes(nonce + ciphertext)

    print("Encryption completed.")
    print(f"Original size: {len(plaintext)} bytes")
    print(f"Encrypted size: {len(nonce + ciphertext)} bytes")

    # 7. Read the encrypted file
    encrypted_data = ENCRYPTED_FILE.read_bytes()

    # Extract the nonce and ciphertext
    stored_nonce = encrypted_data[:NONCE_SIZE]
    stored_ciphertext = encrypted_data[NONCE_SIZE:]

    # 8. Load the key
    loaded_key = KEY_FILE.read_bytes()

    # 9. Decrypt the data
    decrypted = ChaCha20Poly1305(loaded_key).decrypt(
        stored_nonce,
        stored_ciphertext,
        None
    )

    # 10. Save the decrypted data
    DECRYPTED_FILE.write_bytes(decrypted)

    # 11. Verify correctness
    if decrypted == plaintext:
        print("Decryption completed successfully.")
        print("Verification: PASSED — original and decrypted data match.")
    else:
        print("Verification: FAILED — data does not match.")


if __name__ == "__main__":
    main()
