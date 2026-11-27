
import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# File paths
INPUT_FILE = Path(__file__).resolve().parent.parent / "test.txt"
ENCRYPTED_FILE = Path("AES-256-GCM/encrypted.bin")
DECRYPTED_FILE = Path("AES-256-GCM/decrypted.txt")
KEY_FILE = Path("AES-256-GCM/aes_key.bin")

# AES-256-GCM parameters
KEY_SIZE = 32       # 32 bytes = 256 bits
NONCE_SIZE = 12     # 12 bytes = 96 bits

def main():
    # 1. Check that the input file exists
    if not INPUT_FILE.exists():
        raise FileNotFoundError("test.txt was not found.")

    # 2. Read the original file
    plaintext = INPUT_FILE.read_bytes()

    # 3. Generate a random AES-256 key and nonce
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_SIZE)

    # 4. Create the AES-GCM cipher
    aesgcm = AESGCM(key)

    # 5. Encrypt the original data
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    # Save the key separately for this demonstration
    KEY_FILE.write_bytes(key)

    # Store nonce + ciphertext (ciphertext includes authentication tag)
    ENCRYPTED_FILE.write_bytes(nonce + ciphertext)

    print("Encryption completed.")
    print(f"Original size: {len(plaintext)} bytes")
    print(f"Encrypted size: {len(nonce + ciphertext)} bytes")

    # 6. Read encrypted data and recover the nonce
    encrypted_data = ENCRYPTED_FILE.read_bytes()
    stored_nonce = encrypted_data[:NONCE_SIZE]
    stored_ciphertext = encrypted_data[NONCE_SIZE:]

    # 7. Decrypt and authenticate
    loaded_key = KEY_FILE.read_bytes()
    decrypted = AESGCM(loaded_key).decrypt(
        stored_nonce,
        stored_ciphertext,
        None
    )

    # 8. Save recovered data
    DECRYPTED_FILE.write_bytes(decrypted)

    # 9. Verify correctness
    if decrypted == plaintext:
        print("Decryption completed successfully.")
        print("Verification: PASSED — original and decrypted data match.")
    else:
        print("Verification: FAILED — data does not match.")

if __name__ == "__main__":
    main()
