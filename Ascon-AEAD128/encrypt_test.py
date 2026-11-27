import os
from pathlib import Path
import ascon

# File paths
INPUT_FILE = Path(__file__).resolve().parent.parent / "test.txt"
ENCRYPTED_FILE = Path("Ascon-AEAD128/encrypted.bin")
DECRYPTED_FILE = Path("Ascon-AEAD128/decrypted.txt")
KEY_FILE = Path("Ascon-AEAD128/ascon_key.bin")

# Ascon-AEAD128 parameters
KEY_SIZE = 16       # 16 bytes = 128 bits
NONCE_SIZE = 16     # 16 bytes = 128 bits

def main():
    # 1. Check that the input file exists
    if not INPUT_FILE.exists():
        raise FileNotFoundError("test.txt was not found.")

    # Create output directory
    ENCRYPTED_FILE.parent.mkdir(parents=True, exist_ok=True)

    # 2. Read the original file
    plaintext = INPUT_FILE.read_bytes()

    # 3. Generate a random Ascon key and nonce
    key = os.urandom(KEY_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    # 4. Encrypt the original data
    ciphertext = ascon.encrypt(
        key,
        nonce,
        b"",
        plaintext
    )

    # Save the key separately for this demonstration
    KEY_FILE.write_bytes(key)

    # Store nonce + ciphertext (ciphertext includes authentication tag)
    ENCRYPTED_FILE.write_bytes(nonce + ciphertext)

    print("Encryption completed.")
    print(f"Original size: {len(plaintext)} bytes")
    print(f"Encrypted size: {len(nonce + ciphertext)} bytes")

    # 5. Read encrypted data and recover the nonce
    encrypted_data = ENCRYPTED_FILE.read_bytes()
    stored_nonce = encrypted_data[:NONCE_SIZE]
    stored_ciphertext = encrypted_data[NONCE_SIZE:]

    # 6. Decrypt and authenticate
    loaded_key = KEY_FILE.read_bytes()
    decrypted = ascon.decrypt(
        loaded_key,
        stored_nonce,
        b"",
        stored_ciphertext
    )

    if decrypted is None:
        raise ValueError("Authentication failed: encrypted data was modified.")

    # 7. Save recovered data
    DECRYPTED_FILE.write_bytes(decrypted)

    # 8. Verify correctness
    if decrypted == plaintext:
        print("Decryption completed successfully.")
        print("Verification: PASSED — original and decrypted data match.")
    else:
        print("Verification: FAILED — data does not match.")

if __name__ == "__main__":
    main()