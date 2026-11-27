# AV-SecureBench — Architecture

Master-thesis project: a benchmark comparing AEAD (Authenticated Encryption with Associated Data) ciphers, focusing on lightweight cryptography, against standard baselines.

**Current state:** five independent proof-of-concept scripts, one per cipher. Each script runs encrypt → store → load → decrypt → verify on a small file. There is no shared runner, no common interface and no results output yet.

- Root: `/home/ouma/Documents/MyMasterThesis/AV-SecureBench`
- Platform: Linux x86_64, Python 3.8.10 in `venv/`
- Not a git repository

---

## 1. Directory layout

```
AV-SecureBench/
├── requirements.txt          # pinned deps (cryptography, ascon, streamlit, plotly, pandas, psutil, pytest, ...)
├── test.txt                  # plaintext input: "hello world" (11 bytes)
├── venv/                     # Python 3.8 virtualenv (do not edit)
├── terminalCMD/              # raw bash-history dumps; mostly unrelated, but contains the Xoodyak gcc build command
│
├── AES-256-GCM/
│   ├── encrypt_test.py       # uses cryptography.hazmat AESGCM
│   └── aes_key.bin, encrypted.bin, decrypted.txt   # generated outputs
├── ChaCha20-Poly1305/
│   ├── encrypt_test.py       # uses cryptography.hazmat ChaCha20Poly1305
│   └── chacha_key.bin, encrypted.bin, decrypted.txt
├── Ascon-AEAD128/
│   ├── encrypt_test.py       # uses pip package `ascon` (pure Python)
│   └── ascon_key.bin, encrypted.bin, decrypted.txt
├── Xoodyak/
│   ├── xoodyak.py            # ctypes binding to libxoodyak.so
│   ├── test.txt              # its own input copy ("hello world")
│   ├── xoodyak_key.bin, encrypted.bin, decrypted.txt
│   └── external/XKCP/        # clone of https://github.com/XKCP/XKCP (third-party, do not edit)
│       ├── xoodyak_wrapper.c # OUR C wrapper (the only project-authored file here)
│       └── libxoodyak.so     # compiled wrapper + XKCP reference Xoodyak
└── Schwaemm/
    ├── schwaemm.py           # ctypes binding; runs 2 variants; has timing
    ├── test.txt              # its own input copy
    ├── results/              # <Variant>_key.bin, <Variant>_encrypted.bin, <Variant>_decrypted.txt
    └── sparkle/              # clone of the official SPARKLE repo (third-party, do not edit)
        └── software/schwaemm/src/
            ├── libschwaemm256128.so
            └── libschwaemm256256.so
```

Size note: `Schwaemm/sparkle` is about 317 MB and `Xoodyak/external/XKCP` about 58 MB. Both are vendored upstream repos.

---

## 2. Ciphers and backends

| Cipher | Backend | Binding | Key | Nonce | Tag | Script |
|---|---|---|---|---|---|---|
| AES-256-GCM | `cryptography` 47.0.0 (OpenSSL) | native Python API | 32 B | 12 B | 16 B | `AES-256-GCM/encrypt_test.py` |
| ChaCha20-Poly1305 | `cryptography` 47.0.0 (OpenSSL) | native Python API | 32 B | 12 B | 16 B | `ChaCha20-Poly1305/encrypt_test.py` |
| Ascon-AEAD128 | `ascon` 0.0.9 (pure Python) | `ascon.encrypt/decrypt` | 16 B | 16 B | 16 B | `Ascon-AEAD128/encrypt_test.py` |
| Xoodyak | XKCP reference C (`Xoodoo-reference.c`) | ctypes → custom wrapper | 16 B | 16 B | 16 B | `Xoodyak/xoodyak.py` |
| Schwaemm256-128 | SPARKLE reference C | ctypes → NIST `crypto_aead_*` API | 16 B | 32 B | 16 B | `Schwaemm/schwaemm.py` |
| Schwaemm256-256 | SPARKLE reference C | ctypes → NIST `crypto_aead_*` API | 32 B | 32 B | 32 B | `Schwaemm/schwaemm.py` |

Note for benchmarking: the backends are not comparable as-is. OpenSSL is optimized native code, `ascon` is pure Python, and Xoodyak/Schwaemm are C reference builds called through ctypes. Timing comparisons need to account for this.

---

## 3. Common processing flow (all scripts)

```
read test.txt
  → key = os.urandom(K) / library keygen ; nonce = os.urandom(N)
  → ciphertext||tag = Encrypt(key, nonce, AD=empty, plaintext)
  → write key file ; write encrypted.bin = nonce || ciphertext || tag
  → read files back, split nonce / ciphertext(+tag)
  → [Xoodyak, Schwaemm only] tamper test: flip bit 0 of ciphertext byte 0, expect auth failure
  → plaintext' = Decrypt(...)   (raises / returns error on auth failure)
  → write decrypted.txt ; print PASSED if plaintext' == plaintext
```

**On-disk format of `encrypted.bin`:** `nonce || ciphertext || tag`. The tag is always appended last: the `cryptography` and `ascon` libraries append it themselves, and the Xoodyak and Schwaemm code appends it explicitly.

**Associated data:** always empty in every script.

---

## 4. Native components

### 4.1 Xoodyak wrapper (`Xoodyak/external/XKCP/xoodyak_wrapper.c`)

```c
int xoodyak_encrypt(const uint8_t *key, const uint8_t *nonce,
                    const uint8_t *plaintext, size_t plaintext_len,
                    uint8_t *ciphertext, uint8_t *tag);       // 0 ok, -1 error

int xoodyak_decrypt(const uint8_t *key, const uint8_t *nonce,
                    const uint8_t *ciphertext, size_t ciphertext_len,
                    const uint8_t *received_tag, uint8_t *plaintext); // 0 ok, -1 error, -2 auth fail (plaintext zeroed)
```

The construction uses the XKCP `Cyclist` API: `Xoodyak_Initialize(key, 16, NULL,0, NULL,0)` → `Xoodyak_Absorb(nonce, 16)` → `Xoodyak_Encrypt/Decrypt` → `Xoodyak_Squeeze(tag, 16)`. Key, nonce and tag sizes are hardcoded as 16 B #defines. AD is not supported by the wrapper. The tag is compared with `memcmp`, which is not constant-time.

Build command (run from `Xoodyak/external/XKCP/`; taken from shell history):
```bash
make -f bin/.build/Makefile crypto_aead/Xoodyak_aead/kcp/Xoodoo-ref
gcc -shared -fPIC \
  -Ibin/.build/crypto_aead/Xoodyak_aead/kcp/Xoodoo-ref -Ilib/high/Xoodyak -Ilib/low/Xoodoo \
  -Ilib/common -Ilib/low/Xoodoo/ref -Ilib/low/common \
  xoodyak_wrapper.c lib/high/Xoodyak/Xoodyak.c lib/low/Xoodoo/ref/Xoodoo-reference.c \
  -o libxoodyak.so
```

### 4.2 Schwaemm (`Schwaemm/sparkle/software/schwaemm/src/`)

The standard NIST LWC / SUPERCOP API from `crypto_aead.h`:
```c
int crypto_aead_encrypt(unsigned char *c, unsigned long long *clen,
                        const unsigned char *m, unsigned long long mlen,
                        const unsigned char *ad, unsigned long long adlen,
                        const unsigned char *nsec, const unsigned char *npub,
                        const unsigned char *k);
int crypto_aead_decrypt(unsigned char *m, unsigned long long *mlen,
                        unsigned char *nsec, const unsigned char *c,
                        unsigned long long clen, const unsigned char *ad,
                        unsigned long long adlen, const unsigned char *npub,
                        const unsigned char *k);               // non-zero = auth failure
```
The variant is chosen at compile time with the `SCHWAEMM_INST` macro (default `256128`; `256256` for the second library). One `.so` is built per variant. The exact gcc command is not recorded, but it was presumably something like `gcc -shared -fPIC -DSCHWAEMM_INST=256256 schwaemm.c sparkle.c -o libschwaemm256256.so`.

### 4.3 Python side (ctypes)
- `xoodyak.py` loads `BASE_DIR/external/XKCP/libxoodyak.so` and sets argtypes for both functions (`c_void_p` ×3, `c_size_t`, `c_void_p` ×2; restype `c_int`). It uses `create_string_buffer` for all inputs and outputs.
- `schwaemm.py` has a `VARIANTS` dict (library path, key/nonce/tag sizes) and the functions `load_library`, `encrypt`, `decrypt` and `run_variant`. It passes `None` for AD and nsec.

---

## 5. Inconsistencies / known issues (relevant for refactoring)

1. **Path handling differs.** The AES, ChaCha and Ascon scripts write outputs to relative paths (`Path("AES-256-GCM/...")`), so they must be run from the project root. They read input from `<root>/test.txt`. Xoodyak and Schwaemm use `BASE_DIR = Path(__file__).parent` and read their own local `test.txt`.
2. **Test coverage differs.** Only Schwaemm measures time (`time.perf_counter`, single run). Only Xoodyak and Schwaemm run a tamper test.
3. **Input is tiny.** The input is 11 bytes, used once, with no size sweep and no repetitions.
4. **AD is never exercised.**
5. **Keys are stored in plaintext `.bin` files.** This is for demonstration only.
6. **Leftover code in Xoodyak.** `xoodyak.py` imports `hmac` but never uses it, and prints the base directory at import time.
7. **Unused dependencies.** `streamlit`, `plotly`, `pandas`, `psutil` and `pytest` are installed but not used yet. A results dashboard and resource measurement are presumably planned.
8. **Non-constant-time tag check** in the Xoodyak wrapper (see 4.1).

---

## 6. Suggested target architecture (not implemented)

```
avsecurebench/
├── ciphers/
│   ├── base.py        # class AEADCipher: name, key_size, nonce_size, tag_size,
│   │                  #   encrypt(key, nonce, pt, ad=b"") -> ct||tag
│   │                  #   decrypt(key, nonce, ct||tag, ad=b"") -> pt  (raise AuthError)
│   ├── aes_gcm.py, chacha20_poly1305.py, ascon128.py,
│   ├── xoodyak.py, schwaemm.py         # ctypes adapters (paths resolved from package dir)
│   └── registry.py    # CIPHERS = {name: instance}
├── bench/
│   ├── correctness.py # roundtrip + tamper (ct, tag, nonce, AD) for every cipher
│   ├── timing.py      # warm-up, N repetitions, payload sweep (e.g. 16 B … 1 MiB), median/p95, throughput
│   └── resources.py   # psutil memory/CPU
├── results/           # CSV/JSON output: cipher, payload_size, op, run, time_ns, ...
├── dashboard/app.py   # Streamlit + Plotly over results/
└── tests/             # pytest: roundtrip & auth-failure for all registered ciphers
```

Constraints: target Python 3.8, which means no `match` statements and no `X | Y` type hints. Do not modify the vendored `sparkle/` and `XKCP/` trees.
