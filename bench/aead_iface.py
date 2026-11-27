"""
Common AEAD interface for all 7 candidates (Chapter 3, Section 3.3).

  - AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 -> `cryptography` (OpenSSL)
  - Ascon-AEAD128, Xoodyak, Schwaemm256-128, Schwaemm256-256 -> official C code,
    compiled to .so, called through ctypes with the NIST LWC API:

      int crypto_aead_encrypt(uchar *c, ulonglong *clen, const uchar *m, ulonglong mlen,
                              const uchar *ad, ulonglong adlen, const uchar *nsec,
                              const uchar *npub, const uchar *k);
      int crypto_aead_decrypt(uchar *m, ulonglong *mlen, uchar *nsec, const uchar *c,
                              ulonglong clen, const uchar *ad, ulonglong adlen,
                              const uchar *npub, const uchar *k);

v2 (review fixes): encrypt return code checked, available() loads each library.

EDIT ONLY THE `LIB_PATHS` DICT BELOW with the paths of your compiled .so files.
"""
import ctypes
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.exceptions import InvalidTag

# ---------------------------------------------------------------- EDIT HERE
ROOT = "/home/ouma/Documents/MyMasterThesis/AV-SecureBench"
LIB_PATHS = {
    # built from AV-SECUREBENCH/ascon/ascon-c, compiled C, not the pip `ascon` package
    "Ascon-AEAD128":   ROOT + "/ascon/libascon_aead128.so",
    # built by build_libs.sh from xoodyak_lwc.c (NIST API, with associated data)
    "Xoodyak":         ROOT + "/Xoodyak/libxoodyak_lwc.so",
    # your existing SPARKLE builds (rebuild with build_libs.sh so all use the same flags)
    "Schwaemm256-128": ROOT + "/Schwaemm/libschwaemm256128.so",
    "Schwaemm256-256": ROOT + "/Schwaemm/libschwaemm256256.so",
}
# --------------------------------------------------------------------------
# optional override for tests, e.g. AVSB_LIB_Ascon_AEAD128=/path/lib.so (not used in normal runs)
for _n in list(LIB_PATHS):
    LIB_PATHS[_n] = os.environ.get("AVSB_LIB_" + _n.replace("-", "_"), LIB_PATHS[_n])

# name: (key bytes, nonce bytes, tag bytes, source)
PARAMS = {
    "AES-128-GCM":       (16, 12, 16, "cryptography"),
    "AES-256-GCM":       (32, 12, 16, "cryptography"),
    "ChaCha20-Poly1305": (32, 12, 16, "cryptography"),
    "Ascon-AEAD128":     (16, 16, 16, "ctypes"),
    "Xoodyak":           (16, 16, 16, "ctypes"),
    "Schwaemm256-128":   (16, 32, 16, "ctypes"),
    "Schwaemm256-256":   (32, 32, 32, "ctypes"),
}
STANDARDISED = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "Ascon-AEAD128"]


class AuthError(Exception):
    """Raised by every algorithm when the tag does not verify."""


class LibError(Exception):
    """Raised when a C library reports an error during encryption (v2)."""


class OpenSSLAEAD:
    def __init__(self, name, key):
        self.name = name
        self.key_len, self.nonce_len, self.tag_len, self.source = PARAMS[name]
        cls = ChaCha20Poly1305 if name.startswith("ChaCha") else AESGCM
        self._c = cls(key)          # key schedule done once, outside timing

    def encrypt(self, nonce, data, ad):
        return self._c.encrypt(nonce, data, ad)

    def decrypt(self, nonce, ct, ad):
        try:
            return self._c.decrypt(nonce, ct, ad)
        except InvalidTag:
            raise AuthError


class LwcAEAD:
    """ctypes wrapper. Output buffers are allocated once and reused (no allocation timed)."""
    _libs = {}

    def __init__(self, name, key):
        self.name = name
        self.key_len, self.nonce_len, self.tag_len, self.source = PARAMS[name]
        path = LIB_PATHS[name]
        if path not in LwcAEAD._libs:
            lib = ctypes.CDLL(path)  # each .so gets its own handle (RTLD_LOCAL)
            u8p, ull, ullp = ctypes.c_char_p, ctypes.c_ulonglong, ctypes.POINTER(ctypes.c_ulonglong)
            lib.crypto_aead_encrypt.argtypes = [ctypes.c_void_p, ullp, u8p, ull, u8p, ull, u8p, u8p, u8p]
            lib.crypto_aead_decrypt.argtypes = [ctypes.c_void_p, ullp, u8p, u8p, ull, u8p, ull, u8p, u8p]
            lib.crypto_aead_encrypt.restype = ctypes.c_int
            lib.crypto_aead_decrypt.restype = ctypes.c_int
            LwcAEAD._libs[path] = lib
        self._lib = LwcAEAD._libs[path]
        self._key = bytes(key)
        self._out = ctypes.create_string_buffer(64)   # grows on demand, then reused
        self._len = ctypes.c_ulonglong(0)

    def _need(self, n):
        if ctypes.sizeof(self._out) < n:
            self._out = ctypes.create_string_buffer(n)

    def encrypt(self, nonce, data, ad):
        ad = ad or b""
        self._need(len(data) + self.tag_len)
        r = self._lib.crypto_aead_encrypt(self._out, ctypes.byref(self._len), data, len(data),
                                          ad, len(ad), None, nonce, self._key)
        if r != 0 or self._len.value != len(data) + self.tag_len:      # v2: check the C result
            raise LibError("%s encrypt returned %d, length %d" % (self.name, r, self._len.value))
        return ctypes.string_at(self._out, self._len.value)   # copies only the output

    def decrypt(self, nonce, ct, ad):
        ad = ad or b""
        self._need(len(ct))
        r = self._lib.crypto_aead_decrypt(self._out, ctypes.byref(self._len), None, ct, len(ct),
                                          ad, len(ad), nonce, self._key)
        if r != 0:
            raise AuthError
        return ctypes.string_at(self._out, self._len.value)


def make(name, key):
    return OpenSSLAEAD(name, key) if PARAMS[name][3] == "cryptography" else LwcAEAD(name, key)


def available():
    """Algorithms whose library really loads and exports the NIST API (v2: not only 'file exists')."""
    out = []
    for n in PARAMS:
        if PARAMS[n][3] == "cryptography":
            out.append(n)
            continue
        try:
            lib = ctypes.CDLL(LIB_PATHS[n])
            lib.crypto_aead_encrypt, lib.crypto_aead_decrypt
            out.append(n)
        except (OSError, AttributeError):
            pass
    return out
