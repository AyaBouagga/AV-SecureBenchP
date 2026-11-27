"""
Extra tests for the compiled ascon-c Ascon-AEAD128 (NIST SP 800-232), called through
aead_iface.make("Ascon-AEAD128", key).   Run:  python3 -m pytest -v test_ascon_c.py
Python 3.8 compatible.
"""
import os

import pytest

import aead_iface as A

NAME = "Ascon-AEAD128"
HERE = os.path.dirname(os.path.abspath(__file__))
KAT_PATH = os.path.join(A.ROOT, "ascon", "ascon-c", "crypto_aead", "asconaead128",
                        "LWC_AEAD_KAT_128_128.txt")
KEY_LEN, NONCE_LEN, TAG_LEN, SOURCE = A.PARAMS[NAME]
AD_LEN = 28

pytestmark = pytest.mark.skipif(not os.path.exists(A.LIB_PATHS[NAME]),
                                reason="libascon_aead128.so not built")


def flip(b, i):
    b = bytearray(b)
    b[i] ^= 1
    return bytes(b)


@pytest.fixture
def setup():
    key, nonce, ad = os.urandom(KEY_LEN), os.urandom(NONCE_LEN), os.urandom(AD_LEN)
    c = A.make(NAME, key)
    m = os.urandom(1428)
    ct = c.encrypt(nonce, m, ad)
    return c, key, nonce, ad, m, ct


def test_uses_compiled_c():
    assert SOURCE == "ctypes"
    assert isinstance(A.make(NAME, bytes(KEY_LEN)), A.LwcAEAD)


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 1428, 65536])
def test_round_trip_and_length(size):
    key, nonce, ad = os.urandom(KEY_LEN), os.urandom(NONCE_LEN), os.urandom(AD_LEN)
    c = A.make(NAME, key)
    m = os.urandom(size)
    ct = c.encrypt(nonce, m, ad)
    assert len(ct) == size + 16
    assert c.decrypt(nonce, ct, ad) == m


def test_reject_ciphertext_bitflip(setup):
    c, key, nonce, ad, m, ct = setup
    with pytest.raises(A.AuthError):
        c.decrypt(nonce, flip(ct, 0), ad)


def test_reject_tag_bitflip(setup):
    c, key, nonce, ad, m, ct = setup
    with pytest.raises(A.AuthError):
        c.decrypt(nonce, flip(ct, len(ct) - 1), ad)


def test_reject_ad_bitflip(setup):
    c, key, nonce, ad, m, ct = setup
    with pytest.raises(A.AuthError):
        c.decrypt(nonce, ct, flip(ad, 0))


def test_reject_truncated(setup):
    c, key, nonce, ad, m, ct = setup
    with pytest.raises(A.AuthError):
        c.decrypt(nonce, ct[:-1], ad)


def test_reject_wrong_nonce(setup):
    c, key, nonce, ad, m, ct = setup
    with pytest.raises(A.AuthError):
        c.decrypt(flip(nonce, 0), ct, ad)


def test_reject_wrong_key(setup):
    c, key, nonce, ad, m, ct = setup
    with pytest.raises(A.AuthError):
        A.make(NAME, flip(key, 0)).decrypt(nonce, ct, ad)


def _pip_ascon_aead128():
    """Return pip `ascon` if it supports variant="Ascon-AEAD128", else None."""
    try:
        import ascon
        ascon.encrypt(bytes(16), bytes(16), b"", b"", variant="Ascon-AEAD128")
        return ascon
    except Exception:
        return None


def test_same_as_pip_ascon():
    ascon = _pip_ascon_aead128()
    if ascon is None:
        pytest.skip("installed pip ascon does not support variant='Ascon-AEAD128'")
    for _ in range(5):
        k, n, ad = os.urandom(16), os.urandom(16), os.urandom(AD_LEN)
        m = os.urandom(int.from_bytes(os.urandom(2), "little") % 2000)
        assert A.make(NAME, k).encrypt(n, m, ad) == ascon.encrypt(k, n, ad, m, variant="Ascon-AEAD128")


def _kat_vectors(path, counts):
    vecs, cur = {}, {}
    with open(path) as f:
        for line in list(f) + [""]:
            line = line.strip()
            if not line:
                if cur and int(cur["Count"]) in counts:
                    vecs[int(cur["Count"])] = cur
                cur = {}
                if len(vecs) == len(counts):
                    break
                continue
            if "=" in line:
                k, v = [s.strip() for s in line.split("=", 1)]
                cur[k] = v
    return vecs


@pytest.mark.parametrize("count", [1, 2, 3])
def test_official_kat_first_vectors(count):
    if not os.path.exists(KAT_PATH):
        pytest.fail("KAT file not found: " + KAT_PATH)
    e = _kat_vectors(KAT_PATH, {1, 2, 3})[count]
    k, n = bytes.fromhex(e["Key"]), bytes.fromhex(e["Nonce"])
    pt, ad, ct = bytes.fromhex(e["PT"]), bytes.fromhex(e["AD"]), bytes.fromhex(e["CT"])
    c = A.make(NAME, k)
    assert c.encrypt(n, pt, ad) == ct
    assert c.decrypt(n, ct, ad) == pt
