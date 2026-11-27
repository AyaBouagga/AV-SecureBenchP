"""
Correctness tests for all 7 AEAD candidates of aead_iface.PARAMS (Python 3.8).
Run:  python3 -m pytest -v test_all_aead.py test_ascon_c.py
"""
import os

import pytest

import aead_iface as A

ALGS = list(A.PARAMS)
SIZES = [0, 1, 15, 16, 17, 1428, 1412, 65536]
AD_LEN = 28

# Official NIST LWC KAT files (None = not shipped in the local package; test is skipped, not passed)
KAT_FILES = {
    "Ascon-AEAD128": A.ROOT + "/ascon/ascon-c/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt",
    "Xoodyak": A.ROOT + "/Xoodyak/external/XKCP/tests/TestVectors/LWC_AEAD_KAT_128_128.txt",
    # from the official NIST LWC finalist package (sparkle.zip, schwaemm256128v2 / schwaemm256256v2)
    "Schwaemm256-128": A.ROOT + "/Schwaemm/nist_kat/LWC_AEAD_KAT_128_256.txt",
    "Schwaemm256-256": A.ROOT + "/Schwaemm/nist_kat/LWC_AEAD_KAT_256_256.txt",
}
LWC_ALGS = [n for n in ALGS if A.PARAMS[n][3] == "ctypes"]


def flip(b, i):
    b = bytearray(b)
    b[i] ^= 1
    return bytes(b)


def test_all_seven_available():
    assert len(ALGS) == 7
    assert sorted(A.available()) == sorted(ALGS)


@pytest.mark.parametrize("name", ALGS)
@pytest.mark.parametrize("size", SIZES)
def test_round_trip_and_length(name, size):
    k_len, n_len, t_len, _ = A.PARAMS[name]
    key, nonce, ad = os.urandom(k_len), os.urandom(n_len), os.urandom(AD_LEN)
    c = A.make(name, key)
    m = os.urandom(size)
    ct = c.encrypt(nonce, m, ad)
    assert len(ct) == size + t_len
    assert t_len == (32 if name == "Schwaemm256-256" else 16)
    assert c.decrypt(nonce, ct, ad) == m


@pytest.fixture(params=ALGS)
def packet(request):
    name = request.param
    k_len, n_len, _, _ = A.PARAMS[name]
    key, nonce, ad = os.urandom(k_len), os.urandom(n_len), os.urandom(AD_LEN)
    c = A.make(name, key)
    ct = c.encrypt(nonce, os.urandom(1428), ad)
    return name, c, key, nonce, ad, ct


def test_reject_ciphertext_bitflip(packet):
    name, c, key, nonce, ad, ct = packet
    with pytest.raises(A.AuthError):
        c.decrypt(nonce, flip(ct, 0), ad)


def test_reject_tag_bitflip(packet):
    name, c, key, nonce, ad, ct = packet
    with pytest.raises(A.AuthError):
        c.decrypt(nonce, flip(ct, len(ct) - 1), ad)


def test_reject_ad_bitflip(packet):
    name, c, key, nonce, ad, ct = packet
    with pytest.raises(A.AuthError):
        c.decrypt(nonce, ct, flip(ad, 0))


def test_reject_truncated(packet):
    name, c, key, nonce, ad, ct = packet
    with pytest.raises(A.AuthError):
        c.decrypt(nonce, ct[:-1], ad)


def test_reject_wrong_nonce(packet):
    name, c, key, nonce, ad, ct = packet
    with pytest.raises(A.AuthError):
        c.decrypt(flip(nonce, 0), ct, ad)


def test_reject_wrong_key(packet):
    name, c, key, nonce, ad, ct = packet
    with pytest.raises(A.AuthError):
        A.make(name, flip(key, 0)).decrypt(nonce, ct, ad)


def _first_kat_vectors(path, n=3):
    vecs, cur = [], {}
    with open(path) as f:
        for line in list(f) + [""]:
            line = line.strip()
            if not line:
                if cur:
                    vecs.append(cur)
                cur = {}
                if len(vecs) == n:
                    break
                continue
            if "=" in line:
                k, v = [s.strip() for s in line.split("=", 1)]
                cur[k] = v
    return vecs


@pytest.mark.parametrize("name", LWC_ALGS)
@pytest.mark.parametrize("idx", [0, 1, 2])
def test_official_kat_first_vectors(name, idx):
    path = KAT_FILES.get(name)
    if path is None:
        pytest.skip("no official KAT file available locally for " + name)
    assert os.path.exists(path), "KAT file missing: " + path
    e = _first_kat_vectors(path)[idx]
    assert int(e["Count"]) == idx + 1
    k, n = bytes.fromhex(e["Key"]), bytes.fromhex(e["Nonce"])
    pt, ad, ct = bytes.fromhex(e["PT"]), bytes.fromhex(e["AD"]), bytes.fromhex(e["CT"])
    c = A.make(name, k)
    assert c.encrypt(n, pt, ad) == ct
    assert c.decrypt(n, ct, ad) == pt
