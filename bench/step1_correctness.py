"""
STEP 1 - Correctness prerequisite (Chapter 3, Section 3.6). Run this before any timing.  (v2)

  python3 step1_correctness.py                  # everything, official KAT files found automatically
  python3 step1_correctness.py --kat Xoodyak=/other/path/LWC_AEAD_KAT_128_128.txt   # override one path

v2 changes (review):
  - the official KAT files of the 4 lightweight algorithms are run BY DEFAULT (paths under ROOT)
  - AES-GCM and ChaCha20-Poly1305 vectors check the FULL output (ciphertext + tag), not only the tag
  - anything that could not be checked is written as SKIPPED, never silently left out
  - the script fails (exit 1) unless all 7 algorithms and all 4 KAT files were checked
    (use --allow-missing only for a partial trial)

Output: results/correctness_v2.csv (one row per check: PASS, FAIL or SKIPPED).
"""
import argparse, csv, os, sys
import aead_iface as A

SIZES = [0, 1, 15, 16, 17, 64, 1428, 1412, 65536, 1024 * 1024, 6 * 1024 * 1024]

DEFAULT_KAT = {   # official NIST LWC vector files shipped with each C package
    "Ascon-AEAD128":   A.ROOT + "/ascon/ascon-c/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt",
    "Xoodyak":         A.ROOT + "/Xoodyak/external/XKCP/tests/TestVectors/LWC_AEAD_KAT_128_128.txt",
    "Schwaemm256-128": A.ROOT + "/Schwaemm/nist_kat/LWC_AEAD_KAT_128_256.txt",
    "Schwaemm256-256": A.ROOT + "/Schwaemm/nist_kat/LWC_AEAD_KAT_256_256.txt",
}


def rt_and_negative(name):
    k_len, n_len, t_len, _ = A.PARAMS[name]
    key, nonce, ad = os.urandom(k_len), os.urandom(n_len), os.urandom(28)
    c = A.make(name, key)
    rows = []
    for n in SIZES:
        m = os.urandom(n)
        ct = c.encrypt(nonce, m, ad)
        ok = (len(ct) == n + t_len) and (c.decrypt(nonce, ct, ad) == m)
        rows.append((name, "round trip %d B" % n, ok))
    m = os.urandom(1428)
    ct = c.encrypt(nonce, m, ad)

    def rejects(f):
        try:
            f()
            return False
        except A.AuthError:
            return True

    def flip(b, i):
        b = bytearray(b); b[i] ^= 1; return bytes(b)

    rows += [
        (name, "reject: bit flip in ciphertext", rejects(lambda: c.decrypt(nonce, flip(ct, 0), ad))),
        (name, "reject: bit flip in tag", rejects(lambda: c.decrypt(nonce, flip(ct, len(ct) - 1), ad))),
        (name, "reject: bit flip in header (AD)", rejects(lambda: c.decrypt(nonce, ct, flip(ad, 0)))),
        (name, "reject: truncated packet", rejects(lambda: c.decrypt(nonce, ct[:-1], ad))),
        (name, "reject: wrong nonce", rejects(lambda: c.decrypt(flip(nonce, 0), ct, ad))),
        (name, "reject: wrong key", rejects(lambda: A.make(name, flip(key, 0)).decrypt(nonce, ct, ad))),
    ]
    return rows


def lwc_kat(name, path):
    """Parse an NIST LWC KAT file (Count, Key, Nonce, PT, AD, CT blocks); check encrypt AND decrypt."""
    c_cache, cur = {}, {}
    st = {"fails": 0, "total": 0}

    def check(e):
        k, n = bytes.fromhex(e["Key"]), bytes.fromhex(e["Nonce"])
        pt, ad, ctx = bytes.fromhex(e["PT"]), bytes.fromhex(e["AD"]), bytes.fromhex(e["CT"])
        if k not in c_cache:
            c_cache[k] = A.make(name, k)
        c = c_cache[k]
        st["total"] += 1
        if c.encrypt(n, pt, ad) != ctx or c.decrypt(n, ctx, ad) != pt:
            st["fails"] += 1

    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                if cur:
                    check(cur); cur = {}
                continue
            if "=" in line:
                k, v = [s.strip() for s in line.split("=", 1)]
                cur[k] = v
    if cur:
        check(cur)
    return (name, "official KAT %s (%d vectors, %d failed)" % (os.path.basename(path), st["total"], st["fails"]),
            st["fails"] == 0 and st["total"] > 0)


def builtin_kat():
    """Full-output vectors: RFC 8439 2.8.2 (ChaCha20-Poly1305), GCM test cases 4 and 16 (AES-128/256),
    through aead_iface, i.e. the same code path as the benchmarks."""
    rows = []
    # RFC 8439 section 2.8.2
    key = bytes(range(0x80, 0xa0)); nonce = bytes.fromhex("070000004041424344454647")
    ad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
          b"for the future, sunscreen would be it.")
    ct = bytes.fromhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                       "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                       "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                       "3ff4def08e4b7a9de576d26586cec64b6116")
    tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
    c = A.make("ChaCha20-Poly1305", key)
    rows.append(("ChaCha20-Poly1305", "RFC 8439 2.8.2 vector (ciphertext + tag, and decrypt)",
                 c.encrypt(nonce, pt, ad) == ct + tag and c.decrypt(nonce, ct + tag, ad) == pt))
    # GCM specification test cases 4 (AES-128) and 16 (AES-256, key = k || k)
    k = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
    iv = bytes.fromhex("cafebabefacedbaddecaf888")
    p = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    a = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    ct4 = bytes.fromhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091")
    t4 = bytes.fromhex("5bc94fbc3221a5db94fae95ae7121a47")
    ct16 = bytes.fromhex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                         "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662")
    t16 = bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b")
    c = A.make("AES-128-GCM", k)
    rows.append(("AES-128-GCM", "GCM test case 4 (ciphertext + tag, and decrypt)",
                 c.encrypt(iv, p, a) == ct4 + t4 and c.decrypt(iv, ct4 + t4, a) == p))
    c = A.make("AES-256-GCM", k + k)
    rows.append(("AES-256-GCM", "GCM test case 16 (ciphertext + tag, and decrypt)",
                 c.encrypt(iv, p, a) == ct16 + t16 and c.decrypt(iv, ct16 + t16, a) == p))
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--kat", action="append", default=[], help="Name=path, overrides a default KAT path")
    ap.add_argument("--allow-missing", action="store_true", help="partial trial: do not fail on SKIPPED")
    ap.add_argument("--out", default=os.path.join("results", "correctness_v2.csv"))
    args = ap.parse_args()

    kat = dict(DEFAULT_KAT)
    for spec in args.kat:
        n, p = spec.split("=", 1)
        kat[n] = p
    algs = A.available()
    rows = []                         # (algorithm, check, True / False / None=SKIPPED)
    for n in A.PARAMS:
        if n not in algs:
            rows.append((n, "library not loadable (check LIB_PATHS in aead_iface.py): %s"
                         % A.LIB_PATHS.get(n, "?"), None))
    rows += builtin_kat()
    for n in algs:
        rows += rt_and_negative(n)
    for n, p in kat.items():
        if n not in algs:
            rows.append((n, "official KAT not run: algorithm not available", None))
        elif not os.path.isfile(p):
            rows.append((n, "official KAT not run: file not found %s" % p, None))
        else:
            rows.append(lwc_kat(n, p))

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    label = {True: "PASS", False: "FAIL", None: "SKIPPED"}
    with open(args.out, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["algorithm", "check", "result"])
        for r in rows:
            w.writerow([r[0], r[1], label[r[2]]])
    bad = [r for r in rows if r[2] is False]
    skip = [r for r in rows if r[2] is None]
    for r in bad:
        print("FAIL:", r[0], "-", r[1])
    for r in skip:
        print("SKIPPED:", r[0], "-", r[1])
    npass = sum(1 for r in rows if r[2] is True)
    print("%d PASS, %d FAIL, %d SKIPPED -> %s" % (npass, len(bad), len(skip), args.out))
    sys.exit(1 if bad or (skip and not args.allow_missing) else 0)
