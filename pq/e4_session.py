"""
E4: cost of session setup, classical vs post-quantum (Chapter 3, Section 3.6, RQ4).  (v2)
Run with venv-pq (Python 3.10, liboqs 0.16.0, cryptography 47.0.0), turbo off, pinned:

  cd ~/Documents/MyMasterThesis/AV-SecureBench
  source venv-pq/bin/activate
  taskset -c 2 python pq/e4_session.py            # full run (1,000 repetitions)
  taskset -c 2 python pq/e4_session.py --quick    # trial (50 repetitions)

Protocols (Chapter 3, Section 3.4):
  Classical   : each side sends an ephemeral X25519 value signed with its long-term Ed25519 (or ECDSA
                P-256) key, verifies the peer's signature with the peer's long-term public key, and
                computes the shared secret. Both sides work in parallel.
  Post-quantum: (1) receiver sends an ML-KEM-768 (or HQC-3) public key signed with ML-DSA-65,
                (2) sender verifies, encapsulates, signs (ciphertext || hash of message 1), derives keys,
                (3) receiver verifies, decapsulates, derives keys. Sequential.
  Both        : 7 stream keys derived with HKDF-SHA256. Long-term keys are provisioned in advance.

v2 changes (review):
  - liboqs objects are created OUTSIDE the timed operations (their creation is reported as "init")
  - signatures are made over the real handshake messages and verified with the PEER's long-term key
  - HKDF timing no longer includes the random number generator
  - NEW: the handshakes are EXECUTED end to end (both parties in one process, real messages, keys
    compared) 1,000 times -> e4_handshake.csv with median, P95 and P99 per step and per session
  - the old table (sum of medians) is kept and labelled as a model: e4_sessions_model.csv
  - amortisation for every AEAD found in the E1 summary

Outputs (pq/results_v2/):
  e4_ops.csv, e4_sessions_model.csv, e4_handshake.csv, e4_amortisation.csv, e4_config.json
Network time is not included anywhere (computation only).
"""
import argparse, csv, hashlib, json, os, platform, random, statistics, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("OQS_INSTALL_PATH", os.path.join(HERE, "liboqs-install"))
import oqs
import cryptography
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519, ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

UDP_PAYLOAD = 1500 - 20 - 8          # bytes per UDP datagram on a 1,500-byte MTU
SEED = 2026
RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw
X962 = serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
pc = time.perf_counter_ns


def pct(xs, p):
    xs = sorted(xs); k = (len(xs) - 1) * p / 100; f = int(k); c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def boot_ci(xs, n=1000):
    rng = random.Random(SEED)
    m = sorted(statistics.median(rng.choices(xs, k=len(xs))) for _ in range(n))
    return m[int(0.025 * n)], m[int(0.975 * n)]


def measure(fn, runs, warm):
    for _ in range(warm):
        fn()
    out = []
    for _ in range(runs):
        t = pc(); fn(); out.append((pc() - t) / 1e3)
    return out                                            # microseconds


def packets(n):
    return -(-n // UDP_PAYLOAD)


def h(b):
    return hashlib.sha256(b).digest()


# ------------------------------------------------------------------ operation wrappers
class KemX25519:
    name = "X25519"
    def keygen(self):
        k = x25519.X25519PrivateKey.generate(); return k, k.public_key().public_bytes(*RAW)
    def shared(self, sk, peer_pub):
        return sk.exchange(x25519.X25519PublicKey.from_public_bytes(peer_pub))


class KemOQS:
    """v2: one liboqs object per role, created once. keygen() reuses the receiver object
    (generate_keypair replaces its secret key), encap() reuses the sender object."""
    def __init__(self, label, oqs_name):
        self.name, self.oqs_name = label, oqs_name
        self.rx = oqs.KeyEncapsulation(oqs_name)
        self.tx = oqs.KeyEncapsulation(oqs_name)
    def init(self):
        return oqs.KeyEncapsulation(self.oqs_name)        # timed alone, as "init"
    def keygen(self):
        return self.rx.generate_keypair()
    def encap(self, pk):
        return self.tx.encap_secret(pk)
    def decap(self, ct):
        return self.rx.decap_secret(ct)


class SigEd25519:
    name = "Ed25519"
    def keygen(self):
        k = ed25519.Ed25519PrivateKey.generate(); return k, k.public_key().public_bytes(*RAW)
    def sign(self, sk, m):
        return sk.sign(m)
    def verify(self, pk, m, s):
        ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(s, m); return True


class SigECDSA:
    name = "ECDSA P-256"
    def keygen(self):
        k = ec.generate_private_key(ec.SECP256R1()); return k, k.public_key().public_bytes(*X962)
    def sign(self, sk, m):
        return sk.sign(m, ec.ECDSA(hashes.SHA256()))
    def verify(self, pk, m, s):
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk).verify(s, m, ec.ECDSA(hashes.SHA256()))
        return True


class SigOQS:
    """v2: keygen() returns a signer object that already holds its secret key (created outside timing
    for the long-term keys); verification uses one object created once."""
    def __init__(self, label, oqs_name):
        self.name, self.oqs_name = label, oqs_name
        self.v = oqs.Signature(oqs_name)
        self.kg = oqs.Signature(oqs_name)
    def init(self):
        return oqs.Signature(self.oqs_name)
    def keygen_timed(self):
        return self.kg.generate_keypair()                 # keygen cost only
    def keygen(self):
        k = oqs.Signature(self.oqs_name); return k, k.generate_keypair()
    def sign(self, sk, m):
        return sk.sign(m)
    def verify(self, pk, m, s):
        if not self.v.verify(m, s, pk):
            raise ValueError("signature")
        return True


def hkdf7(secret):
    return [HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                 info=b"AVsecure stream %d" % i).derive(secret) for i in range(7)]


def find(names, *cands):
    for c in cands:
        if c in names:
            return c
    sys.exit("none of %s enabled in this liboqs build" % (cands,))


# ------------------------------------------------------------------ executed handshakes (v2)
def handshake_classical(xk, sg, rx_lt, tx_lt):
    """Both parties in one process. Returns (rx_part1, tx_part1, rx_part2, tx_part2) in ns.
    Critical path = max(part1) + max(part2), because the two sides run in parallel."""
    t0 = pc(); a_sk, a_pub = xk.keygen(); a_sig = sg.sign(rx_lt[0], a_pub); t1 = pc()       # receiver
    b_sk, b_pub = xk.keygen(); b_sig = sg.sign(tx_lt[0], b_pub); t2 = pc()                  # sender
    sg.verify(tx_lt[1], b_pub, b_sig); ka = hkdf7(xk.shared(a_sk, b_pub)); t3 = pc()        # receiver
    sg.verify(rx_lt[1], a_pub, a_sig); kb = hkdf7(xk.shared(b_sk, a_pub)); t4 = pc()        # sender
    if ka != kb:
        raise AssertionError("classical handshake: keys differ")
    return t1 - t0, t2 - t1, t3 - t2, t4 - t3, len(a_pub) + len(a_sig), len(b_pub) + len(b_sig)


def handshake_pq(kem, sg, rx_lt, tx_lt):
    """Sequential. Returns (step1, step2, step3) in ns and the two message sizes."""
    t0 = pc()
    pk = kem.keygen(); s1 = sg.sign(rx_lt[0], pk)                                           # 1 receiver
    t1 = pc()
    sg.verify(rx_lt[1], pk, s1); ct, ss_tx = kem.encap(pk)                                  # 2 sender
    m2 = ct + h(pk + s1); s2 = sg.sign(tx_lt[0], m2); k_tx = hkdf7(ss_tx)
    t2 = pc()
    sg.verify(tx_lt[1], m2, s2); ss_rx = kem.decap(ct); k_rx = hkdf7(ss_rx)                 # 3 receiver
    t3 = pc()
    if k_tx != k_rx:
        raise AssertionError("post-quantum handshake: keys differ")
    return t1 - t0, t2 - t1, t3 - t2, len(pk) + len(s1), len(ct) + len(s2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "results_v2"))
    ap.add_argument("--e1", default=os.path.join(HERE, "..", "bench", "results", "e1_summary.csv"))
    a = ap.parse_args()
    runs, warm = (50, 5) if a.quick else (1000, 50)
    kems_on, sigs_on = oqs.get_enabled_kem_mechanisms(), oqs.get_enabled_sig_mechanisms()
    mlkem = KemOQS("ML-KEM-768", find(kems_on, "ML-KEM-768"))
    hqc = KemOQS("HQC-3", find(kems_on, "HQC-3", "HQC-192"))
    mldsa = SigOQS("ML-DSA-65", find(sigs_on, "ML-DSA-65"))
    xk, ed, ecd = KemX25519(), SigEd25519(), SigECDSA()
    os.makedirs(a.out, exist_ok=True)
    T, ops = {}, []

    def rec(alg, op, xs):
        lo, hi = boot_ci(xs); T[(alg, op)] = statistics.median(xs)
        ops.append([alg, op, len(xs), "%.2f" % statistics.median(xs), "%.2f" % pct(xs, 95),
                    "%.2f" % pct(xs, 99), "%.2f" % lo, "%.2f" % hi])
        print("%-12s %-12s median %10.2f us   p99 %10.2f us" % (alg, op, statistics.median(xs), pct(xs, 99)), flush=True)

    # long-term signature keys, provisioned before any timing (one pair per side and per algorithm)
    LT = {sg.name: (sg.keygen(), sg.keygen()) for sg in (ed, ecd, mldsa)}

    # --- key agreement ---
    rec("X25519", "keygen", measure(xk.keygen, runs, warm))
    ska, pa = xk.keygen(); skb, pb = xk.keygen()
    rec("X25519", "shared", measure(lambda: xk.shared(ska, pb), runs, warm))
    sizes = {"X25519": {"public": len(pa)}}
    for kem in (mlkem, hqc):
        rec(kem.name, "init", measure(kem.init, runs, warm))
        rec(kem.name, "keygen", measure(kem.keygen, runs, warm))
        pk = kem.keygen()
        rec(kem.name, "encaps", measure(lambda: kem.encap(pk), runs, warm))
        ct, ss = kem.encap(pk)
        if kem.decap(ct) != ss:
            sys.exit("%s: decapsulation gives a different secret" % kem.name)
        rec(kem.name, "decaps", measure(lambda: kem.decap(ct), runs, warm))
        sizes[kem.name] = {"public": len(pk), "ciphertext": len(ct)}
    # --- signatures, over a message of the size they sign in the handshake ---
    msg = {"Ed25519": pa, "ECDSA P-256": pa, "ML-DSA-65": mlkem.keygen()}
    for sg in (ed, ecd, mldsa):
        (rsk, rpk), _ = LT[sg.name]
        if sg is mldsa:
            rec(sg.name, "init", measure(sg.init, runs, warm))
            rec(sg.name, "keygen", measure(sg.keygen_timed, runs, warm))
        else:
            rec(sg.name, "keygen", measure(sg.keygen, runs, warm))
        m = msg[sg.name]
        rec(sg.name, "sign", measure(lambda: sg.sign(rsk, m), runs, warm))
        s = sg.sign(rsk, m)
        rec(sg.name, "verify", measure(lambda: sg.verify(rpk, m, s), runs, warm))
        sizes[sg.name] = {"public": len(rpk), "signature": len(s)}
    secret = os.urandom(32)
    rec("HKDF-SHA256", "7 keys", measure(lambda: hkdf7(secret), runs, warm))

    with open(os.path.join(a.out, "e4_ops.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["alg", "op", "runs", "median_us", "p95_us", "p99_us", "ci_low_us", "ci_high_us"])
        w.writerows(ops)

    # --- model: sum of the median operation times (kept from v1, now labelled as a model) ---
    H = T[("HKDF-SHA256", "7 keys")]
    model = []
    for sg in (ed, ecd):
        sig = sizes[sg.name]["signature"]
        side = T[("X25519", "keygen")] + T[(sg.name, "sign")] + T[(sg.name, "verify")] + T[("X25519", "shared")] + H
        m1 = sizes["X25519"]["public"] + sig
        model.append(["X25519 + " + sg.name, side, side, side, 2 * m1, 2, 2 * packets(m1)])
    for kem in (mlkem, hqc):
        sig = sizes["ML-DSA-65"]["signature"]
        m1 = sizes[kem.name]["public"] + sig; m2 = sizes[kem.name]["ciphertext"] + sig      # the hash is signed, not sent
        rx1 = T[(kem.name, "keygen")] + T[("ML-DSA-65", "sign")]
        tx = T[("ML-DSA-65", "verify")] + T[(kem.name, "encaps")] + T[("ML-DSA-65", "sign")] + H
        rx2 = T[("ML-DSA-65", "verify")] + T[(kem.name, "decaps")] + H
        model.append(["%s + ML-DSA-65" % kem.name, rx1 + rx2, tx, rx1 + tx + rx2, m1 + m2, 2,
                      packets(m1) + packets(m2)])
    with open(os.path.join(a.out, "e4_sessions_model.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["configuration", "receiver_compute_us", "sender_compute_us", "critical_path_us",
                    "bytes_exchanged", "messages", "udp_packets"])
        for r in model:
            w.writerow([r[0], "%.1f" % r[1], "%.1f" % r[2], "%.1f" % r[3], r[4], r[5], r[6]])

    # --- executed handshakes (v2) ---
    print("\nexecuted handshakes (%d runs each):" % runs)
    hs = []
    crit = {}
    for sg in (ed, ecd):
        rx_lt, tx_lt = LT[sg.name]
        for _ in range(warm):
            handshake_classical(xk, sg, rx_lt, tx_lt)
        res = [handshake_classical(xk, sg, rx_lt, tx_lt) for _ in range(runs)]
        cp = [(max(r[0], r[1]) + max(r[2], r[3])) / 1e3 for r in res]
        rxs = [(r[0] + r[2]) / 1e3 for r in res]; txs = [(r[1] + r[3]) / 1e3 for r in res]
        b = res[0][4] + res[0][5]
        name = "X25519 + " + sg.name
        crit[name] = statistics.median(cp)
        hs.append([name, runs, "%.1f" % statistics.median(rxs), "%.1f" % statistics.median(txs), "", "", "",
                   "%.1f" % statistics.median(cp), "%.1f" % pct(cp, 95), "%.1f" % pct(cp, 99), b,
                   packets(res[0][4]) + packets(res[0][5])])
    for kem in (mlkem, hqc):
        rx_lt, tx_lt = LT["ML-DSA-65"]
        n = runs if kem is mlkem else max(20, runs // 10)       # HQC is ~1000x slower: fewer runs
        for _ in range(min(warm, n)):
            handshake_pq(kem, mldsa, rx_lt, tx_lt)
        res = [handshake_pq(kem, mldsa, rx_lt, tx_lt) for _ in range(n)]
        s1 = [r[0] / 1e3 for r in res]; s2 = [r[1] / 1e3 for r in res]; s3 = [r[2] / 1e3 for r in res]
        cp = [(r[0] + r[1] + r[2]) / 1e3 for r in res]
        name = "%s + ML-DSA-65" % kem.name
        crit[name] = statistics.median(cp)
        hs.append([name, n, "%.1f" % statistics.median([x + z for x, z in zip(s1, s3)]),
                   "%.1f" % statistics.median(s2), "%.1f" % statistics.median(s1), "%.1f" % statistics.median(s2),
                   "%.1f" % statistics.median(s3), "%.1f" % statistics.median(cp), "%.1f" % pct(cp, 95),
                   "%.1f" % pct(cp, 99), res[0][3] + res[0][4], packets(res[0][3]) + packets(res[0][4])])
    with open(os.path.join(a.out, "e4_handshake.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["configuration", "runs", "receiver_us_median", "sender_us_median", "step1_us_median",
                    "step2_us_median", "step3_us_median", "critical_path_us_median", "critical_path_us_p95",
                    "critical_path_us_p99", "bytes_exchanged", "udp_packets"])
        w.writerows(hs)
    print("%-28s %12s %12s %12s %9s %8s" % ("configuration", "model (us)", "median (us)", "p99 (us)", "bytes", "packets"))
    for r, m in zip(hs, model):
        print("%-28s %12.1f %12s %12s %9d %8d" % (r[0], m[3], r[7], r[9], r[10], r[11]))

    # --- amortisation over N frames, using the E1 AEAD cost per frame, every AEAD in E1 ---
    am = []
    if os.path.exists(a.e1):
        with open(a.e1) as f:
            E1 = {(r["alg"], int(r["size"])): float(r["median_ns"]) / 1e3
                  for r in csv.DictReader(f) if r["op"] == "enc"}
        for aead in sorted({k[0] for k in E1}):
            for size, label in ((149639, "camera frame"), (694400, "LiDAR scan")):
                per = E1.get((aead, size))
                if per is None:
                    continue
                for name, cp in crit.items():
                    for n in (1, 100, 10000):
                        tot = cp + n * per
                        am.append([name, aead, label, n, "%.1f" % cp, "%.1f" % (n * per), "%.1f" % tot,
                                   "%.2f" % (100 * cp / tot)])
        with open(os.path.join(a.out, "e4_amortisation.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["configuration", "aead", "frame", "frames_N", "setup_us", "aead_us", "session_us",
                        "setup_share_pct"])
            w.writerows(am)
        print("\namortisation: %d rows (setup = executed handshake median)" % len(am))
    else:
        print("note: %s not found, amortisation skipped" % a.e1)

    json.dump({"python": sys.version, "platform": platform.platform(), "runs": runs, "warmup": warm,
               "liboqs": oqs.oqs_version(), "liboqs_python": oqs.oqs_python_version(),
               "cryptography": cryptography.__version__, "sizes_bytes": sizes,
               "oqs_names": {"ML-KEM-768": mlkem.oqs_name, "HQC-3": hqc.oqs_name, "ML-DSA-65": mldsa.oqs_name},
               "version": "v2", "start": time.strftime("%Y-%m-%d %H:%M:%S")},
              open(os.path.join(a.out, "e4_config.json"), "w"), indent=1)
    print("\nsizes (bytes):", sizes)
    print("done ->", a.out)


if __name__ == "__main__":
    main()
