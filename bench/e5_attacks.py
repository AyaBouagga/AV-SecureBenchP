"""
E5: security tests of the protection design (Chapter 3, Section 3.6).
Uses the real E2 receiver (e2_receiver.py) and crafts packets with the E2 packet format.
Runs on loopback, no root needed. Kept separate from the timing runs.

  python3 e5_attacks.py                         # all 7 algorithms (v2 default)
  python3 e5_attacks.py --algs AES-128-GCM ...  # any subset

Each test sends a short scripted sequence of packets to a fresh receiver and compares what the
receiver accepted / rejected with the expected outcome. Output: results/e5_v2/e5_results.csv

v2 (review): a fresh session secret for every test (no key/nonce reuse inside the harness),
every receiver counter is checked (counters not listed must be 0), nonce uniqueness checked for all
7 streams with the packet counts of a real E2 run, and across streams.
"""
import argparse, csv, glob, os, socket, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import aead_iface as A
import e2_common as C

STD = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "Ascon-AEAD128"]
ALL7 = STD + ["Xoodyak", "Schwaemm256-128", "Schwaemm256-256"]
COUNTERS = ("complete", "auth", "replay", "short", "wrong_stream")
PIECES = 3                       # pieces per test frame


class Sender:
    """Builds legitimate packets exactly like e2_sender.py (header as AD, nonce = stream ID || seq)."""
    def __init__(self, alg, secret, sid):
        k, self.nl, self.tl, _ = A.PARAMS[alg]
        self.aead, self.sid, self.seq = A.make(alg, C.stream_key(secret, sid, k)), sid, 0
        self.psize = C.piece_size(self.tl)

    def frame(self, fid):
        pk = []
        data = bytes((fid * 7 + i) % 256 for i in range(self.psize * PIECES - 100))
        for i in range(PIECES):
            piece = data[i * self.psize:(i + 1) * self.psize]
            hdr = C.HDR.pack(self.sid, self.seq, fid, i, PIECES, time.monotonic_ns())
            pk.append(hdr + self.aead.encrypt(C.make_nonce(self.sid, self.seq, self.nl), piece, hdr))
            self.seq += 1
        return pk


def flip(b, i):
    b = bytearray(b); b[i] ^= 1; return bytes(b)


def run_receiver(alg, secret_hex, sid, packets, out, key_override=""):
    """Start a real E2 receiver for stream `sid`, send `packets` (list of bytes) to it, return its counters."""
    os.makedirs(out, exist_ok=True)
    cmd = [sys.executable, os.path.join(HERE, "e2_receiver.py"), "--stream", str(sid), "--alg", alg,
           "--secret", secret_hex, "--out", out, "--idle", "1.0", "--max-time", "30"]
    if key_override:
        cmd += ["--key-override", key_override]
    p = subprocess.Popen(cmd, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for pkt in packets:
        s.sendto(pkt, ("127.0.0.1", C.BASE_PORT + sid))
        time.sleep(0.002)
    p.wait()
    ch = C.STREAMS[sid]
    proc = list(csv.DictReader(open(os.path.join(out, "proc_recv_%s.csv" % ch))))[0]
    frames = list(csv.DictReader(open(os.path.join(out, "recv_%s.csv" % ch))))
    return {"complete": sum(1 for f in frames if f["complete"] == "1"),
            "auth": int(proc["rejected_auth"]), "replay": int(proc["rejected_replay"]),
            "short": int(proc["rejected_short"]), "wrong_stream": int(proc["rejected_wrong_stream"])}


def tests(alg):
    """Yield ((name, packets, receiver stream, key_override, expected counters), secret_hex).
    v2: every test draws its own secret, so no (key, nonce) pair is used twice in the harness."""
    def fresh():
        sec = os.urandom(32)
        return sec, sec.hex()

    sec, sh = fresh(); s = Sender(alg, sec, 0); f0, f1 = s.frame(0), s.frame(1)
    yield ("valid stream (control)", f0 + f1, 0, "", {"complete": 2}), sh

    sec, sh = fresh(); s = Sender(alg, sec, 0); f0, f1 = s.frame(0), s.frame(1)
    yield ("1 bit changed in encrypted data", f0 + [flip(f1[0], C.HDR.size + 5)] + f1[1:], 0, "",
           {"complete": 1, "auth": 1}), sh
    sec, sh = fresh(); s = Sender(alg, sec, 0); f0, f1 = s.frame(0), s.frame(1)
    yield ("1 bit changed in header (associated data)", f0 + [flip(f1[0], 14)] + f1[1:], 0, "",
           {"complete": 1, "auth": 1}), sh
    sec, sh = fresh(); s = Sender(alg, sec, 0); f0, f1 = s.frame(0), s.frame(1)
    yield ("1 bit changed in tag", f0 + [flip(f1[0], len(f1[0]) - 1)] + f1[1:], 0, "",
           {"complete": 1, "auth": 1}), sh
    sec, sh = fresh(); s = Sender(alg, sec, 0); f0, f1 = s.frame(0), s.frame(1)
    yield ("truncated packet (last byte removed)", f0 + [f1[0][:-1]] + f1[1:], 0, "",
           {"complete": 1, "auth": 1}), sh
    sec, sh = fresh(); s = Sender(alg, sec, 0); f0 = s.frame(0)
    yield ("truncated below header size", f0 + [f0[0][:20]], 0, "",
           {"complete": 1, "short": 1}), sh

    sec, sh = fresh(); s = Sender(alg, sec, 0); f0, f1 = s.frame(0), s.frame(1)
    yield ("packet replayed (sent twice)", f0 + f1 + [f0[1]], 0, "",
           {"complete": 2, "replay": 1}), sh
    sec, sh = fresh(); s = Sender(alg, sec, 0); fr = [s.frame(i) for i in range(30)]   # seq 0..89
    old = fr[1][0]                                          # seq 3, never delivered before
    pk = [p for i, f in enumerate(fr) if i != 1 for p in f] + [old]
    yield ("never-seen packet older than the 64-packet window", pk, 0, "",
           {"complete": 29, "replay": 1}), sh
    sec, sh = fresh(); s = Sender(alg, sec, 0); f0, f1 = s.frame(0), s.frame(1)
    yield ("packets reordered inside the window (accepted)", f0[::-1] + [f1[2], f1[0], f1[1]], 0, "",
           {"complete": 2}), sh

    sec, sh = fresh(); f0 = Sender(alg, sec, 0).frame(0)
    yield ("packet of stream 0 sent to stream 1", f0, 1, "", {"wrong_stream": 3}), sh
    sec, sh = fresh(); f0 = Sender(alg, sec, 0).frame(0)
    relabel = [C.HDR.pack(1, *C.HDR.unpack_from(p, 0)[1:]) + p[C.HDR.size:] for p in f0]
    yield ("stream 0 packet relabelled as stream 1", relabel, 1, "", {"auth": 3}), sh

    sec, sh = fresh(); s = Sender(alg, sec, 0); f0, f1 = s.frame(0), s.frame(1)
    yield ("receiver uses a wrong key", f0 + f1, 0, os.urandom(32).hex(), {"auth": 6}), sh


def packet_counts(e2_dirs):
    """Packets per stream in one 15 s E2 run (send_<stream>.csv, column 'packets'). Falls back to an
    upper bound (twice the largest frame sizes seen in v1) if no E2 run is found."""
    for d in e2_dirs:
        files = [os.path.join(d, "send_%s.csv" % ch) for ch in C.STREAMS]
        if all(os.path.exists(f) for f in files):
            out = []
            for f in files:
                with open(f) as fh:
                    out.append(sum(int(r["packets"]) for r in csv.DictReader(fh)))
            return out, d
    return [180 * 220] * 6 + [301 * 1000], "upper bound (no E2 run found)"


def nonce_uniqueness(alg, counts):
    """No nonce repeated under one key over a full session, for all 7 streams, using the same nonce
    construction as the sender; and no nonce shared between two streams."""
    nl = A.PARAMS[alg][1]
    ok, every = True, set()
    total = 0
    for sid, n in enumerate(counts):
        seen = set(C.make_nonce(sid, q, nl) for q in range(n))
        ok &= len(seen) == n
        every |= seen
        total += n
    return ok and len(every) == total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--algs", nargs="*", default=ALL7)
    ap.add_argument("--out", default=os.path.join(HERE, "results", "e5_v2"))
    ap.add_argument("--e2-run", default="", help="an E2 run folder (with send_*.csv) for the packet counts")
    a = ap.parse_args()
    rows = []
    cands = [a.e2_run] if a.e2_run else (sorted(glob.glob(os.path.join(HERE, "results", "e2_v2", "none", "rep*"))) +
                                         sorted(glob.glob(os.path.join(HERE, "results", "e2", "none", "rep*"))))
    counts, src = packet_counts(cands)
    print("packet counts for the nonce check (%s): %s" % (src, counts))
    for alg in a.algs:
        if alg not in A.available():
            sys.exit("algorithm %s not available (check LIB_PATHS)" % alg)
        for k, ((name, pkts, sid, kov, exp), sh) in enumerate(tests(alg)):
            got = run_receiver(alg, sh, sid, pkts, os.path.join(a.out, alg, "t%02d" % k), kov)
            full = dict.fromkeys(COUNTERS, 0)
            full.update(exp)                                     # v2: unlisted counters must be 0
            ok = all(got[key] == v for key, v in full.items())
            exp = full
            rows.append([alg, name, "; ".join("%s=%d" % kv for kv in exp.items()),
                         "; ".join("%s=%d" % kv for kv in got.items()), "PASS" if ok else "FAIL"])
            print("%-18s %-52s %s" % (alg, name, rows[-1][-1]), flush=True)
        ok = nonce_uniqueness(alg, counts)
        rows.append([alg, "no nonce repeated over a 15 s session (7 streams)", "unique", "unique" if ok else "repeat",
                     "PASS" if ok else "FAIL"])
        print("%-18s %-52s %s" % (alg, rows[-1][1], rows[-1][-1]))
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "e5_results.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["alg", "test", "expected", "observed", "result"]); w.writerows(rows)
    bad = sum(r[-1] != "PASS" for r in rows)
    print("\n%d/%d tests passed -> %s" % (len(rows) - bad, len(rows), os.path.join(a.out, "e5_results.csv")))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
