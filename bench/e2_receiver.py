"""
E2 receiver: one process per stream. For each packet: replay-window check, AEAD verify+decrypt
with the header as associated data, window update only after a valid tag, frame reassembly.
A frame counts as received only when all its pieces arrived and verified.
Latency = time the last piece of the frame is verified - frame release time at the sender
(both from the same monotonic clock of the computer).
Writes results/<run>/recv_<stream>.csv and proc_recv_<stream>.csv
v2 (review): the decrypted pieces are kept and the frame is rebuilt; its SHA-256 is computed AFTER the
latency is taken (columns frame_bytes, sha256). Wall time for CPU % runs from the first to the LAST
packet, without the idle wait at the end.
"""
import argparse, csv, hashlib, os, socket, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aead_iface as A
import e2_common as C


def hwm_kb():
    for l in open("/proc/self/status"):
        if l.startswith("VmHWM"):
            return int(l.split()[1])
    return -1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stream", type=int, required=True)
    ap.add_argument("--alg", required=True)
    ap.add_argument("--secret", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--idle", type=float, default=3.0, help="stop after this many seconds without packets")
    ap.add_argument("--max-time", type=float, default=600.0)
    ap.add_argument("--key-override", default="", help="E5 wrong-key test: use this hex secret instead")
    a = ap.parse_args()

    sid, ch = a.stream, C.STREAMS[a.stream]
    secret = bytes.fromhex(a.key_override or a.secret)
    if a.alg == "none":
        aead, nonce_len = None, 12
    else:
        k_len, nonce_len, _, _ = A.PARAMS[a.alg]
        aead = A.make(a.alg, C.stream_key(secret, sid, k_len))

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024 * 1024)
    sock.bind(("0.0.0.0", C.BASE_PORT + sid))
    sock.settimeout(0.2)
    rcvbuf = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)

    win = C.ReplayWindow()
    frames = {}       # fid -> [pieces_needed, {piece_idx: plaintext}, release_ns, verify_ns]
    done = {}         # fid -> row
    rej = {"auth": 0, "replay": 0, "short": 0, "wrong_stream": 0}
    pk_total = 0
    unpack, HS = C.HDR.unpack_from, C.HDR.size
    last, t_start, first, last_ns = time.monotonic(), time.monotonic(), None, None
    cpu0 = None
    while True:
        try:
            pkt = sock.recv(65535)
        except socket.timeout:
            now = time.monotonic()
            if (first is not None and now - last > a.idle) or now - t_start > a.max_time:
                break
            continue
        now_ns = time.monotonic_ns()
        if first is None:
            first, cpu0, wall0 = now_ns, time.process_time(), now_ns
        last = time.monotonic()
        last_ns = now_ns
        pk_total += 1
        if len(pkt) < HS:
            rej["short"] += 1
            continue
        s, seq, fid, i, n, rel = unpack(pkt, 0)
        if s != sid:
            rej["wrong_stream"] += 1
            continue
        if not win.check(seq):
            rej["replay"] += 1
            continue
        t = time.perf_counter_ns()
        if aead is None:
            ok, pt = True, pkt[HS:]
        else:
            try:
                pt = aead.decrypt(C.make_nonce(sid, seq, nonce_len), pkt[HS:], pkt[:HS])
                ok = True
            except A.AuthError:
                ok = False
        v = time.perf_counter_ns() - t
        if not ok:
            rej["auth"] += 1
            continue
        win.update(seq)
        if fid in done:
            continue
        st = frames.get(fid)
        if st is None:
            st = frames[fid] = [n, {}, rel, 0]
        st[1][i] = pt
        st[3] += v
        if len(st[1]) == st[0]:
            lat = time.monotonic_ns() - st[2]                  # latency first: timing unchanged
            whole = b"".join(st[1][k] for k in range(st[0]))  # rebuild the frame (outside latency)
            done[fid] = [fid, st[0], 1, lat, st[3], len(whole), hashlib.sha256(whole).hexdigest()]
            del frames[fid]
    wall = (last_ns - first) if first else 0                   # v2: first to last packet
    cpu = (time.process_time() - cpu0) if cpu0 is not None else 0.0
    for fid, st in frames.items():                       # incomplete frames
        done[fid] = [fid, st[0], 0, "", st[3], "", ""]

    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "recv_%s.csv" % ch), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["frame_id", "packets", "complete", "latency_ns", "verify_ns", "frame_bytes", "sha256"])
        for fid in sorted(done):
            w.writerow(done[fid])
    with open(os.path.join(a.out, "proc_recv_%s.csv" % ch), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["stream", "packets_received", "rejected_auth", "rejected_replay", "rejected_short",
                    "rejected_wrong_stream", "cpu_s", "wall_s", "cpu_util_pct", "peak_rss_kb", "rcvbuf_bytes"])
        w.writerow([ch, pk_total, rej["auth"], rej["replay"], rej["short"], rej["wrong_stream"],
                    "%.3f" % cpu, "%.3f" % (wall / 1e9),
                    "%.2f" % (100 * cpu / (wall / 1e9)) if wall else "", hwm_kb(), rcvbuf])


if __name__ == "__main__":
    main()
