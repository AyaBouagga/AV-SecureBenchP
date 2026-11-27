"""
E2 sender: one process per stream. Preloads the frames of the replay window into memory (so file I/O
is not timed), then at the recorded rate splits each frame into pieces, protects each piece with the
selected AEAD (28-byte header as associated data) and sends it over UDP.
Writes results/<run>/send_<stream>.csv
v2: the SHA-256 of every frame is computed during preload and written in column sha256.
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
    ap.add_argument("--alg", required=True, help="AEAD name from aead_iface.PARAMS, or 'none'")
    ap.add_argument("--nuscenes", required=True)
    ap.add_argument("--log-index", type=int, default=0)
    ap.add_argument("--duration", type=float, default=15.0)
    ap.add_argument("--dst", default="127.0.0.1")
    ap.add_argument("--t0", type=int, required=True, help="monotonic_ns start time shared by all senders")
    ap.add_argument("--secret", required=True, help="session secret, hex")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    sid, ch = a.stream, C.STREAMS[a.stream]
    idx = C.index_nuscenes(a.nuscenes)
    log, start_us, _, frames = C.select_window(idx, a.log_index, a.duration)
    data = [(ts, open(p, "rb").read()) for ts, p in frames[ch]]          # preload
    digests = [hashlib.sha256(fr).hexdigest() for _, fr in data]        # v2: content reference, not timed

    if a.alg == "none":
        aead, tag_len, nonce_len = None, 0, 12
        psize = C.piece_size(16)          # baseline keeps the 1428-byte pieces: same packet count
    else:
        k_len, nonce_len, tag_len, _ = A.PARAMS[a.alg]
        aead = A.make(a.alg, C.stream_key(bytes.fromhex(a.secret), sid, k_len))
        psize = C.piece_size(tag_len)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16 * 1024 * 1024)
    dst = (a.dst, C.BASE_PORT + sid)
    pack = C.HDR.pack

    if time.monotonic_ns() > a.t0:
        sys.exit("sender %s: preload finished after t0, increase --startup in e2_run.py" % ch)
    rows, seq = [], 0
    cpu0 = time.process_time()
    wall0 = a.t0
    for fid, (ts, frame) in enumerate(data):
        release = a.t0 + (ts - start_us) * 1000
        while True:                                   # wait for the recorded release time
            d = release - time.monotonic_ns()
            if d <= 0:
                break
            time.sleep(min(d / 1e9, 0.002) if d > 200_000 else 0)
        late_ns = time.monotonic_ns() - release
        n = max(1, -(-len(frame) // psize))
        prot_ns, wire = 0, 0
        for i in range(n):
            piece = frame[i * psize:(i + 1) * psize]
            hdr = pack(sid, seq, fid, i, n, release)
            t = time.perf_counter_ns()
            body = piece if aead is None else aead.encrypt(C.make_nonce(sid, seq, nonce_len), piece, hdr)
            prot_ns += time.perf_counter_ns() - t
            pkt = hdr + body
            sock.sendto(pkt, dst)
            wire += len(pkt) + C.IPV4 + C.UDP
            seq += 1
        rows.append([fid, ts, len(frame), n, release, late_ns, prot_ns, wire, digests[fid]])
    wall = time.monotonic_ns() - wall0
    cpu = time.process_time() - cpu0

    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "send_%s.csv" % ch), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["frame_id", "ts_us", "frame_bytes", "packets", "release_ns", "release_late_ns",
                    "protect_ns", "wire_bytes", "sha256"])
        w.writerows(rows)
    with open(os.path.join(a.out, "proc_send_%s.csv" % ch), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["stream", "log", "frames", "cpu_s", "wall_s", "cpu_util_pct", "peak_rss_kb"])
        w.writerow([ch, log, len(rows), "%.3f" % cpu, "%.3f" % (wall / 1e9),
                    "%.2f" % (100 * cpu / (wall / 1e9)), hwm_kb()])


if __name__ == "__main__":
    main()
