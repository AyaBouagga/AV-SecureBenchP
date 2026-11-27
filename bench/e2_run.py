"""
E2 orchestrator: for each configuration (baseline 'none' + each AEAD) and each repetition, starts the
7 receivers, then the 7 senders (6 cameras at 12 Hz + LiDAR at 20 Hz, concurrently), waits, and stores
everything in results/e2/<alg>/rep<k>/. Then runs e2_summary.py.

Loopback test (no root, no namespaces):
  python3 e2_run.py --nuscenes ../data/nuscenes --algs AES-128-GCM --reps 1 --duration 5
Real E2 (namespaces from setup_netns.sh, needs root):
  sudo ../venv/bin/python3 e2_run.py --netns --nuscenes ../data/nuscenes
"""
import argparse, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import aead_iface as A
import e2_common as C

ALL = ["none", "AES-128-GCM", "Ascon-AEAD128", "Xoodyak", "Schwaemm256-128",
       "AES-256-GCM", "ChaCha20-Poly1305", "Schwaemm256-256"]


def chown_back(path):
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid:
        subprocess.call(["chown", "-R", "%s:%s" % (uid, gid), path])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nuscenes", required=True)
    ap.add_argument("--algs", nargs="*", default=ALL)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--duration", type=float, default=15.0, help="seconds of recording replayed")
    ap.add_argument("--log-index", type=int, default=0, help="which nuScenes recording")
    ap.add_argument("--netns", action="store_true", help="sender in netns avtx, receiver in avrx")
    ap.add_argument("--startup", type=float, default=20.0, help="seconds allowed for preloading frames")
    ap.add_argument("--cpus", default="", help="optional taskset CPU list for all processes, e.g. 1-7")
    ap.add_argument("--out", default=os.path.join(HERE, "results", "e2_v2"))   # v2: never overwrites v1
    a = ap.parse_args()

    if "none" not in a.algs:
        print("warning: no baseline 'none' in --algs, overhead cannot be computed")
    for alg in a.algs:
        if alg != "none" and alg not in A.available():
            sys.exit("algorithm %s not available (check LIB_PATHS)" % alg)
    py = sys.executable
    tx = ["ip", "netns", "exec", "avtx"] if a.netns else []
    rx = ["ip", "netns", "exec", "avrx"] if a.netns else []
    dst = "10.10.0.2" if a.netns else "127.0.0.1"
    pin = ["taskset", "-c", a.cpus] if a.cpus else []

    log, s, e, frames = C.select_window(C.index_nuscenes(a.nuscenes), a.log_index, a.duration)
    print("recording %s, %.1f s, frames: %s" % (log, (e - s) / 1e6,
          ", ".join("%s=%d" % (ch, len(frames[ch])) for ch in C.STREAMS)))

    for rep in range(1, a.reps + 1):
        for alg in a.algs:
            out = os.path.join(a.out, alg, "rep%d" % rep)
            os.makedirs(out, exist_ok=True)
            secret = os.urandom(32).hex()
            recv = [subprocess.Popen(rx + pin + [py, os.path.join(HERE, "e2_receiver.py"), "--stream", str(i),
                                     "--alg", alg, "--secret", secret, "--out", out])
                    for i in range(len(C.STREAMS))]
            time.sleep(1.0)
            t0 = time.monotonic_ns() + int(a.startup * 1e9)
            send = [subprocess.Popen(tx + pin + [py, os.path.join(HERE, "e2_sender.py"), "--stream", str(i),
                                     "--alg", alg, "--nuscenes", a.nuscenes, "--log-index", str(a.log_index),
                                     "--duration", str(a.duration), "--dst", dst, "--t0", str(t0),
                                     "--secret", secret, "--out", out])
                    for i in range(len(C.STREAMS))]
            rc = [p.wait() for p in send] + [p.wait() for p in recv]
            print("rep %d  %-18s  exit codes %s" % (rep, alg, rc), flush=True)
            if any(rc):
                sys.exit("a process failed, see messages above")
            time.sleep(2.0)                     # let the machine settle between runs
    chown_back(a.out)
    subprocess.call([py, os.path.join(HERE, "e2_summary.py"), "--dir", a.out])
    chown_back(a.out)


if __name__ == "__main__":
    main()
