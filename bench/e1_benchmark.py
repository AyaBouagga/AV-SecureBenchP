"""
E1 - AEAD benchmark (Chapter 3, Section 3.6). Run only after step1_correctness.py passes.

  taskset -c 2 python3 e1_benchmark.py                 # all available algorithms
  taskset -c 2 python3 e1_benchmark.py --quick         # fast trial run (fewer repetitions)
  taskset -c 2 python3 e1_benchmark.py --extra 512000 --extra 680000   # add nuScenes sizes (bytes)

Outputs (results/):
  e1_raw.csv     one row per timed batch: alg, op, size, batch, ns_per_op
  e1_summary.csv per alg/op/size: median, p95, p99, 95% bootstrap CI of the median, MB/s, bytes added
  e1_fit.csv     per alg/op: intercept a (ns), slope b (ns/byte) of T(n) = a + b*n, call cost at 0 B
  e1_resources.csv per alg: peak memory (KB, separate process) and .so code size (bytes)
"""
import argparse, csv, os, platform, random, statistics, subprocess, sys, time, json
import aead_iface as A

SIZES = [16, 64, 256, 1024, 4096, 16384, 65536, 262144, 1048576, 6 * 1024 * 1024]
WARMUP, RUNS = 100, 1000
MIN_BATCH_NS = 1_000_000      # small payloads: repeat the op until one batch lasts >= 1 ms
AD = bytes(28)                # 28-byte header used as associated data
SEED = 2026


def rbytes(rng, n):
    """Seeded random bytes (random.randbytes needs Python 3.9; this works on 3.8)."""
    return rng.getrandbits(8 * n).to_bytes(n, "little") if n else b""


def pct(xs, p):
    xs = sorted(xs); k = (len(xs) - 1) * p / 100
    f = int(k); c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def boot_ci(xs, n=1000):
    rng = random.Random(SEED)
    meds = sorted(statistics.median(rng.choices(xs, k=len(xs))) for _ in range(n))
    return meds[int(0.025 * n)], meds[int(0.975 * n)]


def batch_size(fn):
    b = 1
    while True:
        t = time.perf_counter_ns()
        for _ in range(b): fn()
        if time.perf_counter_ns() - t >= MIN_BATCH_NS or b >= 1 << 20:
            return b
        b *= 2


def time_op(fn, runs):
    b = batch_size(fn)
    for _ in range(WARMUP): fn()
    out = []
    for _ in range(runs):
        t = time.perf_counter_ns()
        for _ in range(b): fn()
        out.append((time.perf_counter_ns() - t) / b)
    return b, out


def fit(points):
    """Weighted least squares with weights 1/y^2 (relative error), so that the large payloads
    do not swamp the small ones and the intercept a stays meaningful."""
    w = [1 / (y * y) for _, y in points]
    sw = sum(w)
    mx = sum(wi * x for wi, (x, _) in zip(w, points)) / sw
    my = sum(wi * y for wi, (_, y) in zip(w, points)) / sw
    b = sum(wi * (x - mx) * (y - my) for wi, (x, y) in zip(w, points)) / \
        sum(wi * (x - mx) ** 2 for wi, (x, _) in zip(w, points))
    return my - b * mx, b


def peak_memory_child(name, size):
    """Peak RSS (VmHWM, KB) of a fresh process that runs only this algorithm, minus a process that
    loads the same modules but runs nothing. (ru_maxrss is not used: Linux keeps the parent's value.)"""
    code = ("import os,aead_iface as A\n"
            "n=%r; s=%d\n"
            "if n:\n"
            "  k,nl,_,_=A.PARAMS[n]; c=A.make(n,os.urandom(k)); m=os.urandom(s); no=os.urandom(nl)\n"
            "  for _ in range(20): c.decrypt(no,c.encrypt(no,m,bytes(28)),bytes(28))\n"
            "print([l.split()[1] for l in open('/proc/self/status') if l.startswith('VmHWM')][0])\n") % (name, size)
    run = lambda c: int(subprocess.check_output([sys.executable, "-c", c], cwd=os.path.dirname(os.path.abspath(__file__))))
    base = run(code.replace("n=%r" % name, "n=None"))
    return run(code) - base


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--extra", action="append", type=int, default=[], help="extra payload size in bytes")
    ap.add_argument("--algs", nargs="*")
    args = ap.parse_args()
    runs = 50 if args.quick else RUNS
    sizes = sorted(set(SIZES + args.extra))
    algs = args.algs or A.available()
    os.makedirs("results", exist_ok=True)
    rng = random.Random(SEED)

    with open("results/e1_config.json", "w") as f:
        json.dump({"python": sys.version, "platform": platform.platform(), "machine": platform.processor(),
                   "runs": runs, "warmup": WARMUP, "sizes": sizes, "algs": algs, "seed": SEED,
                   "lib_paths": A.LIB_PATHS, "start": time.strftime("%Y-%m-%d %H:%M:%S")}, f, indent=1)

    raw = open("results/e1_raw.csv", "w", newline=""); rw = csv.writer(raw)
    rw.writerow(["alg", "source", "op", "size", "batch", "ns_per_op"])
    summ, fits = [], []
    for name in algs:
        k, nl, tl, src = A.PARAMS[name]
        c = A.make(name, rbytes(rng, k))
        nonce = rbytes(rng, nl)
        med = {"enc": [], "dec": []}
        for size in [0] + sizes:
            m = rbytes(rng, size)
            ct = c.encrypt(nonce, m, AD)
            for op, fn in (("enc", lambda: c.encrypt(nonce, m, AD)), ("dec", lambda: c.decrypt(nonce, ct, AD))):
                b, xs = time_op(fn, runs)
                for x in xs: rw.writerow([name, src, op, size, b, f"{x:.1f}"])
                md = statistics.median(xs); lo, hi = boot_ci(xs)
                mbps = size / md * 1e3 if size else 0  # bytes/ns *1e3 = MB/s
                summ.append([name, src, op, size, f"{md:.1f}", f"{pct(xs,95):.1f}", f"{pct(xs,99):.1f}",
                             f"{lo:.1f}", f"{hi:.1f}", f"{mbps:.1f}", tl, f"{100*tl/size:.2f}" if size else ""])
                if size: med[op].append((size, md))
                else: med[op + "0"] = md
            print(f"{name:18s} {size:>8d} B  enc {summ[-2][4]:>12s} ns  dec {summ[-1][4]:>12s} ns", flush=True)
        for op in ("enc", "dec"):
            a, b = fit(med[op])
            fits.append([name, src, op, f"{a:.1f}", f"{b:.4f}", f"{med[op+'0']:.1f}"])
    raw.close()

    with open("results/e1_summary.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["alg", "source", "op", "size", "median_ns", "p95_ns", "p99_ns", "ci_low_ns", "ci_high_ns",
                    "MB_per_s", "tag_bytes_added", "tag_share_pct"])
        w.writerows(summ)
    with open("results/e1_fit.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["alg", "source", "op", "intercept_a_ns", "slope_b_ns_per_byte", "call_cost_0B_ns"])
        w.writerows(fits)

    print("measuring peak memory and code size ...")
    with open("results/e1_resources.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["alg", "source", "peak_mem_KB_1MB_payload", "so_size_bytes"])
        for name in algs:
            src = A.PARAMS[name][3]
            so = os.path.getsize(A.LIB_PATHS[name]) if src == "ctypes" else "not comparable (OpenSSL)"
            w.writerow([name, src, peak_memory_child(name, 1024 * 1024), so])
    print("done -> results/")
