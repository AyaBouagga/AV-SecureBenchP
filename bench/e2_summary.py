"""
E2 summary: per algorithm and stream, pooled over repetitions.
Writes <dir>/e2_summary.csv and <dir>/e2_overhead.csv (protected minus baseline 'none').
v2: content_ok_pct (rebuilt frame == frame sent, SHA-256), all 4 rejection counters.
Real-time criterion (Chapter 3): p99 protection time per frame vs 5/10/25/100 % of the sensor period.
"""
import argparse, csv, glob, os, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2_common as C


def pct(xs, p):
    if not xs:
        return float("nan")
    xs = sorted(xs); k = (len(xs) - 1) * p / 100; f = int(k); c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def rd(path):
    with open(path) as f:
        return list(csv.DictReader(f))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--dir", required=True); a = ap.parse_args()
    rows, base = [], {}
    for alg in sorted(os.listdir(a.dir)):
        adir = os.path.join(a.dir, alg)
        if not os.path.isdir(adir):
            continue
        for ch in C.STREAMS:
            period = C.PERIOD_MS[ch]
            sent = lat = prot = ver = None
            sent, lat, prot, ver, wire, fb, cs, cr, ms, mr, rej = 0, [], [], [], 0, 0, [], [], [], [], 0
            complete, content_ok, content_checked = 0, 0, 0
            for rep in sorted(glob.glob(os.path.join(adir, "rep*"))):
                sp, rp = os.path.join(rep, "send_%s.csv" % ch), os.path.join(rep, "recv_%s.csv" % ch)
                if not (os.path.exists(sp) and os.path.exists(rp)):
                    continue
                S, R = rd(sp), {int(r["frame_id"]): r for r in rd(rp)}
                sent += len(S)
                for s in S:
                    prot.append(int(s["protect_ns"]) / 1e6)
                    wire += int(s["wire_bytes"]); fb += int(s["frame_bytes"])
                    r = R.get(int(s["frame_id"]))
                    if r and r["complete"] == "1":
                        complete += 1
                        if s.get("sha256") and r.get("sha256"):          # v2 files only
                            content_checked += 1
                            content_ok += s["sha256"] == r["sha256"]
                        lat.append(int(r["latency_ns"]) / 1e6)
                        ver.append(int(r["verify_ns"]) / 1e6)
                ps, pr = rd(os.path.join(rep, "proc_send_%s.csv" % ch))[0], rd(os.path.join(rep, "proc_recv_%s.csv" % ch))[0]
                cs.append(float(ps["cpu_util_pct"])); ms.append(int(ps["peak_rss_kb"]))
                if pr["cpu_util_pct"]:
                    cr.append(float(pr["cpu_util_pct"]))
                mr.append(int(pr["peak_rss_kb"]))
                rej += sum(int(pr[k]) for k in ("rejected_auth", "rejected_replay",
                                                 "rejected_short", "rejected_wrong_stream"))
            if not sent:
                continue
            miss = sum(1 for x in lat if x > period) + (sent - complete)
            p99p = pct(prot, 99)
            row = {
                "alg": alg, "stream": ch, "period_ms": round(period, 1), "frames_sent": sent,
                "complete_pct": round(100 * complete / sent, 2),
                "content_ok_pct": round(100 * content_ok / content_checked, 2) if content_checked else "",
                "lat_median_ms": round(pct(lat, 50), 3), "lat_p95_ms": round(pct(lat, 95), 3),
                "lat_p99_ms": round(pct(lat, 99), 3),
                "deadline_miss_pct": round(100 * miss / sent, 2),
                "protect_median_ms": round(pct(prot, 50), 3), "protect_p99_ms": round(p99p, 3),
                "verify_median_ms": round(pct(ver, 50), 3), "verify_p99_ms": round(pct(ver, 99), 3),
                "rt_5pct": p99p <= 0.05 * period, "rt_10pct": p99p <= 0.10 * period,
                "rt_25pct": p99p <= 0.25 * period, "rt_100pct": p99p <= period,
                "wire_overhead_pct": round(100 * (wire - fb) / fb, 2) if fb else "",   # all headers (IP, UDP, 28-B header, tag)
                "cpu_send_pct": round(statistics.mean(cs), 2), "cpu_recv_pct": round(statistics.mean(cr), 2) if cr else "",
                "rss_send_kb": max(ms), "rss_recv_kb": max(mr), "rejected_valid_packets": rej,
            }
            rows.append(row)
            if alg == "none":
                base[ch] = row
    if not rows:
        sys.exit("no results found in %s" % a.dir)
    with open(os.path.join(a.dir, "e2_summary.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    ov = []
    for r in rows:
        b = base.get(r["stream"])
        if r["alg"] == "none" or not b:
            continue
        ov.append({"alg": r["alg"], "stream": r["stream"],
                   "lat_median_overhead_ms": round(r["lat_median_ms"] - b["lat_median_ms"], 3),
                   "lat_p99_overhead_ms": round(r["lat_p99_ms"] - b["lat_p99_ms"], 3),
                   "cpu_send_overhead_pct": round(r["cpu_send_pct"] - b["cpu_send_pct"], 2),
                   "cpu_recv_overhead_pct": round(r["cpu_recv_pct"] - b["cpu_recv_pct"], 2)
                   if r["cpu_recv_pct"] != "" and b["cpu_recv_pct"] != "" else "",
                   "rss_send_overhead_kb": r["rss_send_kb"] - b["rss_send_kb"],
                   "rss_recv_overhead_kb": r["rss_recv_kb"] - b["rss_recv_kb"],
                   "crypto_bytes_added_pct": round(r["wire_overhead_pct"] - b["wire_overhead_pct"], 2)})   # tag only
    if ov:
        with open(os.path.join(a.dir, "e2_overhead.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(ov[0])); w.writeheader(); w.writerows(ov)
    for r in rows:
        print("%-18s %-16s complete %6.2f%%  lat p50 %8.3f p99 %8.3f ms  miss %5.2f%%  protect p99 %7.3f ms"
              % (r["alg"], r["stream"], r["complete_pct"], r["lat_median_ms"], r["lat_p99_ms"],
                 r["deadline_miss_pct"], r["protect_p99_ms"]))
    if any(r["content_ok_pct"] not in ("", 100.0) for r in rows):
        print("WARNING: some rebuilt frames differ from the frames sent (see content_ok_pct)")
    if any(r["rejected_valid_packets"] for r in rows):
        print("WARNING: valid packets were rejected in a normal run (see rejected_valid_packets)")


if __name__ == "__main__":
    main()
