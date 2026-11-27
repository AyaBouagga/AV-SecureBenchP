"""
E2 / E3 extra analysis (v2, review). Reads the CSV files that e2_run.py already wrote; runs nothing.
Works on v1 and v2 result folders.

  python3 e2_analysis.py --dir results/e2_v2                  # E2
  python3 e2_analysis.py --dir results/e2                     # the old E2 (v1), same analysis
  python3 e2_analysis.py --dir <E3 folder of one rate> --loss 1   # E3: adds the measured loss and the model

Per algorithm and stream it reports:
  - packets per frame (median, max)
  - sender lateness: how late the sender started each frame (median, P99, ms)
  - per repetition: deadline misses and P99 latency (shows the spread between repetitions)
  - measured packet loss = 1 - packets received / packets sent
  - with --loss p: model completeness = mean over frames of (1 - p)^n_i, with n_i the real packet count
Writes <dir>/e2_analysis.csv and <dir>/e2_analysis_reps.csv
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
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--loss", type=float, default=None, help="netem loss rate of this folder, in percent")
    a = ap.parse_args()
    rows, reps = [], []
    for alg in sorted(os.listdir(a.dir)):
        adir = os.path.join(a.dir, alg)
        if not os.path.isdir(adir):
            continue
        for ch in C.STREAMS:
            period = C.PERIOD_MS[ch]
            pk, late, model = [], [], []
            sent_pk = recv_pk = frames = complete = 0
            for rep in sorted(glob.glob(os.path.join(adir, "rep*"))):
                sp = os.path.join(rep, "send_%s.csv" % ch)
                rp = os.path.join(rep, "recv_%s.csv" % ch)
                pp = os.path.join(rep, "proc_recv_%s.csv" % ch)
                if not (os.path.exists(sp) and os.path.exists(rp) and os.path.exists(pp)):
                    continue
                S = rd(sp)
                R = {int(r["frame_id"]): r for r in rd(rp)}
                rep_lat, rep_miss = [], 0
                for s in S:
                    n = int(s["packets"])
                    pk.append(n)
                    late.append(int(s["release_late_ns"]) / 1e6)
                    sent_pk += n
                    if a.loss is not None:
                        model.append((1 - a.loss / 100) ** n)
                    r = R.get(int(s["frame_id"]))
                    if r and r["complete"] == "1":
                        x = int(r["latency_ns"]) / 1e6
                        rep_lat.append(x)
                        complete += 1
                        rep_miss += x > period
                    else:
                        rep_miss += 1
                frames += len(S)
                recv_pk += int(rd(pp)[0]["packets_received"])
                reps.append({"alg": alg, "stream": ch, "rep": os.path.basename(rep), "frames": len(S),
                             "missed": rep_miss, "missed_pct": round(100 * rep_miss / len(S), 2) if S else "",
                             "lat_p99_ms": round(pct(rep_lat, 99), 3)})
            if not frames:
                continue
            row = {"alg": alg, "stream": ch, "frames": frames,
                   "packets_per_frame_median": statistics.median(pk), "packets_per_frame_max": max(pk),
                   "sender_late_median_ms": round(pct(late, 50), 3), "sender_late_p99_ms": round(pct(late, 99), 3),
                   "packets_sent": sent_pk, "packets_received": recv_pk,
                   "measured_loss_pct": round(100 * (1 - recv_pk / sent_pk), 3) if sent_pk else "",
                   "complete_pct": round(100 * complete / frames, 2)}
            if a.loss is not None:
                row["loss_setting_pct"] = a.loss
                row["model_complete_pct"] = round(100 * statistics.mean(model), 2)
            rows.append(row)
    if not rows:
        sys.exit("no results found in %s" % a.dir)
    out = os.path.join(a.dir, "e2_analysis.csv")
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    with open(os.path.join(a.dir, "e2_analysis_reps.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(reps[0])); w.writeheader(); w.writerows(reps)

    print("%-18s %-16s %9s %9s %10s %10s %9s %9s" % ("alg", "stream", "pkts med", "pkts max", "late p50",
                                                   "late p99", "loss %", "complete"))
    for r in rows:
        extra = "   model %6.2f%%" % r["model_complete_pct"] if "model_complete_pct" in r else ""
        print("%-18s %-16s %9s %9d %8.3fms %8.3fms %8s%% %8.2f%%%s" % (
            r["alg"], r["stream"], r["packets_per_frame_median"], r["packets_per_frame_max"],
            r["sender_late_median_ms"], r["sender_late_p99_ms"], r["measured_loss_pct"], r["complete_pct"], extra))
    print("\nper repetition (LiDAR only, all streams in e2_analysis_reps.csv):")
    for r in reps:
        if r["stream"] == C.LIDAR:
            print("  %-18s %-5s missed %4d (%6.2f%%)  p99 %8.3f ms" % (r["alg"], r["rep"], r["missed"],
                                                                        r["missed_pct"], r["lat_p99_ms"]))
    print("\n->", out)


if __name__ == "__main__":
    main()
