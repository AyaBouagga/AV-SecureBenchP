"""Figure E2: where the time to protect one LiDAR scan goes (own analysis).
cipher work = 694,400 B x b          (b from bench/results/e1_fit.csv)
call cost   = packets per scan x a   (a from e1_fit.csv, packets from e2_v2/e2_analysis.csv)
pipeline    = measured protection time - cipher work - call cost (protect_median_ms, e2_v2/e2_summary.csv)
Output: analysis/figures/fig_e2_breakdown.pdf and .png"""
import csv, os, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
plt.rcParams.update({"font.family":"serif","font.size":10,"axes.edgecolor":"#888","axes.linewidth":0.6,
 "xtick.color":"#333","ytick.color":"#333","pdf.fonttype":42})
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
rd = lambda p: list(csv.DictReader(open(os.path.join(ROOT, p))))
F  = {r["alg"]: r for r in rd("bench/results/e1_fit.csv") if r["op"] == "enc"}
AN = {r["alg"]: r for r in rd("bench/results/e2_v2/e2_analysis.csv") if r["stream"] == "LIDAR_TOP"}
E  = {r["alg"]: r for r in rd("bench/results/e2_v2/e2_summary.csv") if r["stream"] == "LIDAR_TOP"}
ALGS = ["AES-128-GCM","AES-256-GCM","ChaCha20-Poly1305","Ascon-AEAD128","Xoodyak","Schwaemm256-128","Schwaemm256-256"]
data, call, rest = [], [], []
for a in ALGS:
    n = float(AN[a]["packets_per_frame_median"])
    d = 694400 * float(F[a]["slope_b_ns_per_byte"]) / 1e6
    c = n * float(F[a]["intercept_a_ns"]) / 1e6
    m = float(E[a]["protect_median_ms"])
    data.append(d); call.append(c); rest.append(max(m - d - c, 0))
    print(f"{a:18s} total {m:5.1f} ms  cipher {d:4.1f}  calls {c:4.1f}  pipeline {m-d-c:4.1f}  cipher share {100*d/m:3.0f}%")
fig, ax = plt.subplots(figsize=(6.6, 3.9))
x = np.arange(len(ALGS)); w = 0.6
ax.bar(x, data, w, color="#2a78d6", label="cipher work on the data")
ax.bar(x, call, w, bottom=data, color="#9dc1ea", label="fixed cost of the 487 calls")
ax.bar(x, rest, w, bottom=np.array(data) + np.array(call), color="#d9d9d9", label="rest of the pipeline")
ax.set_xticks(x); ax.set_xticklabels(ALGS, rotation=25, ha="right", fontsize=8.5)
ax.set_ylabel("Time to protect one LiDAR scan (ms)"); ax.set_ylim(0, 18); ax.set_yticks(range(0, 19, 3))
for s in ("top", "right"): ax.spines[s].set_visible(False)
ax.grid(True, axis="y", color="#ececec", lw=0.6); ax.set_axisbelow(True)
fig.legend(loc="upper center", ncol=3, frameon=False, fontsize=8.5, bbox_to_anchor=(0.55, 1.0))
fig.subplots_adjust(left=0.12, right=0.98, top=0.88, bottom=0.27)
out = os.path.join(HERE, "figures"); os.makedirs(out, exist_ok=True)
fig.savefig(os.path.join(out, "fig_e2_breakdown.pdf")); fig.savefig(os.path.join(out, "fig_e2_breakdown.png"), dpi=200)
print("saved in", out)
