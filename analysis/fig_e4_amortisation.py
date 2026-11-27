"""Figure E4: share of a session's processor time spent on the key setup, by session length.
setup share = setup / (setup + N x camera frame cost)
setup             : executed critical path, median (critical_path_us_median, pq/results_v2/e4_handshake.csv)
camera frame cost : AES-128-GCM, 149,639 B, median (median_ns, bench/results/e1_summary.csv)
N                 : frames of one camera at 12 Hz
Output: analysis/figures/fig_e4_amortisation.pdf and .png"""
import csv, os, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
plt.rcParams.update({"font.family":"serif","font.size":10,"axes.edgecolor":"#888","axes.linewidth":0.6,
 "xtick.color":"#333","ytick.color":"#333","pdf.fonttype":42})
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
rd = lambda p: list(csv.DictReader(open(os.path.join(ROOT, p))))
H = {r["configuration"]: float(r["critical_path_us_median"]) for r in rd("pq/results_v2/e4_handshake.csv")}
cam_us = [float(r["median_ns"]) / 1e3 for r in rd("bench/results/e1_summary.csv")
          if r["alg"] == "AES-128-GCM" and r["op"] == "enc" and r["size"] == "149639"][0]
CFG = [("X25519 + Ed25519", "classical (X25519 + Ed25519)", "#9a9a9a", "-"),
       ("ML-KEM-768 + ML-DSA-65", "post-quantum (ML-KEM-768 + ML-DSA-65)", "#2a78d6", "-"),
       ("HQC-3 + ML-DSA-65", "post-quantum (HQC-3 + ML-DSA-65)", "#173f73", "--")]
N = np.logspace(0, 4, 200)
fig, ax = plt.subplots(figsize=(6.6, 3.8))
for key, lab, c, ls in CFG:
    s = H[key]; ax.plot(N, 100 * s / (s + N * cam_us), color=c, ls=ls, lw=2, label=lab)
    for n in (1, 12, 720, 10000):
        print(f"{key:24s} N={n:5d}  setup share {100*s/(s+n*cam_us):6.2f}%")
ax.set_xscale("log"); ax.set_xlim(1, 10000); ax.set_ylim(0, 100); ax.set_yticks(range(0, 101, 20))
ax.set_xticks([1, 12, 720, 10000]); ax.set_xticklabels(["1 frame", "12 frames\n(1 s)", "720 frames\n(1 min)", "10,000 frames\n(14 min)"])
ax.minorticks_off()
ax.set_xlabel("Length of the session (frames of one camera at 12 Hz)")
ax.set_ylabel("Share spent on the key setup (%)")
for s in ("top", "right"): ax.spines[s].set_visible(False)
ax.grid(True, color="#ececec", lw=0.6); ax.set_axisbelow(True)
fig.legend(loc="upper center", ncol=1, frameon=False, fontsize=8.5, bbox_to_anchor=(0.6, 1.0))
fig.subplots_adjust(left=0.12, right=0.90, top=0.80, bottom=0.22)
out = os.path.join(HERE, "figures"); os.makedirs(out, exist_ok=True)
fig.savefig(os.path.join(out, "fig_e4_amortisation.pdf")); fig.savefig(os.path.join(out, "fig_e4_amortisation.png"), dpi=200)
print("saved in", out)
