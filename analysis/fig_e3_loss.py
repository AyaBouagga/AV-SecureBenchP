"""Figure E3: share of frames received complete and verified, by packet loss rate.
Input:  bench/results/e3_loss<p>/e2_analysis.csv for p = 0.1, 0.5, 1, 5
        columns complete_pct (measured) and model_complete_pct (expected if each packet is lost
        independently, from the real packet count of each frame); mean over the baseline and the
        four algorithms tested, camera value = mean of the six cameras.
Output: analysis/figures/fig_e3_loss.pdf and .png"""
import csv, os, statistics, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
plt.rcParams.update({"font.family":"serif","font.size":10,"axes.edgecolor":"#888","axes.linewidth":0.6,
 "xtick.color":"#333","ytick.color":"#333","pdf.fonttype":42})
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
P = ["0.1", "0.5", "1", "5"]
cam, cam_e, lid, lid_e = [100.0], [100.0], [100.0], [100.0]   # 0 % loss = E2
for p in P:
    rows = list(csv.DictReader(open(os.path.join(ROOT, "bench/results/e3_loss%s/e2_analysis.csv" % p))))
    algs = sorted(set(r["alg"] for r in rows))
    c  = [statistics.mean(float(r["complete_pct"]) for r in rows if r["alg"] == a and r["stream"] != "LIDAR_TOP") for a in algs]
    ce = [statistics.mean(float(r["model_complete_pct"]) for r in rows if r["alg"] == a and r["stream"] != "LIDAR_TOP") for a in algs]
    l  = [float(r["complete_pct"]) for r in rows if r["stream"] == "LIDAR_TOP"]
    le = [float(r["model_complete_pct"]) for r in rows if r["stream"] == "LIDAR_TOP"]
    cam.append(statistics.mean(c)); cam_e.append(statistics.mean(ce)); lid.append(statistics.mean(l)); lid_e.append(statistics.mean(le))
    print(f"loss {p:>3}%  camera {min(c):5.1f}-{max(c):5.1f} (expected {statistics.mean(ce):5.1f})   "
          f"LiDAR {min(l):5.2f}-{max(l):5.2f} (expected {statistics.mean(le):5.2f})   configurations: {len(algs)}")
fig, ax = plt.subplots(figsize=(6.6, 3.7))
x = np.arange(len(P) + 1); w = 0.36
ax.bar(x - w/2, cam, w, color="#b8b8b8"); ax.bar(x + w/2, lid, w, color="#2a78d6")
ax.plot(x - w/2, cam_e, "_", color="#111", ms=15, mew=1.8); ax.plot(x + w/2, lid_e, "_", color="#111", ms=15, mew=1.8)
ax.set_xticks(x); ax.set_xticklabels(["0\n(E2)"] + P)
ax.set_xlabel("Packet loss rate (%)"); ax.set_ylabel("Frames received complete (%)")
ax.set_ylim(0, 100); ax.set_yticks(range(0, 101, 20))
for s in ("top", "right"): ax.spines[s].set_visible(False)
ax.grid(True, axis="y", color="#ececec", lw=0.6); ax.set_axisbelow(True)
leg = [Patch(color="#b8b8b8", label="camera images"), Patch(color="#2a78d6", label="LiDAR scans"),
       Line2D([], [], marker="_", ls="none", color="#111", ms=12, mew=1.8, label="expected value")]
fig.legend(handles=leg, loc="upper center", ncol=3, frameon=False, fontsize=8.5, bbox_to_anchor=(0.55, 1.0))
fig.subplots_adjust(left=0.12, right=0.98, top=0.87, bottom=0.2)
out = os.path.join(HERE, "figures"); os.makedirs(out, exist_ok=True)
fig.savefig(os.path.join(out, "fig_e3_loss.pdf")); fig.savefig(os.path.join(out, "fig_e3_loss.png"), dpi=200)
print("saved in", out)
