"""Figure E2: LiDAR latency per scan (median and 99th percentile) for each configuration.
Input:  bench/results/e2_v2/e2_summary.csv (rows stream = LIDAR_TOP)
Output: analysis/figures/fig_e2_lidar.pdf and .png"""
import csv, os, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
plt.rcParams.update({"font.family":"serif","font.size":10,"axes.edgecolor":"#888","axes.linewidth":0.6,
 "xtick.color":"#333","ytick.color":"#333","pdf.fonttype":42})
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
E = {r["alg"]: r for r in csv.DictReader(open(os.path.join(ROOT, "bench/results/e2_v2/e2_summary.csv")))
     if r["stream"] == "LIDAR_TOP"}
ORDER = ["none","AES-128-GCM","AES-256-GCM","ChaCha20-Poly1305","Ascon-AEAD128","Xoodyak","Schwaemm256-128","Schwaemm256-256"]
NAME = {"none": "No protection"}
BLUE, GREY = "#2a78d6", "#777777"; CAP = 90
fig, ax = plt.subplots(figsize=(6.6, 3.7))
for i, a in enumerate(ORDER):
    r = E[a]; med = float(r["lat_median_ms"]); p99 = float(r["lat_p99_ms"]); miss = float(r["deadline_miss_pct"])
    y = len(ORDER) - 1 - i; c = BLUE if miss == 0 else GREY
    ax.plot([med, min(p99, CAP)], [y, y], color=c, lw=2.2, alpha=0.5, solid_capstyle="round")
    ax.plot(med, y, "o", color=c, ms=7, mec="white", mew=0.8)
    ax.plot(min(p99, CAP), y, ">" if p99 > CAP else "|", color=c, ms=9 if p99 > CAP else 12, mew=2)
    if p99 > CAP:
        ax.annotate("%.0f ms" % p99, (CAP, y), xytext=(CAP + 2, y), va="center", fontsize=8.5, color="#333", annotation_clip=False)
ax.axvline(50, color="#333", lw=1, ls="--")
ax.text(50, 1.01, "deadline\n50 ms", transform=ax.get_xaxis_transform(), ha="center", va="bottom", fontsize=8, color="#333")
ax.set_yticks(range(len(ORDER))); ax.set_yticklabels([NAME.get(a, a) for a in ORDER][::-1], fontsize=9)
ax.set_xlim(0, CAP); ax.set_ylim(-0.6, len(ORDER) - 0.4); ax.set_xticks(range(0, CAP + 1, 10))
ax.set_xlabel("Latency of a LiDAR scan (ms)")
for s in ("top", "right", "left"): ax.spines[s].set_visible(False)
ax.tick_params(axis="y", length=0); ax.grid(True, axis="x", color="#ececec", lw=0.6); ax.set_axisbelow(True)
leg = [Line2D([], [], marker="o", ls="none", color=BLUE, ms=6, label="median"),
       Line2D([], [], marker="|", ls="none", color=BLUE, ms=10, mew=2, label="99th percentile"),
       Line2D([], [], color=BLUE, lw=2.2, label="no missed deadline"),
       Line2D([], [], color=GREY, lw=2.2, label="missed deadlines")]
fig.legend(handles=leg, loc="lower center", ncol=4, frameon=False, fontsize=8.5, bbox_to_anchor=(0.55, 0.0))
fig.subplots_adjust(left=0.22, right=0.88, top=0.86, bottom=0.25)
out = os.path.join(HERE, "figures"); os.makedirs(out, exist_ok=True)
fig.savefig(os.path.join(out, "fig_e2_lidar.pdf")); fig.savefig(os.path.join(out, "fig_e2_lidar.png"), dpi=200)
print("saved in", out)
