"""Figure E1: encryption speed by message size, drawn from bench/results/e1_summary.csv.
Output: analysis/figures/fig_e1_throughput.pdf and .png"""
import csv, os, sys, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FixedLocator, FuncFormatter, NullLocator
plt.rcParams.update({"font.family":"serif","font.size":10,"axes.edgecolor":"#888","axes.linewidth":0.6,
 "xtick.color":"#333","ytick.color":"#333","pdf.fonttype":42})
src = sys.argv[1] if len(sys.argv) > 1 else "bench/results/e1_summary.csv"
S={(r["alg"],int(r["size"])):float(r["MB_per_s"]) for r in csv.DictReader(open(src)) if r["op"]=="enc"}
ALGS=["AES-128-GCM","AES-256-GCM","ChaCha20-Poly1305","Ascon-AEAD128","Xoodyak","Schwaemm256-128","Schwaemm256-256"]
STY={"AES-128-GCM":("#2a78d6","-"),"AES-256-GCM":("#173f73","-"),"ChaCha20-Poly1305":("#7fb0ea","-"),
     "Ascon-AEAD128":("#222222","--"),"Xoodyak":("#666666","--"),"Schwaemm256-128":("#999999","--"),"Schwaemm256-256":("#c4c4c4","--")}
SIZES=[16,64,256,1024,4096,16384,65536,149639,262144,694400,1048576,6291456]
TICKS=[16,64,256,1024,4096,16384,65536,262144,1048576,6291456]
LAB={16:"16 B",64:"64 B",256:"256 B",1024:"1 KB",4096:"4 KB",16384:"16 KB",65536:"64 KB",262144:"256 KB",1048576:"1 MB",6291456:"6 MB"}
fig,ax=plt.subplots(figsize=(6.6,4.0))
# sizes of a median camera image and a median LiDAR scan (synthetic data of the same size in E1)
for n,t,h in ((149639,"camera\nimage size","right"),(694400,"LiDAR\nscan size","left")):
    ax.axvline(n,color="#aaaaaa",lw=0.9,ls=":",zorder=1)
    ax.text(n,1.01,t,transform=ax.get_xaxis_transform(),ha=h,va="bottom",fontsize=8,color="#555")
ends=[]
for a in ALGS:
    y=[S[(a,s)] for s in SIZES]; c,ls=STY[a]
    ax.plot(SIZES,y,color=c,ls=ls,lw=2,zorder=3)
    ends.append([y[-1],a,c])
ends.sort(); prev=0
for v,a,c in ends:
    yy=max(v,prev*1.42); prev=yy
    ax.annotate(a,(6291456,v),xytext=(9.5e6,yy),fontsize=8.5,color="#222",va="center",
                arrowprops=dict(arrowstyle="-",color=c,lw=0.7),annotation_clip=False)
ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlim(12,7.5e6); ax.set_ylim(1,10000)
ax.xaxis.set_major_locator(FixedLocator(TICKS)); ax.xaxis.set_minor_locator(NullLocator())
ax.xaxis.set_major_formatter(FuncFormatter(lambda v,p:LAB.get(int(round(v)),"")))
ax.yaxis.set_major_locator(FixedLocator([1,10,100,1000,10000])); ax.yaxis.set_minor_locator(NullLocator())
ax.yaxis.set_major_formatter(FuncFormatter(lambda v,p:"{:,.0f}".format(v)))
plt.setp(ax.get_xticklabels(),fontsize=8.5)
ax.set_xlabel("Message size (bytes)")
ax.set_ylabel("Encryption speed (MB/s)")
for s in ("top","right"): ax.spines[s].set_visible(False)
ax.grid(True,color="#ececec",lw=0.6); ax.set_axisbelow(True)
fig.subplots_adjust(right=0.74,left=0.12,bottom=0.13,top=0.86)
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "figures")
os.makedirs(out, exist_ok=True)
fig.savefig(os.path.join(out, "fig_e1_throughput.pdf")); fig.savefig(os.path.join(out, "fig_e1_throughput.png"), dpi=200)
print("saved in", out)
