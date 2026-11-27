import csv, json, statistics, numpy as np, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt
plt.rcParams.update({"font.family":"serif","font.size":9,"axes.edgecolor":"#888","axes.linewidth":0.6,"xtick.color":"#555","ytick.color":"#555","pdf.fonttype":42})
ALGS=["AES-128-GCM","AES-256-GCM","ChaCha20-Poly1305","Ascon-AEAD128","Xoodyak","Schwaemm256-128","Schwaemm256-256"]
# ---- E2 LiDAR (session 2 = main results)
E={r["alg"]:r for r in csv.DictReader(open("e2_summary.csv")) if r["stream"]=="LIDAR_TOP"}
order=["none"]+ALGS
fig,ax=plt.subplots(figsize=(6.3,3.2)); cap=80
for i,a in enumerate(order):
    r=E[a]; med=float(r["lat_median_ms"]); p99=float(r["lat_p99_ms"]); miss=float(r["deadline_miss_pct"]); y=len(order)-1-i
    ax.plot([med,min(p99,cap)],[y,y],color="#2a78d6",lw=1.6,solid_capstyle="round")
    ax.plot(med,y,"o",color="#2a78d6",ms=6,mec="white",mew=0.8)
    ax.plot(min(p99,cap),y,"|",color="#2a78d6",ms=9,mew=1.6)
    txt="P99 %.1f ms"%p99 if p99<=cap else "P99 %.0f ms →"%p99
    if miss>0: txt+="   %.2f%% missed"%miss
    ax.text(min(p99,cap)+1.2,y,txt,va="center",fontsize=7.5,color="#222",bbox=dict(boxstyle="square,pad=0.15",fc="white",ec="none"))
ax.axvline(50,color="#555",lw=1,ls="--"); ax.text(50,len(order)-0.35,"deadline 50 ms",ha="center",fontsize=7.5,color="#333")
ax.set_yticks(range(len(order))); ax.set_yticklabels(["No protection" if a=="none" else a for a in order][::-1],fontsize=8)
ax.set_xlim(0,cap+38); ax.set_ylim(-0.6,len(order)-0.1); ax.set_xticks(range(0,cap+1,10))
ax.set_xlabel("LiDAR end-to-end latency per scan (ms): dot = median, bar end = P99")
ax.grid(True,axis="x",color="#e6e6e6",lw=0.5); ax.set_axisbelow(True)
for s in ("top","right","left"): ax.spines[s].set_visible(False)
ax.tick_params(axis="y",length=0)
fig.tight_layout(); fig.savefig("fig_e2_lidar.pdf"); fig.savefig("fig_e2_lidar.png",dpi=200)
# ---- E3
P=[0.1,0.5,1,5]; agg=[]
for p in P:
    rows=list(csv.DictReader(open("e3_analysis_%g.csv"%p)))
    for a in sorted({r["alg"] for r in rows}):
        cam=[r for r in rows if r["alg"]==a and r["stream"]!="LIDAR_TOP"]; l=[r for r in rows if r["alg"]==a and r["stream"]=="LIDAR_TOP"][0]
        agg.append({"p":p,"alg":a,"cam":statistics.mean(float(r["complete_pct"]) for r in cam),"cam_model":statistics.mean(float(r["model_complete_pct"]) for r in cam),
                    "lid":float(l["complete_pct"]),"lid_model":float(l["model_complete_pct"]),
                    "cam_loss":statistics.mean(float(r["measured_loss_pct"]) for r in cam),"lid_loss":float(l["measured_loss_pct"])})
json.dump(agg,open("e3_agg_v2.json","w"),indent=0)
fig,ax=plt.subplots(figsize=(6.3,3.3)); q=np.logspace(-1.3,np.log10(6),200)
for n,lab,c,k in ((94,"Camera frame (median 94 packets)","#2a78d6","cam"),(487,"LiDAR scan (487 packets)","#eb6834","lid")):
    ax.plot(q,100*(1-q/100)**n,color=c,lw=1.0,ls="--",alpha=0.7)
    m=[statistics.mean(d[k] for d in agg if d["p"]==p) for p in P]; lo=[min(d[k] for d in agg if d["p"]==p) for p in P]; hi=[max(d[k] for d in agg if d["p"]==p) for p in P]
    mm=[statistics.mean(d[k+"_model"] for d in agg if d["p"]==p) for p in P]
    ax.errorbar(P,m,yerr=[np.array(m)-lo,np.array(hi)-m],fmt="o",color=c,ms=6,mec="white",mew=0.8,capsize=3,lw=1.4,label=lab)
    ax.plot(P,mm,"D",mfc="none",mec=c,ms=7,mew=1.0)
ax.set_xscale("log"); ax.set_xticks(P); ax.set_xticklabels(["0.1%","0.5%","1%","5%"]); ax.set_xlim(0.07,7); ax.set_ylim(-3,103)
ax.set_xlabel("Packet loss rate set in netem (log scale)"); ax.set_ylabel("Frames complete and verified (%)")
ax.grid(True,color="#e6e6e6",lw=0.5); ax.set_axisbelow(True)
for s in ("top","right"): ax.spines[s].set_visible(False)
ax.legend(frameon=False,fontsize=8,loc="upper right",title="dots: measured (range over 5 configurations)\ndiamonds: model with the real packet counts\ndashed: $(1-p)^n$",title_fontsize=7.5)
fig.tight_layout(); fig.savefig("fig_e3_loss.pdf"); fig.savefig("fig_e3_loss.png",dpi=200)
for p in P:
    d=[x for x in agg if x["p"]==p]
    print(p,"cam %.1f-%.1f model %.1f | lid %.2f-%.2f model %.2f | loss cam %.3f-%.3f lid %.3f-%.3f"%(min(x["cam"] for x in d),max(x["cam"] for x in d),statistics.mean(x["cam_model"] for x in d),min(x["lid"] for x in d),max(x["lid"] for x in d),statistics.mean(x["lid_model"] for x in d),min(x["cam_loss"] for x in d),max(x["cam_loss"] for x in d),min(x["lid_loss"] for x in d),max(x["lid_loss"] for x in d)))
