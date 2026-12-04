"""
AV-SecureBench results dashboard (local only).

  cd ~/Documents/MyMasterThesis/AV-SecureBench
  source venv/bin/activate
  streamlit run dashboard/app.py

Reads the CSV files produced by the experiments; nothing is uploaded anywhere.
v2: uses the v2 results when present (correctness_v2.csv, e2_v2/, e5_v2/, pq/results_v2/), shows both
E2 sessions, the E2/E3 analyses (packets per frame, sender lateness, per repetition, measured loss) and the
executed E4 handshakes. Falls back to the v1 files when a v2 file is missing.
  bench/results/correctness_v2.csv (or correctness.csv), e1_summary.csv, e1_fit.csv, e1_resources.csv
  bench/results/e2_v2/ (session 2) and e2/ (session 1): e2_summary.csv, e2_overhead.csv, e2_analysis*.csv
  bench/results/e3_loss<p>/e2_summary.csv, e2_analysis.csv
  bench/results/e5_v2/e5_results.csv (or e5/ + e5_lightweight/)
  pq/results_v2/ (or pq/results/): e4_ops.csv, e4_handshake.csv, e4_sessions_model.csv, e4_amortisation.csv
"""
import glob, os
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RES = os.path.join(ROOT, "bench", "results")
PQ2, PQ1 = os.path.join(ROOT, "pq", "results_v2"), os.path.join(ROOT, "pq", "results")
PQ = PQ2 if os.path.isdir(PQ2) else PQ1

ALGS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "Ascon-AEAD128",
        "Xoodyak", "Schwaemm256-128", "Schwaemm256-256"]
COLORS = dict(zip(ALGS, ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6"]))
COLORS["none"] = "#888888"
CAMS = ["CAM_FRONT", "CAM_FRONT_LEFT", "CAM_FRONT_RIGHT", "CAM_BACK", "CAM_BACK_LEFT", "CAM_BACK_RIGHT"]
PERIOD = {**{c: 1000 / 12 for c in CAMS}, "LIDAR_TOP": 50.0}

cache = getattr(st, "cache_data", None) or st.cache       # works with old and new Streamlit


@cache
def load(path):
    return pd.read_csv(path) if os.path.exists(path) else None


def pick(*paths):
    """First existing path (v2 before v1)."""
    for x in paths:
        if os.path.exists(x):
            return x
    return paths[0]


def missing(path):
    st.info("File not found: `%s`. Run the experiment first." % os.path.relpath(path, ROOT))


def show(fig, where=st, height=420):
    """Phone-friendly Plotly chart: fixed height, small margins, legend below, no toolbar."""
    fig.update_layout(height=height, margin=dict(l=10, r=10, t=40, b=10),
                      legend=dict(orientation="h", yanchor="top", y=-0.2, x=0))
    where.plotly_chart(fig, use_container_width=True,
                       config={"displayModeBar": False, "responsive": True})


def size_label(n):
    for u, d in (("MB", 1 << 20), ("KB", 1 << 10)):
        if n >= d and n % d == 0:
            return "%d %s" % (n // d, u)
    return "%d B" % n


st.set_page_config(page_title="AV-SecureBench results", layout="wide")
st.title("AV-SecureBench results")
st.caption("Resource-aware evaluation of AEAD for AV camera and LiDAR streams. "
           "Dell G3 3590, i5-9300H, turbo boost disabled. Local dashboard, data read from the result CSV files.")

with st.sidebar:
    st.header("Filters")
    sel = st.multiselect("Algorithms", ALGS, default=ALGS)
    show_base = st.checkbox("Show baseline (no protection) in E2 and E3", value=True)

SECTIONS = ["Correctness", "E1 benchmark", "E2 streaming", "E3 packet loss",
            "E4 session setup", "E5 security", "Recommendation"]
sec = st.selectbox("Section", SECTIONS, index=1)

# ---------------------------------------------------------------- Correctness
if sec == SECTIONS[0]:
    p = pick(os.path.join(RES, "correctness_v2.csv"), os.path.join(RES, "correctness.csv")); df = load(p)
    st.caption("File: `%s`" % os.path.relpath(p, ROOT))
    if df is None:
        missing(p)
    else:
        ok = (df["result"] == "PASS").sum()
        c1, c2 = st.columns(2)
        c1.metric("Checks passed", "%d / %d" % (ok, len(df)))
        kat = df[df["check"].str.contains("KAT", case=False)]
        c2.metric("Official KAT checks", "%d" % len(kat))
        st.dataframe(df, use_container_width=True)

# ---------------------------------------------------------------- E1
if sec == SECTIONS[1]:
    p = os.path.join(RES, "e1_summary.csv"); s = load(p)
    if s is None:
        missing(p)
    else:
        op = st.radio("Operation", ["enc", "dec"], horizontal=True,
                      format_func=lambda o: "Encryption" if o == "enc" else "Verification + decryption")
        d = s[(s["op"] == op) & (s["size"] > 0) & (s["alg"].isin(sel))].copy()
        metric = st.radio("Measure", ["MB_per_s", "median_ns", "p99_ns"], horizontal=True,
                          format_func={"MB_per_s": "Throughput (MB/s)", "median_ns": "Median time (ns)",
                                       "p99_ns": "99th percentile (ns)"}.get)
        fig = px.line(d, x="size", y=metric, color="alg", markers=True, log_x=True, log_y=True,
                      color_discrete_map=COLORS, category_orders={"alg": ALGS},
                      labels={"size": "Payload size (bytes, log)", "alg": "Algorithm",
                              metric: {"MB_per_s": "MB/s", "median_ns": "ns", "p99_ns": "ns"}[metric]})
        for x, t in ((149639, "camera"), (694400, "LiDAR")):
            fig.add_vline(x=x, line_dash="dot", line_color="#999", annotation_text=t)
        show(fig)

        st.subheader("One payload size")
        sizes = sorted(d["size"].unique())
        sz = st.select_slider("Size", options=sizes, value=149639 if 149639 in sizes else sizes[0],
                              format_func=size_label)
        t = d[d["size"] == sz][["alg", "median_ns", "p95_ns", "p99_ns", "ci_low_ns", "ci_high_ns",
                                "MB_per_s", "tag_bytes_added", "tag_share_pct"]].copy()
        t["median_us"] = t["median_ns"] / 1e3
        for per, name in ((83.333e6, "share_of_camera_period_pct"), (50e6, "share_of_lidar_period_pct")):
            t[name] = 100 * t["median_ns"] / per
        st.dataframe(t.sort_values("median_ns").round(3), use_container_width=True)

        c1, c2 = st.columns(2)
        f = load(os.path.join(RES, "e1_fit.csv"))
        if f is not None:
            c1.subheader("Fixed and per-byte cost, T(n) = a + b n")
            c1.dataframe(f[(f["op"] == op) & f["alg"].isin(sel)], use_container_width=True)
        r = load(os.path.join(RES, "e1_resources.csv"))
        if r is not None:
            c2.subheader("Memory and code size")
            c2.dataframe(r[r["alg"].isin(sel)], use_container_width=True)

# ---------------------------------------------------------------- E2
if sec == SECTIONS[2]:
    sessions = [(n, os.path.join(RES, d)) for n, d in (("Session 2 (main results)", "e2_v2"), ("Session 1", "e2"))
                if os.path.exists(os.path.join(RES, d, "e2_summary.csv"))]
    if not sessions:
        missing(os.path.join(RES, "e2_v2", "e2_summary.csv"))
    else:
        sname = st.radio("Measurement session", [n for n, _ in sessions], horizontal=True)
        sdir = dict(sessions)[sname]
        e2 = load(os.path.join(sdir, "e2_summary.csv"))
        keep = sel + (["none"] if show_base else [])
        stream = st.selectbox("Stream", ["LIDAR_TOP"] + CAMS)
        d = e2[(e2["stream"] == stream) & e2["alg"].isin(keep)].copy()
        order = [a for a in ["none"] + ALGS if a in d["alg"].values]
        fig = go.Figure()
        for a in order:
            row = d[d["alg"] == a].iloc[0]
            fig.add_trace(go.Scatter(x=[row["lat_median_ms"], row["lat_p99_ms"]], y=[a, a], mode="lines+markers",
                                     line=dict(color=COLORS[a], width=3), marker=dict(size=[10, 6]),
                                     name=a, hovertemplate="%{x:.2f} ms<extra>" + a + "</extra>"))
        fig.add_vline(x=PERIOD[stream], line_dash="dash", annotation_text="deadline %.1f ms" % PERIOD[stream])
        fig.update_layout(xaxis_title="Latency per frame (ms): median to P99", showlegend=False,
                          yaxis=dict(categoryorder="array", categoryarray=order[::-1]))
        show(fig)
        cols = ["alg", "frames_sent", "complete_pct", "content_ok_pct", "lat_median_ms", "lat_p95_ms", "lat_p99_ms",
                "deadline_miss_pct", "protect_median_ms", "protect_p99_ms", "rt_5pct", "rt_10pct", "rt_25pct",
                "rt_100pct", "cpu_send_pct", "cpu_recv_pct", "rss_send_kb", "rejected_valid_packets"]
        st.dataframe(d[[c for c in cols if c in d.columns]], use_container_width=True)
        if "content_ok_pct" not in d.columns:
            st.caption("This session has no frame-content check and its receiver CPU includes the idle wait "
                       "at the end of the run. Use session 2 for CPU.")
        o = load(os.path.join(sdir, "e2_overhead.csv"))
        if o is not None:
            st.subheader("Overhead against the baseline")
            st.dataframe(o[(o["stream"] == stream) & o["alg"].isin(sel)], use_container_width=True)
        reps = load(os.path.join(sdir, "e2_analysis_reps.csv"))
        an = load(os.path.join(sdir, "e2_analysis.csv"))
        if reps is not None:
            st.subheader("Per repetition")
            r = reps[(reps["stream"] == stream) & reps["alg"].isin(keep)]
            st.dataframe(r.pivot_table(index="alg", columns="rep", values=["missed", "lat_p99_ms"]).round(2),
                         use_container_width=True)
        if an is not None:
            st.subheader("Packets per frame and sender lateness")
            st.dataframe(an[(an["stream"] == stream) & an["alg"].isin(keep)], use_container_width=True)
        if len(sessions) == 2:
            st.subheader("LiDAR in both sessions")
            both = []
            for n, dd in sessions:
                x = load(os.path.join(dd, "e2_summary.csv"))
                x = x[x["stream"] == "LIDAR_TOP"][["alg", "lat_median_ms", "lat_p99_ms", "deadline_miss_pct"]].copy()
                x["session"] = n
                both.append(x)
            both = pd.concat(both)
            both = both[both["alg"].isin(keep)]
            show(px.bar(both, x="alg", y="deadline_miss_pct", color="session", barmode="group",
                        category_orders={"alg": ["none"] + ALGS},
                        labels={"deadline_miss_pct": "LiDAR scans missed (%)", "alg": ""}))
            st.dataframe(both.pivot_table(index="alg", columns="session",
                                          values=["lat_median_ms", "deadline_miss_pct"]).round(2),
                         use_container_width=True)

# ---------------------------------------------------------------- E3
if sec == SECTIONS[3]:
    files = sorted(glob.glob(os.path.join(RES, "e3_loss*", "e2_summary.csv")))
    if not files:
        missing(os.path.join(RES, "e3_loss*", "e2_summary.csv"))
    else:
        rows = []
        for fp in files:
            loss = float(os.path.basename(os.path.dirname(fp)).replace("e3_loss", ""))
            x = load(fp).copy(); x["loss_pct"] = loss; rows.append(x)
        e3 = pd.concat(rows)
        keep = sel + (["none"] if show_base else [])
        kind = st.radio("Stream", ["Cameras (mean of six)", "LiDAR"], horizontal=True)
        if kind == "LiDAR":
            d = e3[e3["stream"] == "LIDAR_TOP"]; n = 487
        else:
            d = e3[e3["stream"].isin(CAMS)].groupby(["alg", "loss_pct"], as_index=False)["complete_pct"].mean(); n = 94
        d = d[d["alg"].isin(keep)]
        fig = px.line(d.sort_values("loss_pct"), x="loss_pct", y="complete_pct", color="alg", markers=True,
                      log_x=True, color_discrete_map=COLORS,
                      labels={"loss_pct": "Packet loss (%)", "complete_pct": "Frames complete and verified (%)",
                              "alg": "Configuration"})
        q = sorted(set(d["loss_pct"]))
        import numpy as np
        qq = np.logspace(np.log10(min(q) / 1.5), np.log10(max(q) * 1.2), 100)
        fig.add_trace(go.Scatter(x=qq, y=100 * (1 - qq / 100) ** n, mode="lines", name="expected (1-p)^%d" % n,
                                 line=dict(dash="dash", color="#555")))
        show(fig)
        st.dataframe(d.pivot_table(index="alg", columns="loss_pct", values="complete_pct").round(2),
                     use_container_width=True)
        afiles = sorted(glob.glob(os.path.join(RES, "e3_loss*", "e2_analysis.csv")))
        if afiles:
            st.subheader("Measured loss and model with the real packet counts")
            ar = []
            for fp in afiles:
                x = load(fp).copy()
                x["loss_pct"] = float(os.path.basename(os.path.dirname(fp)).replace("e3_loss", ""))
                ar.append(x)
            ar = pd.concat(ar)
            ar = ar[ar["alg"].isin(keep)]
            ar = ar[ar["stream"] == "LIDAR_TOP"] if kind == "LiDAR" else ar[ar["stream"].isin(CAMS)]
            g = ar.groupby("loss_pct", as_index=False).agg(
                measured_loss_min=("measured_loss_pct", "min"), measured_loss_max=("measured_loss_pct", "max"),
                complete_mean=("complete_pct", "mean"), model_mean=("model_complete_pct", "mean"))
            st.dataframe(g.round(3), use_container_width=True)

# ---------------------------------------------------------------- E4
if sec == SECTIONS[4]:
    st.caption("Files: `%s`" % os.path.relpath(PQ, ROOT))
    hs = load(os.path.join(PQ, "e4_handshake.csv"))
    se = load(pick(os.path.join(PQ, "e4_sessions_model.csv"), os.path.join(PQ, "e4_sessions.csv")))
    if hs is None and se is None:
        missing(os.path.join(PQ, "e4_handshake.csv"))
    else:
        if hs is not None:
            st.subheader("Executed handshakes (both parties, real messages)")
            st.dataframe(hs, use_container_width=True)
            m = hs[["configuration", "critical_path_us_median", "critical_path_us_p99"]].copy()
            if se is not None:
                m = m.merge(se[["configuration", "critical_path_us"]].rename(
                    columns={"critical_path_us": "model_us"}), on="configuration", how="left")
            long = m.melt(id_vars="configuration", var_name="measure", value_name="us")
            c1, c2 = st.columns(2)
            show(px.bar(long, x="configuration", y="us", color="measure", barmode="group", log_y=True,
                        labels={"us": "Critical path (us, log)", "configuration": ""},
                        title="Model vs executed (median, P99)"), c1)
            show(px.bar(hs, x="configuration", y="bytes_exchanged",
                        labels={"bytes_exchanged": "Bytes", "configuration": ""},
                        title="Bytes exchanged"), c2)
        if se is not None:
            with st.expander("Model: sum of the median operation times"):
                st.dataframe(se, use_container_width=True)
        ops = load(os.path.join(PQ, "e4_ops.csv"))
        if ops is not None:
            st.subheader("Operations")
            show(px.bar(ops, x="alg", y="median_us", color="op", barmode="group", log_y=True,
                        error_y=ops["p99_us"] - ops["median_us"],
                        labels={"median_us": "Median (us, log), bar = P99", "alg": ""}))
        am = load(os.path.join(PQ, "e4_amortisation.csv"))
        if am is not None:
            st.subheader("Setup share of a session of N frames")
            c1, c2 = st.columns(2)
            aead = c1.selectbox("AEAD", sorted(am["aead"].unique()))
            frame = c2.selectbox("Frame", sorted(am["frame"].unique()))
            d = am[(am["aead"] == aead) & (am["frame"] == frame)]
            show(px.line(d, x="frames_N", y="setup_share_pct", color="configuration", markers=True,
                         log_x=True, labels={"frames_N": "Frames per session (log)",
                                             "setup_share_pct": "Setup share (%)"}))

# ---------------------------------------------------------------- E5
if sec == SECTIONS[5]:
    v2 = os.path.join(RES, "e5_v2", "e5_results.csv")
    files = [v2] if os.path.exists(v2) else [f for f in (os.path.join(RES, "e5", "e5_results.csv"),
                                                          os.path.join(RES, "e5_lightweight", "e5_results.csv"))
                                              if os.path.exists(f)]
    if not files:
        missing(os.path.join(RES, "e5", "e5_results.csv"))
    else:
        e5 = pd.concat([load(f) for f in files])
        e5 = e5[e5["alg"].isin(sel)]
        st.metric("Tests passed", "%d / %d" % ((e5["result"] == "PASS").sum(), len(e5)))
        st.dataframe(e5.pivot_table(index="test", columns="alg", values="result", aggfunc="first"),
                     use_container_width=True)
        with st.expander("Details (expected and observed counters)"):
            st.dataframe(e5, use_container_width=True)

# ---------------------------------------------------------------- Recommendation
if sec == SECTIONS[6]:
    st.caption("From Chapter 4, Section 4.8. Valid for a laptop CPU with AES instructions and software protection.")
    reco = pd.DataFrame([
        ["Short control messages (up to 1 KB)", "Any with a 16-byte tag, AES-128-GCM first", "Schwaemm256-256",
         "2.8-5.3 us at 16 B for all. 32-byte tag = 200% at 16 B"],
        ["Camera frames, 12 Hz", "Any of the seven, AES-GCM first", "-",
         "No missed deadline. Cipher at most 1.9% of the period"],
        ["LiDAR scans, 20 Hz", "AES-128/256-GCM, ChaCha20-Poly1305, Ascon-AEAD128",
         "Xoodyak, Schwaemm256-128, Schwaemm256-256", "0 missed in both sessions vs 0.11-10.5% depending on session"],
        ["Tight CPU budget", "AES-GCM", "Xoodyak, Schwaemm", "LiDAR sender +11.4-12.2 vs +15.7-22.9 points"],
        ["256-bit key", "AES-256-GCM or ChaCha20-Poly1305", "Schwaemm256-256", "2,498 MB/s vs 96 MB/s"],
        ["No AES instructions", "ChaCha20-Poly1305, Ascon-AEAD128", "AES-GCM in software",
         "Literature (not measured on this CPU)"],
        ["Lightweight standard required", "Ascon-AEAD128", "-", "306 MB/s, all LiDAR deadlines met, SP 800-232"],
        ["Smallest code", "Schwaemm (21 KB), Xoodyak (26 KB)", "-", "Library size. Memory not distinguishable"],
        ["Post-quantum session", "ML-KEM-768 + ML-DSA-65", "HQC-3 (tested build)", "+360 us once (P99 1.3 ms), 8.9 KB vs 53.8 ms"],
        ["Lossy network", "Any, plus recovery in the design", "Large frames without recovery",
         "1% loss: almost no complete LiDAR scan"],
    ], columns=["Situation", "Recommended", "Avoid", "Evidence"])
    st.table(reco)