"""
Creates a FAKE nuScenes-like folder (random bytes, real file naming, real rates) so that E2 can be
tested before the real dataset is downloaded. Never use it for thesis results.
  python3 make_fake_nuscenes.py --out /tmp/fake_nuscenes --seconds 6
"""
import argparse, os, random
import e2_common as C

ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--seconds", type=float, default=6)
ap.add_argument("--cam-kb", type=int, default=150)     # placeholder sizes, NOT measured values
ap.add_argument("--lidar-kb", type=int, default=650)
a = ap.parse_args()
rng = random.Random(1)
t0, log = 1532402927000000, "n000-fake-log"
for ch in C.STREAMS:
    hz = 20 if ch == C.LIDAR else 12
    ext = ".pcd.bin" if ch == C.LIDAR else ".jpg"
    kb = a.lidar_kb if ch == C.LIDAR else a.cam_kb
    for k in range(int(a.seconds * hz)):
        part = "samples" if k % (hz // 2) == 0 else "sweeps"      # 2 Hz key frames in samples/
        d = os.path.join(a.out, part, ch); os.makedirs(d, exist_ok=True)
        ts = t0 + int(k * 1e6 / hz) + rng.randint(0, 2000)
        size = int(kb * 1024 * rng.uniform(0.8, 1.2))
        with open(os.path.join(d, "%s__%s__%d%s" % (log, ch, ts, ext)), "wb") as f:
            f.write(os.urandom(size))
print("fake dataset in", a.out)
