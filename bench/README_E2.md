# E2: multimedia streaming (Chapter 3, Section 3.6)

Six cameras at 12 Hz and the LiDAR at 20 Hz are replayed from nuScenes, concurrently. Each frame is split
into packets of 1,428 bytes (1,412 for Schwaemm256-256), each packet is protected with the selected AEAD,
using the 28-byte header as associated data, and sent over UDP. The receiver checks the replay window,
verifies and decrypts each packet, and rebuilds the frame. A run without protection (`none`) is the baseline.

## Files (copy them into `AV-SecureBench/bench/`, next to aead_iface.py)
| File | Role |
|---|---|
| `e2_common.py` | Header format, nonce (stream ID + 64-bit sequence number), HKDF key per stream, replay window of 64, nuScenes index |
| `e2_sender.py` | One process per stream: preload frames, release at the recorded times, split, protect, send |
| `e2_receiver.py` | One process per stream: replay check, verify + decrypt, reassembly, latency per frame |
| `e2_run.py` | Runs baseline + 7 AEAD x 3 repetitions, then the summary |
| `e2_summary.py` | `e2_summary.csv` (per algorithm and stream) and `e2_overhead.csv` (protected minus baseline) |
| `setup_netns.sh` | Two network namespaces linked by a veth pair (MTU 1500), large UDP buffers, packet loss for E3 |
| `make_fake_nuscenes.py` | Fake dataset with random bytes, to test before nuScenes is downloaded. Never for results |

## Important: samples/ and sweeps/
nuScenes `samples/` holds only key frames (2 Hz). The frames in between are in `sweeps/`. The scripts read
both, so the cameras really run at 12 Hz and the LiDAR at 20 Hz.

## 1. Test now, without nuScenes and without root (loopback)
```bash
cd /home/ouma/Documents/MyMasterThesis/AV-SecureBench/bench && source ../venv/bin/activate
sudo sysctl -w net.core.rmem_max=67108864 net.core.wmem_max=67108864   # large UDP buffers
python3 make_fake_nuscenes.py --out /tmp/fake_nuscenes --seconds 6
python3 e2_run.py --nuscenes /tmp/fake_nuscenes --algs none AES-128-GCM Xoodyak --reps 1 --duration 5 --startup 8 \
                  --out results/e2_test
```
Expected: exit codes all 0, then one line per algorithm and stream with `complete 100.00%`.
Delete `results/e2_test` afterwards: it is not a result.

## 2. Real E2 (after nuScenes is extracted)
```bash
sudo bash setup_netns.sh up                       # once per boot; prints "namespaces OK"
# turbo off, programs closed, charger plugged in
sudo ../venv/bin/python3 e2_run.py --netns --nuscenes ../data/nuscenes
```
Default: baseline + 7 AEAD, 3 repetitions, 15 s of one recording (`--log-index 0`). Takes about 30-40 min.
Results: `results/e2/<alg>/rep<k>/` (raw CSV per stream), `results/e2/e2_summary.csv`, `results/e2/e2_overhead.csv`.

## Main columns
| Column | Meaning |
|---|---|
| `complete_pct` | frames with all packets received and verified |
| `lat_median_ms`, `lat_p95_ms`, `lat_p99_ms` | release at sender to last packet verified at receiver |
| `deadline_miss_pct` | frames later than the sensor period (83.3 ms camera, 50 ms LiDAR) or incomplete |
| `protect_p99_ms` | encryption time per frame, 99th percentile |
| `rt_5pct` ... `rt_100pct` | real-time criterion: protect_p99 below 5, 10, 25, 100 % of the period |
| `wire_overhead_pct` | all headers (IP, UDP, 28-byte header, tag) relative to frame bytes |
| `crypto_bytes_added_pct` (overhead file) | bytes added by protection only (tag), vs baseline |
| `*_overhead_ms`, `cpu_*_overhead_pct`, `rss_*_overhead_kb` | protected minus baseline |
| `rejected_valid_packets` | must be 0 in a normal run |

## Notes
- Both processes use the same monotonic clock of the computer, so one-way latency is measured directly.
- Frames are preloaded in memory before t0, so disk reading is not timed.
- The baseline keeps the 1,428-byte pieces, so it sends the same number of packets as the protected runs.
- E3 later: `sudo bash setup_netns.sh loss 5`, then the same run command with `--algs none AES-128-GCM AES-256-GCM ChaCha20-Poly1305 Ascon-AEAD128 --out results/e3_loss5`; `loss 0` removes it.
- E5 (attack mode) will be a separate script built on these files.
