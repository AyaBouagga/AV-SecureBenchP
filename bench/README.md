# AVsecure: Step 1 (correctness) and E1 (AEAD benchmark)

## 0. Setup (once), adapted to your AV-SecureBench folder
Copy all files of this zip into `AV-SECUREBENCH/bench/` (a new folder), and `xoodyak_lwc.c` into `AV-SECUREBENCH/Xoodyak/`.
Use your venv: `source ../venv/bin/activate` (Python 3.8 is fine).

**Three changes to your current setup:**
1. **Ascon must be compiled C, not the pip `ascon` package.** Pure Python is far slower than C and would
   distort E1 (Chapter 3 excludes Python-only implementations). Get ascon-c:
   `mkdir -p AV-SECUREBENCH/ascon && cd AV-SECUREBENCH/ascon && git clone https://github.com/ascon/ascon-c.git`
   Keep the pip package: Step 1 uses it as an independent cross-check.
2. **Xoodyak needs the NIST API with associated data.** Your `xoodyak_wrapper.c` has no AD, so the 28-byte
   header could not be authenticated and the output cannot match the official test vectors.
   `xoodyak_lwc.c` fixes this (and makes the tag check constant-time). Your old wrapper stays untouched.
3. **One set of compiler flags for all C libraries.** Your current builds have no `-O` flag.
   `build_libs.sh` rebuilds Ascon, Xoodyak and both Schwaemm with `-O3 -march=native`.

Then:
```
bash build_libs.sh
```
Each library must show "2 functions". If a path or file name differs on your laptop, fix it in
`build_libs.sh` and in `LIB_PATHS` (top of `aead_iface.py`).

AES-128-GCM needs nothing new: it comes from `cryptography` like AES-256-GCM.

## 1. Correctness (must pass before any timing)
```
python3 step1_correctness.py \
  --kat Ascon-AEAD128=../ascon/ascon-c/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt \
  --kat Xoodyak=/path/XKCP/.../LWC_AEAD_KAT_128_128.txt \
  --kat Schwaemm256-128=/path/sparkle/.../LWC_AEAD_KAT_128_256.txt \
  --kat Schwaemm256-256=/path/sparkle/.../LWC_AEAD_KAT_256_256.txt
```
(The KAT file names differ per package: look for `LWC_AEAD_KAT_*.txt` in each folder.)
Every line must be PASS. Result: `results/correctness.csv` (this becomes your correctness table in Chapter 4).
If Ascon fails the KAT, your build is the old Ascon-128, not Ascon-AEAD128.

## 2. E1 trial run (about 2 to 5 minutes)
```
taskset -c 2 python3 e1_benchmark.py --quick
```
Check that the numbers look sane, then run the real one.

## 3. E1 full run
Close other programs, plug in the charger, then:
```
taskset -c 2 python3 e1_benchmark.py --extra <median camera JPEG size> --extra <median LiDAR scan size>
```
(sizes in bytes, measured from your nuScenes files: `ls -l` on a few samples)

## Outputs (`results/`)
| File | Content | Used for |
|---|---|---|
| correctness.csv | every check, PASS/FAIL | correctness table |
| e1_config.json | Python, platform, runs, seed, library paths | reproducibility |
| e1_raw.csv | every timed batch | plots, re-analysis |
| e1_summary.csv | median, P95, P99, 95% CI, MB/s, tag bytes and share | RQ2, RQ3 |
| e1_fit.csv | intercept a, slope b of T(n) = a + b·n, call cost at 0 B | fairness (OpenSSL vs ctypes) |
| e1_resources.csv | peak memory (KB, 1 MB payload), .so size | resource-aware evaluation |

## Notes
- Buffers are reused, no 8 MB copy per call (checked: call cost of the C path is about 1.5 µs).
- Code size for OpenSSL is written as "not comparable" on purpose (see Chapter 3, Metrics).
- Next after E1: E2 streaming (sender/receiver with namespaces). Ask for that script when E1 is done.
