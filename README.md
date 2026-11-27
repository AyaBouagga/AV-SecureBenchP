# AV-SecureBench

Resource-aware comparative evaluation of authenticated encryption (AEAD) for camera and LiDAR
streams of autonomous vehicles, with classical and post-quantum session setup.

Master's thesis project (ENSIT, 2025–2026). The code measures the **overhead** that protection adds
(time, bytes, latency, CPU, memory, code size) on real nuScenes sensor data, on one Linux computer,
under identical conditions for every algorithm.

> Status: setup complete and verified. Experiment results are added to `bench/results/` as they are produced.

## Algorithms

| Role | Algorithms | Implementation |
|---|---|---|
| AEAD, 128-bit key | AES-128-GCM, Ascon-AEAD128, Xoodyak, Schwaemm256-128 | `cryptography` (OpenSSL) for AES-GCM, official C code for the others |
| AEAD, 256-bit key | AES-256-GCM, ChaCha20-Poly1305, Schwaemm256-256 | `cryptography` (OpenSSL) for AES-GCM and ChaCha20, official C code for Schwaemm |
| Key agreement | X25519, ML-KEM-768, HQC-3 | `cryptography`, liboqs 0.16.0 |
| Signature | Ed25519, ECDSA P-256, ML-DSA-65 | `cryptography`, liboqs 0.16.0 |

For each lightweight design, the fastest **portable C** implementation published by its authors is used
(no assembly, no SIMD intrinsics): ascon-c `asconaead128/ref`, XKCP Xoodoo `plain`, SPARKLE `src` (v1.2.1).
All C libraries are built with gcc 9.4.0 and `-O3 -march=native`, and called from Python through `ctypes`
with the NIST LWC API (`crypto_aead_encrypt` / `crypto_aead_decrypt`).

## Repository layout

```
AV-SecureBench/
├── bench/                 shared benchmark code for all algorithms, and results/
│   ├── aead_iface.py          one interface for the 7 AEAD (paths of the compiled libraries in LIB_PATHS)
│   ├── build_libs.sh          builds the 4 lightweight libraries with the same flags
│   ├── step1_correctness.py   official test vectors, round trips, rejection tests
│   ├── test_all_aead.py       pytest version of the correctness checks
│   ├── e1_benchmark.py        E1: AEAD benchmark, 16 B to 6 MB and nuScenes sizes
│   ├── e2_*.py                E2: streaming of 6 cameras (12 Hz) and LiDAR (20 Hz) over UDP
│   ├── setup_netns.sh         two Linux network namespaces linked by a veth pair, packet loss for E3
│   ├── README.md, README_E2.md
│   └── results/
├── ascon/                 BUILD_INFO.txt (ascon-c clone not included)
├── Xoodyak/               xoodyak_lwc.c (NIST-API wrapper with associated data), build_plain/, BUILD_INFO.txt
├── Schwaemm/              nist_kat/ (official NIST test vectors)
├── pq/                    setup_pq.sh, test_pq.py, BUILD_INFO.txt (liboqs not included)
└── AES-256-GCM/, ChaCha20-Poly1305/, Ascon-AEAD128/   first proof-of-concept scripts (not used for results)
```

Not included in the repository: the nuScenes data (licence), the virtual environments, compiled `.so`
files and the third-party repositories. Their exact versions are recorded in the `BUILD_INFO.txt` files.

## Setup

Tested on Ubuntu 20.04.6 LTS, kernel 5.15, Intel Core i5-9300H, Python 3.8.10.

```bash
# 1. main environment (E1, E2, E5)
python3 -m venv venv && source venv/bin/activate
pip install cryptography==47.0.0 pytest

# 2. third-party C code (not in this repository)
mkdir -p ascon && git clone https://github.com/ascon/ascon-c.git ascon/ascon-c          # commit 446347f
git clone https://github.com/XKCP/XKCP.git Xoodyak/external/XKCP                          # commit d20c8fc
git clone https://github.com/cryptolu/sparkle.git Schwaemm/sparkle                        # commit fa1a4e4
#    then check out the commits listed in the BUILD_INFO.txt files

# 3. build the lightweight libraries (same flags for all)
bash bench/build_libs.sh

# 4. post-quantum environment (E4), Python 3.10 + liboqs 0.16.0
bash pq/setup_pq.sh            # see the script header for Python 3.10 on Ubuntu 20.04
```

## Correctness (before any timing)

```bash
cd bench
python3 step1_correctness.py \
  --kat Ascon-AEAD128=../ascon/ascon-c/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt \
  --kat Xoodyak=../Xoodyak/external/XKCP/tests/TestVectors/LWC_AEAD_KAT_128_128.txt \
  --kat Schwaemm256-128=../Schwaemm/nist_kat/LWC_AEAD_KAT_128_256.txt \
  --kat Schwaemm256-256=../Schwaemm/nist_kat/LWC_AEAD_KAT_256_256.txt
python3 -m pytest -q test_all_aead.py
```

Current result: 126/126 checks pass. Ascon-AEAD128, Xoodyak, Schwaemm256-128 and Schwaemm256-256 each
reproduce all 1,089 official NIST test vectors. The post-quantum and classical E4 algorithms pass
`pq/test_pq.py` (ML-KEM-768 pk 1,184 / ct 1,088 B, ML-DSA-65 pk 1,952 / sig 3,309 B, HQC-3 pk 4,514 / ct 8,978 B).

## Experiments

| Experiment | Question | Command (from `bench/`) |
|---|---|---|
| E1 AEAD benchmark | RQ2, RQ3: time, throughput, bytes added, fixed and per-byte cost, memory, code size | `taskset -c 2 python3 e1_benchmark.py --extra 149639 --extra 694400` |
| E2 Streaming | RQ1: latency, deadline misses, CPU and memory overhead on real nuScenes streams | `sudo bash setup_netns.sh up` then `sudo ../venv/bin/python3 e2_run.py --netns --nuscenes ../data/nuscenes` |
| E3 Packet loss (optional) | RQ1: complete frames under 1, 5, 10 % loss | `sudo bash setup_netns.sh loss 5`, then E2 with the 4 standardised algorithms |
| E4 Session setup | RQ4: cost of classical vs post-quantum key agreement and signatures | in `venv-pq` (script to come) |
| E5 Security tests | protection design: tampering, replay, truncation, wrong stream, wrong key | (script to come) |

Measurement conditions: reboot before the runs, no other programs, turbo boost disabled
(`echo 1 | sudo tee /sys/devices/system/cpu/intel_pstate/no_turbo`), benchmark pinned with `taskset`,
mains power.

## Data

nuScenes v1.0-mini (10 scenes) from <https://www.nuscenes.org> (free registration, non-commercial licence).
Place it in `data/nuscenes/` (folders `samples/`, `sweeps/`, `v1.0-mini/`). Both `samples/` (2 Hz key frames)
and `sweeps/` are read, so that cameras are replayed at 12 Hz and the LiDAR at 20 Hz.
The dataset is **not** distributed with this repository.

## Reproducibility

Every result file is stored with the configuration that produced it (`e1_config.json`, run folders of E2).
Versions: Python 3.8.10, cryptography 47.0.0 (OpenSSL 4.0.0), gcc 9.4.0, ascon-c 446347f, XKCP d20c8fc,
SPARKLE fa1a4e4 (v1.2.1), liboqs 0.16.0 (5a1a854), liboqs-python 0.16.0.2, Python 3.10.22 for E4.

## Licence

Code in this repository: to be decided by the author. Third-party code (ascon-c, XKCP, SPARKLE, liboqs)
keeps its own licence and is not redistributed here. nuScenes data is subject to its own terms of use.
