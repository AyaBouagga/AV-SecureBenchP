#!/usr/bin/env bash
# E4 environment: liboqs 0.16.0 (shared library, inside the project) + venv-pq (Python 3.10).
# Run yourself:   bash setup_pq.sh 2>&1 | tee setup_pq.log
# Does not touch venv/, bench/ or any algorithm folder.
set -euo pipefail
ROOT=/home/ouma/Documents/MyMasterThesis/AV-SecureBench
PQ=$ROOT/pq
cd "$ROOT"

echo "== 1. Python 3.10"
PYBIN="${PYBIN:-python3.10}"          # or: PYBIN=$(~/.local/bin/uv python find 3.10) bash setup_pq.sh
if ! command -v "$PYBIN" >/dev/null; then
  echo "python3.10 not found. Install it once (needs your password), then run this script again:"
  echo "  sudo add-apt-repository -y ppa:deadsnakes/ppa && sudo apt update"
  echo "  sudo apt install -y python3.10 python3.10-venv python3.10-dev"
  exit 1
fi
"$PYBIN" --version

echo "== 2. Build tools"
cmake --version | head -1
gcc --version | head -1
dpkg -s libssl-dev >/dev/null 2>&1 && echo "libssl-dev: installed" || { echo "libssl-dev NOT installed: run  sudo apt install -y libssl-dev  then this script again"; exit 1; }

echo "== 3. liboqs 0.16.0"
mkdir -p "$PQ" && cd "$PQ"
[ -d liboqs ] || git clone --depth=1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs
cmake -S liboqs -B liboqs/build -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release \
      -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_INSTALL_PREFIX="$PQ/liboqs-install"
cmake --build liboqs/build --parallel 2
cmake --build liboqs/build --target install
grep -E "OQS_ENABLE_KEM_ml_kem_768|OQS_ENABLE_SIG_ml_dsa_65|OQS_ENABLE_KEM_hqc_192" \
     "$PQ/liboqs-install/include/oqs/oqsconfig.h" || true

echo "== 4. venv-pq"
cd "$ROOT"
[ -d venv-pq ] || "$PYBIN" -m venv venv-pq
venv-pq/bin/pip install --upgrade pip >/dev/null
venv-pq/bin/pip install cryptography==47.0.0 liboqs-python==0.16.0.2
# tell liboqs-python to use OUR liboqs build (no automatic download of another version)
grep -q OQS_INSTALL_PATH venv-pq/bin/activate || echo "export OQS_INSTALL_PATH=$PQ/liboqs-install" >> venv-pq/bin/activate
export OQS_INSTALL_PATH=$PQ/liboqs-install

echo "== 5. Versions -> pq/BUILD_INFO.txt"
{
  echo "date: $(date)"
  echo "liboqs: tag 0.16.0, commit $(git -C "$PQ/liboqs" rev-parse HEAD)"
  echo "cmake: $(cmake --version | head -1)"
  echo "gcc: $(gcc --version | head -1)"
  echo "cmake command: cmake -S liboqs -B liboqs/build -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_INSTALL_PREFIX=$PQ/liboqs-install"
  echo "python (venv-pq): $(venv-pq/bin/python --version)"
  echo "liboqs-python: $(venv-pq/bin/pip show liboqs-python | grep Version)"
  echo "cryptography: $(venv-pq/bin/pip show cryptography | grep Version)"
  echo "system OpenSSL used by liboqs: $(openssl version)"
  echo "OpenSSL bundled in cryptography: $(venv-pq/bin/python -c 'from cryptography.hazmat.backends.openssl import backend; print(backend.openssl_version_text())' 2>/dev/null)"
} > "$PQ/BUILD_INFO.txt"
cat "$PQ/BUILD_INFO.txt"

echo "== 6. Test"
venv-pq/bin/python "$PQ/test_pq.py"
