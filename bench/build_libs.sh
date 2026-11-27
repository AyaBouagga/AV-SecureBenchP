#!/usr/bin/env bash
# Builds the 4 lightweight AEAD libraries with ONE set of flags (write them in Chapter 4).
# Run from anywhere:  bash build_libs.sh
# It does not modify the vendored XKCP / sparkle trees, it only reads their sources.
set -euo pipefail
ROOT=/home/ouma/Documents/MyMasterThesis/AV-SecureBench
CFLAGS="-O3 -march=native -fPIC -shared"          # same flags for all; record: gcc --version
echo "gcc: $(gcc --version | head -1)"; echo "flags: $CFLAGS"

# ---------- A. Ascon-AEAD128 (ascon-c, reference implementation) ----------
# Needs the official C code. If it is not on your laptop yet:
#   mkdir -p $ROOT/ascon && cd $ROOT/ascon && git clone https://github.com/ascon/ascon-c.git
ASC=$ROOT/ascon/ascon-c
D=$ASC/crypto_aead/asconaead128/ref
if [ -d "$D" ]; then
  gcc $CFLAGS -I"$D" -I"$ASC/tests" "$D"/*.c -o $ROOT/ascon/libascon_aead128.so
  echo "OK  Ascon-AEAD128 -> $ROOT/ascon/libascon_aead128.so"
else
  echo "SKIP Ascon: $D not found (clone ascon-c first; it must contain crypto_aead/asconaead128)"
fi

# ---------- B. Xoodyak (XKCP plain-ua Xoodoo, portable optimized C + NIST-API wrapper) ----------
# config.h (XKCP_has_Xoodyak, XKCP_has_Xoodoo) lives in $ROOT/Xoodyak/build_plain/, outside XKCP.
# plain/SnP must come first so that its Xoodoo-SnP.h (plain) is used, not the ref one.
X=$ROOT/Xoodyak/external/XKCP
gcc $CFLAGS \
  -I"$ROOT/Xoodyak/build_plain" -I"$X/lib/low/Xoodoo/plain/SnP" -I"$X/lib/low/Xoodoo/plain" \
  -I"$X/lib/high/Xoodyak" -I"$X/lib/low/Xoodoo" -I"$X/lib/common" -I"$X/lib/low/common" \
  $ROOT/Xoodyak/xoodyak_lwc.c "$X/lib/high/Xoodyak/Xoodyak.c" \
  "$X/lib/low/Xoodoo/plain/Xoodoo-plain.c" "$X/lib/low/Xoodoo/plain/Xoodyak-plain.c" \
  -o $ROOT/Xoodyak/libxoodyak_lwc.so
echo "OK  Xoodyak -> $ROOT/Xoodyak/libxoodyak_lwc.so"

# ---------- C. Schwaemm256-128 and Schwaemm256-256 (SPARKLE reference) ----------
S=$ROOT/Schwaemm/sparkle/software/schwaemm/src
# check the .c file names first with:  ls $S/*.c   (expected: schwaemm.c sparkle.c)
gcc $CFLAGS -I"$S" -DSCHWAEMM_INST=256128 "$S"/schwaemm.c "$S"/sparkle.c -o $ROOT/Schwaemm/libschwaemm256128.so
gcc $CFLAGS -I"$S" -DSCHWAEMM_INST=256256 "$S"/schwaemm.c "$S"/sparkle.c -o $ROOT/Schwaemm/libschwaemm256256.so
echo "OK  Schwaemm256-128 and Schwaemm256-256"

echo; echo "Exported symbols (each must list crypto_aead_encrypt and crypto_aead_decrypt):"
for f in $ROOT/ascon/libascon_aead128.so $ROOT/Xoodyak/libxoodyak_lwc.so $ROOT/Schwaemm/libschwaemm256*.so; do
  [ -f "$f" ] && echo "$(basename $f): $(nm -D "$f" | grep -c ' T crypto_aead_') functions"
done
