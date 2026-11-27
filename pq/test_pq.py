"""
E4 algorithms: functional test and sizes. Run with venv-pq:
  source venv-pq/bin/activate && python pq/test_pq.py
Expected sizes (FIPS 203 / FIPS 204): ML-KEM-768 pk 1184, ct 1088; ML-DSA-65 pk 1952, sig 3309.
"""
import os, sys
os.environ.setdefault("OQS_INSTALL_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "liboqs-install"))
import oqs
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519, ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

ok_all = True


def line(alg, name, sizes, ok):
    global ok_all
    ok_all &= ok
    print("%-12s | %-12s | %-40s | %s" % (alg, name, sizes, "PASS" if ok else "FAIL"))


kems, sigs = oqs.get_enabled_kem_mechanisms(), oqs.get_enabled_sig_mechanisms()
print("liboqs version:", oqs.oqs_version(), "| wrapper:", oqs.oqs_python_version())
print("%-12s | %-12s | %-40s | %s" % ("Algorithm", "liboqs name", "Sizes (bytes)", "Test"))


def kem_test(alg, name, exp=None):
    if name not in kems:
        line(alg, name, "NOT ENABLED in this liboqs build", False); return
    with oqs.KeyEncapsulation(name) as rx:
        pk = rx.generate_keypair()
        with oqs.KeyEncapsulation(name) as tx:
            ct, ss_tx = tx.encap_secret(pk)
        ss_rx = rx.decap_secret(ct)
    ok = ss_tx == ss_rx and (exp is None or (len(pk), len(ct)) == exp)
    line(alg, name, "pk %d, ct %d, secret %d" % (len(pk), len(ct), len(ss_rx)), ok)


def sig_test(alg, name, exp=None):
    if name not in sigs:
        line(alg, name, "NOT ENABLED in this liboqs build", False); return
    msg = b"AVsecure session setup transcript"
    with oqs.Signature(name) as s:
        pk = s.generate_keypair()
        sig = s.sign(msg)
    with oqs.Signature(name) as v:
        good = v.verify(msg, sig, pk)
        bad = v.verify(msg + b"x", sig, pk)
    ok = good and not bad and (exp is None or (len(pk), len(sig)) == exp)
    line(alg, name, "pk %d, sig %d" % (len(pk), len(sig)), ok)


kem_test("ML-KEM-768", "ML-KEM-768", (1184, 1088))
kem_test("HQC-3", next((k for k in kems if k.upper() in ("HQC-3", "HQC-192")), "HQC-3"))
sig_test("ML-DSA-65", "ML-DSA-65", (1952, 3309))

# classical, from cryptography (OpenSSL)
a, b = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
pa = a.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
line("X25519", "cryptography", "public value %d" % len(pa), a.exchange(b.public_key()) == b.exchange(a.public_key()))
k = ed25519.Ed25519PrivateKey.generate(); m = b"AVsecure"; sg = k.sign(m)
try:
    k.public_key().verify(sg, m + b"x"); bad = False
except InvalidSignature:
    bad = True
pk = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
k.public_key().verify(sg, m)
line("Ed25519", "cryptography", "pk %d, sig %d" % (len(pk), len(sg)), bad)
e = ec.generate_private_key(ec.SECP256R1()); sg = e.sign(m, ec.ECDSA(hashes.SHA256()))
try:
    e.public_key().verify(sg, m + b"x", ec.ECDSA(hashes.SHA256())); bad = False
except InvalidSignature:
    bad = True
e.public_key().verify(sg, m, ec.ECDSA(hashes.SHA256()))
line("ECDSA P-256", "cryptography", "sig %d (DER, variable)" % len(sg), bad)
print("ALL PASS" if ok_all else "SOME TESTS FAILED")
sys.exit(0 if ok_all else 1)
