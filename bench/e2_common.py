"""
E2 common parts (Chapter 3, Section 3.4): packet format, nonces, per-stream keys, replay window,
nuScenes index. Python 3.8.

Packet = 28-byte header (clear, authenticated as associated data) || AEAD(piece) (ciphertext||tag)
Header  = stream_id u32 | seq u64 | frame_id u32 | piece_idx u16 | piece_count u16 | release_ns u64
"""
import os, re, struct
from collections import defaultdict
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

HDR = struct.Struct(">IQIHHQ")          # 4+8+4+2+2+8 = 28 bytes
assert HDR.size == 28
MTU, IPV4, UDP = 1500, 20, 8
REPLAY_WINDOW = 64
BASE_PORT = 50000

CAMERAS = ["CAM_FRONT", "CAM_FRONT_LEFT", "CAM_FRONT_RIGHT",
           "CAM_BACK", "CAM_BACK_LEFT", "CAM_BACK_RIGHT"]
LIDAR = "LIDAR_TOP"
STREAMS = CAMERAS + [LIDAR]              # stream_id = index in this list
PERIOD_MS = {c: 1000.0 / 12 for c in CAMERAS}
PERIOD_MS[LIDAR] = 1000.0 / 20


def piece_size(tag_len):
    """Frame bytes per packet: 1500 - 20 - 8 - 28 - tag  (1428 for 16-B tag, 1412 for 32-B tag)."""
    return MTU - IPV4 - UDP - HDR.size - tag_len


def make_nonce(stream_id, seq, nonce_len):
    """stream ID || 64-bit sequence number, zero-padded to the nonce length (12, 16 or 32 bytes)."""
    return struct.pack(">IQ", stream_id, seq) + bytes(nonce_len - 12)


def stream_key(session_secret, stream_id, key_len):
    """One key per stream, derived with HKDF (RFC 5869) and a label naming the stream."""
    return HKDF(algorithm=hashes.SHA256(), length=key_len, salt=None,
                info=("AVsecure stream %d %s" % (stream_id, STREAMS[stream_id])).encode()).derive(session_secret)


class ReplayWindow:
    """Sliding window of 64 (RFC 4303 style). check() before decrypt, update() only after a valid tag."""
    def __init__(self, size=REPLAY_WINDOW):
        self.size, self.top, self.bits = size, -1, 0

    def check(self, seq):
        if seq > self.top:
            return True
        off = self.top - seq
        return off < self.size and not (self.bits >> off) & 1

    def update(self, seq):
        if seq > self.top:
            shift = seq - self.top
            self.bits = ((self.bits << shift) | 1) & ((1 << self.size) - 1) if shift < self.size else 1
            self.top = seq
        else:
            self.bits |= 1 << (self.top - seq)


# ------------------------------------------------------------------ nuScenes index
_NAME = re.compile(r"^(?P<log>.+?)__(?P<ch>[A-Z_]+)__(?P<ts>\d+)\.")


def index_nuscenes(root):
    """Return {log: {channel: [(timestamp_us, path), ...] sorted}} from samples/ AND sweeps/.
    samples/ alone holds only key frames (2 Hz); sweeps/ holds the frames in between, so both are
    needed to replay cameras at 12 Hz and the LiDAR at 20 Hz."""
    idx = defaultdict(lambda: defaultdict(list))
    for part in ("samples", "sweeps"):
        for ch in STREAMS:
            d = os.path.join(root, part, ch)
            if not os.path.isdir(d):
                continue
            for fn in os.listdir(d):
                m = _NAME.match(fn)
                if m and m.group("ch") == ch:
                    idx[m.group("log")][ch].append((int(m.group("ts")), os.path.join(d, fn)))
    for log in idx:
        for ch in idx[log]:
            idx[log][ch].sort()
    return idx


def select_window(idx, log_index, duration_s):
    """Pick one recording (log) and a common time window where all 7 streams have data."""
    logs = sorted(l for l in idx if all(idx[l].get(ch) for ch in STREAMS))
    if not logs:
        raise SystemExit("no recording with all 6 cameras and LIDAR_TOP found (check --nuscenes path)")
    log = logs[log_index % len(logs)]
    start = max(idx[log][ch][0][0] for ch in STREAMS)
    end = min(idx[log][ch][-1][0] for ch in STREAMS)
    end = min(end, start + int(duration_s * 1e6))
    frames = {ch: [(ts, p) for ts, p in idx[log][ch] if start <= ts <= end] for ch in STREAMS}
    return log, start, end, frames
