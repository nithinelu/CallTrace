"""RTP / RTCP stream detection and audio-quality analysis.

Per stream: packets, loss, duplicates, out-of-order, RFC 3550 jitter, max inter-arrival delta,
E-model MOS estimate, DTMF (RFC 2833/4733) digits, and for G.711 a level analysis (silence
detection) + WAV playback with lost packets filled by silence.

Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
"""
import array
import base64
import io
import math
import struct
import wave

CLOCK = {"PCMU": 8000, "PCMA": 8000, "G722": 8000, "G729": 8000, "G723": 8000, "GSM": 8000,
         "OPUS": 48000, "ILBC": 8000, "AMR": 8000, "AMR-WB": 16000, "TELEPHONE-EVENT": 8000, "CN": 8000,
         "H264": 90000, "H263": 90000, "VP8": 90000}
STATIC = {0: "PCMU", 3: "GSM", 4: "G723", 8: "PCMA", 9: "G722", 13: "CN", 18: "G729", 34: "H263"}
# E-model equipment impairment Ie / packet-loss robustness Bpl (ITU-T G.113)
IE = {"PCMU": (0, 25.1), "PCMA": (0, 25.1), "G722": (0, 25.1), "G729": (11, 19.0), "G723": (15, 16.1),
      "OPUS": (0, 30.0), "ILBC": (11, 32.0), "GSM": (20, 10.0)}
DTMF_KEYS = "0123456789*#ABCD"


def _ulaw_table():
    t = []
    for i in range(256):
        u = ~i & 0xFF
        sign, exp, man = u & 0x80, (u >> 4) & 7, u & 0x0F
        s = ((man << 3) + 0x84) << exp
        s -= 0x84
        t.append(-s if sign else s)
    return t


def _alaw_table():
    t = []
    for i in range(256):
        a = i ^ 0x55
        sign, exp, man = a & 0x80, (a >> 4) & 7, a & 0x0F
        if exp == 0:
            s = (man << 4) + 8
        else:
            s = ((man << 4) + 0x108) << (exp - 1)
        t.append(s if sign else -s)
    return t


ULAW, ALAW = _ulaw_table(), _alaw_table()


class Stream:
    def __init__(self, sid, src, sport, dst, dport, ssrc):
        self.id = sid
        self.src, self.sport, self.dst, self.dport, self.ssrc = src, sport, dst, dport, ssrc
        self.pkts = []  # (ts, seq, rtpts, pt, marker, payload)
        self.call = None
        self.codec = None
        self.clock = 8000
        self.pt_map = {}
        self.issues = []

    @property
    def key(self):
        return f"{self.src}:{self.sport} → {self.dst}:{self.dport}"


def _is_rtcp(d):
    return len(d) >= 8 and d[0] >> 6 == 2 and 200 <= d[1] <= 207


def collect(udp_packets, sdp_ports=None):
    """Group candidate UDP packets into RTP streams + RTCP reports."""
    sdp_ports = sdp_ports or set()
    streams = {}
    rtcp = []
    for ts, src, sport, dst, dport, d, frame in udp_packets:
        if _is_rtcp(d):
            rtcp.append((ts, src, sport, dst, dport, d))
            continue
        if len(d) < 12:
            continue
        b0, b1 = d[0], d[1]
        cc = b0 & 0x0F
        pt = b1 & 0x7F
        if 72 <= pt <= 76:
            continue
        seq, rts, ssrc = struct.unpack("!HII", d[2:12])
        off = 12 + cc * 4
        if b0 & 0x10 and len(d) >= off + 4:  # header extension
            off += 4 + struct.unpack("!H", d[off + 2:off + 4])[0] * 4
        payload = d[off:]
        if b0 & 0x20 and payload:  # padding
            payload = payload[:-payload[-1]] if payload[-1] <= len(payload) else payload
        key = (src, sport, dst, dport, ssrc)
        st = streams.get(key)
        if st is None:
            st = streams[key] = Stream(len(streams), src, sport, dst, dport, ssrc)
        st.pkts.append((ts, seq, rts, pt, bool(b1 & 0x80), payload))
    out = []
    for st in streams.values():
        known = (st.dst, st.dport) in sdp_ports or (st.src, st.sport) in sdp_ports
        if len(st.pkts) < (3 if known else 20):
            continue
        # sanity: sequence numbers should mostly increase by 1
        good = sum(1 for a, b in zip(st.pkts, st.pkts[1:]) if (b[1] - a[1]) & 0xFFFF in (1, 2, 3))
        if not known and good < 0.8 * (len(st.pkts) - 1):
            continue
        out.append(st)
    for i, st in enumerate(sorted(out, key=lambda s: s.pkts[0][0])):
        st.id = i
    return sorted(out, key=lambda s: s.id), rtcp


def analyse_stream(st, pt_map=None):
    """Compute stats. pt_map: {pt: 'PCMU/8000'} from negotiated SDP."""
    pt_map = pt_map or {}
    pkts = st.pkts
    pts = {}
    for p in pkts:
        pts[p[3]] = pts.get(p[3], 0) + 1
    names = {}
    for pt in pts:
        enc = pt_map.get(pt)
        names[pt] = (enc.split("/")[0].upper() if enc else STATIC.get(pt, f"PT{pt}"))
    dtmf_pts = {pt for pt, n in names.items() if n == "TELEPHONE-EVENT"} or ({101} if 101 in pts and 101 not in pt_map and len(pts) > 1 else set())
    for pt in dtmf_pts:
        names[pt] = "TELEPHONE-EVENT"
    voice_pts = [pt for pt in pts if pt not in dtmf_pts and names[pt] != "CN"]
    main_pt = max(voice_pts, key=lambda p: pts[p]) if voice_pts else max(pts, key=pts.get)
    codec = names[main_pt]
    enc = pt_map.get(main_pt, "")
    clock = int(enc.split("/")[1]) if enc.count("/") >= 1 and enc.split("/")[1].isdigit() else CLOCK.get(codec, 8000)
    if codec == "G722":
        clock = 8000  # RFC 3551 quirk
    st.codec, st.clock = codec, clock

    # sequence analysis (extended seq numbers)
    ext = []
    cycles = 0
    last = None
    for p in pkts:
        s = p[1]
        if last is not None:
            if s < 0x1000 and last > 0xF000:
                cycles += 0x10000
            elif s > 0xF000 and last < 0x1000 and cycles:
                ext.append(cycles - 0x10000 + s)
                continue
        ext.append(cycles + s)
        last = s
    uniq = set(ext)
    dups = len(ext) - len(uniq)
    expected = (max(ext) - min(ext) + 1) if ext else 0
    lost = max(0, expected - len(uniq))
    ooo = sum(1 for a, b in zip(ext, ext[1:]) if b < a)
    seq_jumps = [(pkts[i + 1][0], ext[i + 1] - ext[i] - 1) for i in range(len(ext) - 1) if ext[i + 1] - ext[i] > 1]

    # jitter (RFC 3550) + deltas, only on voice packets
    jitter = 0.0
    jit_series, delta_series = [], []
    max_delta = 0.0
    max_delta_ts = None
    prev = None
    deltas = []
    jits = []
    for p in pkts:
        if p[3] != main_pt:
            continue
        if prev is not None:
            delta = (p[0] - prev[0]) * 1000.0
            drts = (p[2] - prev[2]) & 0xFFFFFFFF
            if drts >= 0x80000000:
                drts -= 0x100000000
            transit_diff = delta - drts * 1000.0 / clock
            jitter += (abs(transit_diff) - jitter) / 16.0
            deltas.append(delta)
            jits.append(jitter)
            if delta > max_delta:
                max_delta, max_delta_ts = delta, p[0]
            jit_series.append((p[0], jitter))
            delta_series.append((p[0], delta))
        prev = p
    t0, t1 = pkts[0][0], pkts[-1][0]
    duration = max(0.0, t1 - t0)
    loss_pct = (100.0 * lost / expected) if expected else 0.0
    mean_jit = sum(jits) / len(jits) if jits else 0.0
    max_jit = max(jits) if jits else 0.0
    mean_delta = sum(deltas) / len(deltas) if deltas else 0.0

    # per-second buckets for charts
    buckets = {}
    for i, p in enumerate(pkts):
        b = int(p[0] - t0)
        buckets.setdefault(b, {"t": b, "pkts": 0, "lost": 0, "jit": 0.0, "delta": 0.0})["pkts"] += 1
    for ts, gap in seq_jumps:
        b = int(ts - t0)
        if b in buckets:
            buckets[b]["lost"] += gap
    for ts, j in jit_series:
        b = buckets.get(int(ts - t0))
        if b:
            b["jit"] = max(b["jit"], j)
    for ts, d in delta_series:
        b = buckets.get(int(ts - t0))
        if b:
            b["delta"] = max(b["delta"], d)
    series = [buckets[k] for k in sorted(buckets)]

    # DTMF digits (RFC 4733): report each event once (end bit)
    digits = []
    seen = set()
    for p in pkts:
        if p[3] in dtmf_pts and len(p[5]) >= 4:
            ev, flags = p[5][0], p[5][1]
            if flags & 0x80 and (p[2], ev) not in seen:
                seen.add((p[2], ev))
                digits.append({"ts": p[0], "digit": DTMF_KEYS[ev] if ev < 16 else f"ev{ev}",
                               "dur_ms": struct.unpack("!H", p[5][2:4])[0] * 1000.0 / clock})

    # E-model MOS estimate
    ie, bpl = IE.get(codec, (5, 20.0))
    ppl = min(loss_pct, 100.0)
    ie_eff = ie + (95 - ie) * ppl / (ppl + bpl)
    delay = 40 + 2 * mean_jit + 20  # assumed network + jitter buffer + packetisation
    idd = 0.024 * delay + (0.11 * (delay - 177.3) if delay > 177.3 else 0)
    r = max(0.0, 93.2 - idd - ie_eff)
    mos = 1 + 0.035 * r + 7e-6 * r * (r - 60) * (100 - r) if r > 0 else 1.0
    mos = max(1.0, min(4.5, mos))

    level = _levels(st, main_pt, codec) if codec in ("PCMU", "PCMA") else None

    st.stats = {
        "packets": len(pkts), "expected": expected, "lost": lost, "loss_pct": round(loss_pct, 2),
        "dups": dups, "out_of_order": ooo, "jitter_mean": round(mean_jit, 2), "jitter_max": round(max_jit, 2),
        "delta_mean": round(mean_delta, 2), "delta_max": round(max_delta, 1), "delta_max_ts": max_delta_ts,
        "duration": round(duration, 2), "start": t0, "end": t1, "codec": codec, "pt": main_pt,
        "pts": {str(k): v for k, v in pts.items()}, "pt_names": {str(k): v for k, v in names.items()},
        "mos": round(mos, 2), "r": round(r, 1), "ptime": round(mean_delta) if mean_delta else None,
        "digits": digits, "level": level, "playable": codec in ("PCMU", "PCMA"),
        "gaps": [{"ts": ts, "lost": n} for ts, n in seq_jumps[:200]],
        "series": _downsample(series, 600),
    }
    return st.stats


def _downsample(seq, n):
    if len(seq) <= n:
        return seq
    step = len(seq) / n
    return [seq[int(i * step)] for i in range(n)]


def _decode(st, pt, codec):
    """Decode G.711 payloads in sequence order; lost packets become silence. Returns array('h')."""
    table = ULAW if codec == "PCMU" else ALAW
    voice = [p for p in st.pkts if p[3] == pt]
    if not voice:
        return array.array("h")
    base = voice[0][2]
    voice.sort(key=lambda p: (p[2] - base) & 0xFFFFFFFF)
    out = array.array("h")
    for p in voice:
        pos = (p[2] - base) & 0xFFFFFFFF
        if pos > len(out) + 8000 * 30:  # absurd jump: do not allocate minutes of silence
            pos = len(out)
        if pos > len(out):
            out.extend([0] * (pos - len(out)))
        elif pos < len(out):
            continue  # duplicate / overlap
        out.extend(table[b] for b in p[5])
    return out


def _levels(st, pt, codec):
    pcm = _decode(st, pt, codec)
    if not pcm:
        return None
    win = 800  # 100 ms
    vals = []
    for i in range(0, len(pcm), win):
        chunk = pcm[i:i + win]
        if not chunk:
            break
        rms = math.sqrt(sum(s * s for s in chunk[::4]) / max(1, len(chunk[::4])))
        vals.append(round(20 * math.log10(rms / 32768.0), 1) if rms > 0 else -96.0)
    silent = sum(1 for v in vals if v < -55)
    return {"dbov": _downsample(vals, 800), "win_ms": 100, "silent_pct": round(100.0 * silent / len(vals), 1),
            "peak": max(vals), "mean": round(sum(vals) / len(vals), 1)}


def wav_base64(st):
    pcm = _decode(st, st.stats["pt"], st.codec)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(pcm.tobytes())
    return base64.b64encode(buf.getvalue()).decode("ascii")


def parse_rtcp(rtcp):
    """Return list of receiver-report blocks: who reported what about which SSRC."""
    out = []
    for ts, src, sport, dst, dport, d in rtcp:
        pos = 0
        while pos + 8 <= len(d):
            b0, pt = d[pos], d[pos + 1]
            ln = (struct.unpack("!H", d[pos + 2:pos + 4])[0] + 1) * 4
            rc = b0 & 0x1F
            blocks_at = pos + 28 if pt == 200 else pos + 8 if pt == 201 else None
            if blocks_at is not None:
                for i in range(rc):
                    o = blocks_at + i * 24
                    if o + 24 > len(d):
                        break
                    ssrc, fl, cum_hi, cum_lo = struct.unpack("!IBBH", d[o:o + 8])
                    _hseq, jit, _lsr, _dlsr = struct.unpack("!IIII", d[o + 8:o + 24])
                    cum = (cum_hi << 16) | cum_lo
                    if cum & 0x800000:
                        cum -= 0x1000000
                    out.append({"ts": ts, "from": f"{src}:{sport}", "to": f"{dst}:{dport}", "ssrc": ssrc,
                                "fraction_lost_pct": round(fl * 100 / 256, 1), "cum_lost": cum, "jitter_units": jit})
            if ln <= 0:
                break
            pos += ln
    return out
