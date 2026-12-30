"""pcap / pcapng reader: Ethernet/VLAN/SLL/SLL2/raw/null link types, IPv4 (+fragment reassembly),
IPv6, UDP and TCP (SIP stream reassembly). Pure Python, no tshark/scapy needed.

Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
"""
import ipaddress
import re
import socket
import struct

from .sipmsg import is_sip_start, parse_message, split_stream

SKIP_UDP_PORTS = {53, 67, 68, 123, 137, 138, 161, 162, 514, 1900, 5353, 5355, 3702, 443}
FIRST_START = re.compile(r"(?m)^(?:[A-Z]{3,10} (?:sips?|tel):\S+ SIP/2\.0|SIP/2\.0 \d{3})")


class CaptureError(Exception):
    pass


def _ip4(b):
    return socket.inet_ntoa(b)


def _ip6(b):
    return str(ipaddress.IPv6Address(b))


def iter_frames(path):
    """Yield (ts_float, linktype, frame_bytes)."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise CaptureError("File too small to be a capture")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(data)
        return
    le = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
          b"\xa1\xb2\xc3\xd4": (">", 1e-6), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}.get(magic)
    if not le:
        raise CaptureError("Not a pcap/pcapng file")
    end, res = le
    linktype = struct.unpack(end + "I", data[20:24])[0] & 0x0FFFFFFF
    pos = 24
    n = len(data)
    while pos + 16 <= n:
        sec, frac, incl, _orig = struct.unpack(end + "IIII", data[pos:pos + 16])
        pos += 16
        if incl > 0x4000000 or pos + incl > n:
            break
        yield sec + frac * res, linktype, data[pos:pos + incl]
        pos += incl


def _iter_pcapng(data):
    pos = 0
    n = len(data)
    end = "<"
    ifaces = []
    while pos + 12 <= n:
        btype = struct.unpack(end + "I", data[pos:pos + 4])[0]
        if btype == 0x0A0D0D0A:
            bom = data[pos + 8:pos + 12]
            end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            ifaces = []
        blen = struct.unpack(end + "I", data[pos + 4:pos + 8])[0]
        if blen < 12 or pos + blen > n:
            break
        body = data[pos + 8:pos + blen - 4]
        if btype == 1:  # IDB
            linktype = struct.unpack(end + "H", body[:2])[0]
            tsres = 1e-6
            opos = 8
            while opos + 4 <= len(body):
                code, olen = struct.unpack(end + "HH", body[opos:opos + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = body[opos + 4]
                    tsres = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                opos += 4 + ((olen + 3) & ~3)
            ifaces.append((linktype, tsres))
        elif btype == 6:  # EPB
            iface, th, tl, cap, _orig = struct.unpack(end + "IIIII", body[:20])
            lt, res = ifaces[iface] if iface < len(ifaces) else (1, 1e-6)
            yield ((th << 32) | tl) * res, lt, body[20:20 + cap]
        elif btype == 3:  # SPB
            lt, _ = ifaces[0] if ifaces else (1, 1e-6)
            yield None, lt, body[4:]
        elif btype == 2:  # obsolete packet block
            iface, _drops, th, tl, cap, _orig = struct.unpack(end + "HHIIII", body[:20])
            lt, res = ifaces[iface] if iface < len(ifaces) else (1, 1e-6)
            yield ((th << 32) | tl) * res, lt, body[20:20 + cap]
        pos += blen


def _l3(linktype, fr):
    """Return (ethertype, l3bytes) or (None, None)."""
    if linktype == 1:  # Ethernet
        if len(fr) < 14:
            return None, None
        et = struct.unpack("!H", fr[12:14])[0]
        off = 14
        while et in (0x8100, 0x88A8, 0x9100) and len(fr) >= off + 4:
            et = struct.unpack("!H", fr[off + 2:off + 4])[0]
            off += 4
        return et, fr[off:]
    if linktype == 113:  # Linux cooked
        return struct.unpack("!H", fr[14:16])[0], fr[16:]
    if linktype == 276:  # Linux cooked v2
        return struct.unpack("!H", fr[0:2])[0], fr[20:]
    if linktype in (101, 12, 14, 228, 229):
        if not fr:
            return None, None
        return (0x0800 if fr[0] >> 4 == 4 else 0x86DD), fr
    if linktype in (0, 108):  # BSD loopback/null
        fam = struct.unpack("<I", fr[:4])[0]
        if fam > 0xFFFF:
            fam = struct.unpack(">I", fr[:4])[0]
        return (0x0800 if fam == 2 else 0x86DD), fr[4:]
    return None, None


class Capture:
    """Parsed capture: SIP messages + candidate RTP/RTCP UDP packets + notes."""

    def __init__(self):
        self.sip = []          # SipMessage list (unsorted until finish)
        self.udp_other = []    # (ts, src, sport, dst, dport, payload, frame)
        self.notes = {"frames": 0, "tls_flows": set(), "fragments": 0, "big_udp_sip": 0,
                      "linktypes": set(), "unsupported": 0, "first_ts": None, "last_ts": None,
                      "ws_flows": 0}
        self._frags = {}
        self._tcp = {}


def read_capture(path):
    cap = Capture()
    frame_no = 0
    last_ts = 0.0
    for ts, lt, fr in iter_frames(path):
        frame_no += 1
        if ts is None:
            ts = last_ts
        last_ts = ts
        cap.notes["frames"] += 1
        cap.notes["linktypes"].add(lt)
        if cap.notes["first_ts"] is None:
            cap.notes["first_ts"] = ts
        cap.notes["last_ts"] = ts
        et, l3 = _l3(lt, fr)
        if et == 0x0800:
            _ipv4(cap, ts, l3, frame_no)
        elif et == 0x86DD:
            _ipv6(cap, ts, l3, frame_no)
        else:
            cap.notes["unsupported"] += 1
    _finish_tcp(cap)
    return cap


def _ipv4(cap, ts, b, frame):
    if len(b) < 20:
        return
    ihl = (b[0] & 0x0F) * 4
    total = struct.unpack("!H", b[2:4])[0] or len(b)
    ident = struct.unpack("!H", b[4:6])[0]
    ff = struct.unpack("!H", b[6:8])[0]
    more, off = ff & 0x2000, (ff & 0x1FFF) * 8
    proto = b[9]
    src, dst = _ip4(b[12:16]), _ip4(b[16:20])
    payload = b[ihl:total]
    if more or off:
        cap.notes["fragments"] += 1
        key = (src, dst, ident, proto)
        st = cap._frags.setdefault(key, {"parts": {}, "total": None, "ts": ts})
        st["parts"][off] = payload
        if not more:
            st["total"] = off + len(payload)
        if st["total"] is None:
            return
        buf = bytearray()
        for o in sorted(st["parts"]):
            if o != len(buf):
                if o > len(buf):
                    return  # hole - wait for more
                buf = buf[:o]
            buf += st["parts"][o]
        if len(buf) < st["total"]:
            return
        del cap._frags[key]
        payload = bytes(buf)
    _l4(cap, ts, proto, src, dst, payload, frame)


def _ipv6(cap, ts, b, frame):
    if len(b) < 40:
        return
    nh = b[6]
    src, dst = _ip6(b[8:24]), _ip6(b[24:40])
    pos = 40
    while nh in (0, 43, 60, 44) and pos + 8 <= len(b):
        if nh == 44:
            cap.notes["fragments"] += 1
            return  # IPv6 fragments are rare for SIP; skipped
        nh, hl = b[pos], (b[pos + 1] + 1) * 8
        pos += hl
    _l4(cap, ts, nh, src, dst, b[pos:], frame)


def _l4(cap, ts, proto, src, dst, p, frame):
    if proto == 17 and len(p) >= 8:
        sport, dport = struct.unpack("!HH", p[:4])
        data = p[8:]
        if not data or data in (b"\r\n", b"\r\n\r\n", b"\x00\x00\x00\x00"):
            return
        if is_sip_start(data):
            if len(data) > 1300:
                cap.notes["big_udp_sip"] += 1
            text = data.decode("latin-1")
            for part in split_stream(text):
                _add_sip(cap, part, ts, src, sport, dst, dport, "UDP", frame)
        elif sport in SKIP_UDP_PORTS or dport in SKIP_UDP_PORTS:
            return
        elif len(data) >= 8 and data[0] >> 6 == 2:
            cap.udp_other.append((ts, src, sport, dst, dport, data, frame))
    elif proto == 6 and len(p) >= 20:
        sport, dport, seq = struct.unpack("!HHI", p[:8])
        doff = (p[12] >> 4) * 4
        flags = p[13]
        data = p[doff:]
        key = (src, sport, dst, dport)
        if flags & 0x02:  # SYN
            st = cap._tcp.setdefault(key, {"segs": {}, "isn": seq + 1})
            st["isn"] = seq + 1
            return
        if not data:
            return
        if 5061 in (sport, dport) and data[:1] in (b"\x16", b"\x17", b"\x15", b"\x14"):
            cap.notes["tls_flows"].add(f"{src}:{sport} -> {dst}:{dport}")
            return
        st = cap._tcp.setdefault(key, {"segs": {}, "isn": None})
        if seq not in st["segs"] or len(st["segs"][seq][0]) < len(data):
            st["segs"][seq] = (data, ts, frame)


def _finish_tcp(cap):
    for (src, sport, dst, dport), st in cap._tcp.items():
        segs = st["segs"]
        if not segs:
            continue
        base = st["isn"] if st["isn"] is not None else min(segs)
        # order by sequence relative to base (handles 32-bit wrap)
        order = sorted(segs, key=lambda s: (s - base) & 0xFFFFFFFF)
        first = segs[order[0]][0]
        if first[:3] in (b"GET", b"HTT") and b"websocket" in first.lower():
            cap.notes["ws_flows"] += 1
            continue
        if not any(b"SIP/2.0" in segs[s][0] for s in order[:50]):
            continue
        buf = bytearray()
        marks = []  # (offset, ts, frame)
        expected = None
        for s in order:
            data, ts, frame = segs[s]
            rel = (s - base) & 0xFFFFFFFF
            if expected is None:
                expected = rel
            if rel + len(data) <= expected:
                continue  # retransmitted segment fully covered
            if rel < expected:
                data = data[expected - rel:]
            marks.append((len(buf), ts, frame))
            buf += data
            expected = max(expected, rel) + len(data)
        text = bytes(buf).decode("latin-1")
        # skip leading garbage (capture started mid-message) until the first SIP start line
        m = FIRST_START.search(text)
        if not m:
            continue
        pos = m.start()
        for part in split_stream(text[pos:]):
            start = text.find(part, pos)
            pos = start + len(part)
            ts, frame = marks[0][1], marks[0][2]
            for off, t, fno in marks:
                if off <= start:
                    ts, frame = t, fno
                else:
                    break
            _add_sip(cap, part, ts, src, sport, dst, dport, "TCP", frame)


def _add_sip(cap, text, ts, src, sport, dst, dport, transport, frame):
    raw = text.encode("latin-1").decode("utf-8", "replace")
    msg = parse_message(raw, ts=ts, src=src, sport=sport, dst=dst, dport=dport, transport=transport, frame=frame)
    if msg:
        cap.sip.append(msg)
