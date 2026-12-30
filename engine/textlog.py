"""Extract SIP messages from text logs: CUBE/IOS 'debug ccsip messages', CUCM SDL traces,
Asterisk / FreeSWITCH / Kamailio / ngrep / sngrep exports, or plain pasted SIP messages.

Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
"""
import datetime as dt
import re

from .sipmsg import parse_message, parse_via, parse_uri

START = re.compile(r"(?:^|(?<=\s))((?:[A-Z]{3,10} (?:sips?|tel):\S+ SIP/2\.0|SIP/2\.0 \d{3}(?: [^\r\n]*)?))\s*$")
IP = r"\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,}:[0-9a-fA-F:]+)\]?"
FROMTO = re.compile(r"\bfrom\s+" + IP + r":(\d{2,5})\s+to\s+" + IP + r":(\d{2,5})")
ARROW = re.compile(IP + r"[:.](\d{2,5})\s*-+>\s*" + IP + r"[:.](\d{2,5})")
IN_RE = re.compile(r"\b(incoming|received|receive|recv|read|rcvd|from)\b[^\r\n]*?" + IP + r"(?:(?:\]?:| on port | port |\]?\.)(\d{2,5}))?", re.I)
OUT_RE = re.compile(r"\b(outgoing|sent|send|sending|transmitting|to)\b[^\r\n]*?" + IP + r"(?:(?:\]?:| on port | port |\]?\.)(\d{2,5}))?", re.I)
DIR_ONLY = re.compile(r"^\s*(Received|Sent)\s*:\s*$", re.I)
TS_RE = re.compile(
    r"(?:(?P<y>\d{4})[-/](?P<mo>\d{1,2})[-/](?P<d>\d{1,2})|(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<d2>\d{1,2})(?:\s+(?P<y2>\d{4}))?)?"
    r"[ T,]*(?P<h>\d{1,2}):(?P<mi>\d{2}):(?P<s>\d{2})(?:[.,](?P<f>\d{1,6}))?")
MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
LOGLINE = re.compile(r"^(?:\d{8}\.\d{3} +\||\*?[A-Z][a-z]{2} +\d{1,2} +\d|\d{4}[-/]\d{2}[-/]\d{2}[ T]\d|\[\d|\d{2}:\d{2}:\d{2}|<-{2,}|-{3,}|[UT] \d|#|\d+: |//-?\d+/)")


def _ts(line):
    m = TS_RE.search(line)
    if not m:
        return None
    h, mi, s = int(m.group("h")), int(m.group("mi")), int(m.group("s"))
    if h > 23 or mi > 59 or s > 60:
        return None
    frac = m.group("f") or "0"
    frac = int(frac) / (10 ** len(frac))
    try:
        if m.group("y"):
            base = dt.datetime(int(m.group("y")), int(m.group("mo")), int(m.group("d")))
        elif m.group("mon"):
            base = dt.datetime(int(m.group("y2") or dt.date.today().year), MONTHS[m.group("mon")], int(m.group("d2")))
        else:
            base = dt.datetime(1970, 1, 1)  # time of day only
    except ValueError:
        base = dt.datetime(1970, 1, 1)
    return (base - dt.datetime(1970, 1, 1)).total_seconds() + h * 3600 + mi * 60 + s + frac


def _local_name(text):
    if "SIPTcp" in text or "SIPUdp" in text or "|AppInfo" in text:
        return "CUCM"
    if "ccsip" in text or "//-1/" in text or "SIP/Msg" in text:
        return "CUBE"
    if "Asterisk" in text or "<--- SIP read" in text:
        return "PBX"
    return "Local"


def parse_text(text, origin=""):
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    local = _local_name(text[:200000])
    starts = []
    for i, line in enumerate(lines):
        m = START.search(line)
        if m:
            starts.append((i, m.start(1)))
    msgs = []
    vt = set()
    last_ts = None
    for n, (i, col) in enumerate(starts):
        nxt = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        prefix = lines[i][:col]
        block = [lines[i][col:]]
        j = i + 1
        while j < nxt and lines[j].strip():  # headers
            block.append(lines[j].strip())
            j += 1
        block.append("")
        j += 1
        body = []
        while j < nxt:
            ln = lines[j]
            if LOGLINE.match(ln) or DIR_ONLY.match(ln) or IN_RE.search(ln) and "SIP" in ln:
                break
            body.append(ln.strip())
            j += 1
        while body and not body[-1]:
            body.pop()
        if body:
            if not any(re.match(r"^[a-z]=", b) for b in body) and not any("--" in b for b in body):
                body = []
        # fix Content-Length so the parser does not choke on reformatted bodies
        msg_text = "\r\n".join(block) + "\r\n".join(body)
        # context: prefix of the start line + up to 4 lines before it (stop at previous message)
        prev_end = starts[n - 1][0] + 1 if n else 0
        ctx = [prefix] + [lines[k] for k in range(i - 1, max(prev_end, i - 5) - 1, -1)]
        ts = None
        src = dst = None
        sport = dport = None
        direction = None
        for c in ctx:
            if ts is None:
                ts = _ts(c)
            if src is None and dst is None:
                a = ARROW.search(c) or FROMTO.search(c)
                if a:
                    src, sport, dst, dport = a.group(1), int(a.group(2)), a.group(3), int(a.group(4))
                    direction = "arrow"
                    continue
                mi, mo = IN_RE.search(c), OUT_RE.search(c)
                if mi and (not mo or mi.start() <= mo.start()) and _plausible(mi.group(2)):
                    src, sport, direction = mi.group(2), int(mi.group(3)) if mi.group(3) else None, "in"
                elif mo and _plausible(mo.group(2)):
                    dst, dport, direction = mo.group(2), int(mo.group(3)) if mo.group(3) else None, "out"
            if direction is None:
                d = DIR_ONLY.match(c)
                if d:
                    direction = "in?" if d.group(1).lower() == "received" else "out?"
        if ts is None:
            ts = (last_ts + 0.001) if last_ts is not None else 0.0
        last_ts = ts
        msg = parse_message(msg_text, ts=ts, src=src, sport=sport, dst=dst, dport=dport,
                            transport="LOG", frame=i + 1, origin=origin)
        if not msg:
            continue
        msgs.append((msg, direction))
        if any("/CUBE_VT/" in c for c in ctx):
            vt.add(id(msg))
    msgs = _merge_cover_buffer(msgs, vt, lines)
    _fill_addresses(msgs, local)
    return [m for m, _ in msgs]


def _merge_cover_buffer(msgs, vt, lines):
    """IOS 'Cover Buffer' dumps repeat a failed call's messages, often stamped in UTC: drop the copies
    and move the rest onto the main log's clock."""
    if not vt:
        return msgs
    first = {}
    for line in lines:
        m = re.search(r"//-?\d+/([0-9A-F]{12})/(CUBE_VT/)?", line)
        t = _ts(line) if m else None
        if t is not None:
            k = (m.group(1), bool(m.group(2)))
            first[k] = min(first.get(k, t), t)
    offsets = [round((first[(g, False)] - t) / 1800) * 1800 for (g, is_vt), t in first.items() if is_vt and (g, False) in first]
    offset = offsets[0] if offsets else 0

    def key(m):
        return (m.raw.split("\n", 1)[0].strip(), m.call_id, m.h("cseq"))
    seen = {key(m) for m, _ in msgs if id(m) not in vt}
    out = []
    for m, d in msgs:
        if id(m) in vt:
            if key(m) in seen:
                continue
            m.ts += offset
        out.append((m, d))
    return out


def _plausible(ip):
    return ":" in ip or all(0 <= int(p) <= 255 for p in ip.split(".") if p.isdigit())


def _via_addr(msg):
    v = parse_via(msg.h("via"))
    return v.get("received") or v["host"], v.get("rport") or v["port"] or 5060


def _fill_addresses(msgs, local):
    """Fill unknown src/dst using the log's point of view (local node) and Via/Request-URI."""
    by_txn = {}
    for msg, d in msgs:
        if msg.is_request:
            by_txn[(msg.call_id, msg.h("cseq"), parse_via(msg.h("via")).get("branch"))] = msg
    for msg, d in msgs:
        if msg.src and msg.dst:
            continue
        if d in ("in", "in?"):
            msg.dst = msg.dst or local
            if not msg.src:
                if msg.is_request:
                    msg.src, msg.sport = _via_addr(msg)
                else:
                    req = by_txn.get((msg.call_id, msg.h("cseq"), parse_via(msg.h("via")).get("branch")))
                    msg.src = (req.dst if req and req.dst != local else None) or _peer_from_contact(msg) or "Remote"
        elif d in ("out", "out?"):
            msg.src = msg.src or local
            if not msg.dst:
                if msg.is_request:
                    u = parse_uri(msg.ruri)
                    route = msg.h("route")
                    if route:
                        u = parse_uri(route)
                    msg.dst, msg.dport = u["host"] or "Remote", u["port"] or 5060
                else:
                    msg.dst, msg.dport = _via_addr(msg)
        else:  # no context at all: derive both ends from headers
            if msg.is_request:
                msg.src, msg.sport = _via_addr(msg)
                u = parse_uri(msg.ruri)
                msg.dst, msg.dport = u["host"] or "Remote", u["port"] or 5060
            else:
                msg.dst, msg.dport = _via_addr(msg)
                req = by_txn.get((msg.call_id, msg.h("cseq"), parse_via(msg.h("via")).get("branch")))
                msg.src, msg.sport = (req.dst, req.dport) if req else (_peer_from_contact(msg) or "Remote", None)
        msg.sport = msg.sport or 5060
        msg.dport = msg.dport or 5060


def _peer_from_contact(msg):
    c = msg.h("contact")
    return parse_uri(c)["host"] if c else None
