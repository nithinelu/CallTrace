"""SIP message + SDP parsing (no external dependencies).

Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
"""
import re

COMPACT = {
    "i": "call-id", "m": "contact", "e": "content-encoding", "l": "content-length",
    "c": "content-type", "f": "from", "s": "subject", "k": "supported", "t": "to",
    "v": "via", "x": "session-expires", "o": "event", "u": "allow-events",
    "r": "refer-to", "b": "referred-by", "a": "accept-contact", "y": "identity",
}

METHODS = ("INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "PRACK", "UPDATE",
           "INFO", "SUBSCRIBE", "NOTIFY", "REFER", "MESSAGE", "PUBLISH")

START_RE = re.compile(
    r"^(?:(?P<method>[A-Z]{3,10}) (?P<ruri>(?:sips?|tel|urn):\S+) SIP/2\.0"
    r"|SIP/2\.0 (?P<status>\d{3})(?: (?P<reason>.*))?)\s*$")

STATIC_PT = {0: "PCMU/8000", 3: "GSM/8000", 4: "G723/8000", 8: "PCMA/8000", 9: "G722/8000",
             13: "CN/8000", 15: "G728/8000", 18: "G729/8000", 34: "H263/90000"}

URI_RE = re.compile(r"<([^>]*)>|((?:sips?|tel):[^;,\s]+)")


def is_sip_start(data: bytes) -> bool:
    head = data[:24]
    if head.startswith(b"SIP/2.0 "):
        return True
    sp = head.find(b" ")
    return 2 < sp <= 10 and head[:sp].decode("latin-1") in METHODS and data[sp + 1:sp + 5] in (b"sip:", b"sips", b"tel:")


def parse_uri(value):
    """'"Bob" <sip:1001@10.1.1.1:5060;transport=udp>;tag=x' -> dict(user, host, port, uri)."""
    if not value:
        return {"uri": "", "user": "", "host": "", "port": None, "display": ""}
    m = URI_RE.search(value)
    uri = (m.group(1) or m.group(2)) if m else value.split(";")[0].strip()
    display = value[:value.find("<")].strip().strip('"') if "<" in value else ""
    rest = re.sub(r"^(sips?|tel):", "", uri)
    rest = rest.split(";")[0].split("?")[0]
    user, host = (rest.split("@", 1) if "@" in rest else ("", rest)) if not uri.startswith("tel:") else (rest, "")
    port = None
    if host.startswith("["):
        hp = re.match(r"\[([^\]]+)\](?::(\d+))?", host)
        if hp:
            host, port = hp.group(1), int(hp.group(2)) if hp.group(2) else None
    elif ":" in host:
        host, p = host.rsplit(":", 1)
        port = int(p) if p.isdigit() else None
    return {"uri": uri, "user": user, "host": host, "port": port, "display": display}


def param(value, name):
    m = re.search(r";\s*" + re.escape(name) + r"\s*=\s*\"?([^;,\"\s>]+)", value or "", re.I)
    return m.group(1) if m else None


def parse_via(value):
    m = re.match(r"\s*SIP\s*/\s*2\.0\s*/\s*(\w+)\s+([^;\s,]+)", value or "", re.I)
    if not m:
        return {"transport": "", "host": "", "port": None}
    hp = m.group(2)
    port = None
    if hp.startswith("["):
        mm = re.match(r"\[([^\]]+)\](?::(\d+))?", hp)
        host, port = mm.group(1), int(mm.group(2)) if mm.group(2) else None
    elif ":" in hp:
        host, p = hp.rsplit(":", 1)
        port = int(p) if p.isdigit() else None
    else:
        host = hp
    rport = param(value, "rport")
    return {"transport": m.group(1).upper(), "host": host, "port": port,
            "received": param(value, "received"), "rport": int(rport) if rport and rport.isdigit() else None,
            "branch": param(value, "branch")}


def parse_sdp(text):
    if not text or "m=" not in text:
        return None
    sdp = {"c": None, "o": "", "direction": "sendrecv", "media": [], "raw": text}
    cur = None
    for line in text.replace("\r", "").split("\n"):
        line = line.strip()
        if len(line) < 2 or line[1] != "=":
            continue
        k, v = line[0], line[2:].strip()
        if k == "o":
            sdp["o"] = v
            parts = v.split()
            if len(parts) >= 6:
                sdp["o_ip"] = parts[5]
                sdp["o_version"] = parts[2]
        elif k == "c":
            ip = v.split()[-1].split("/")[0] if v.split() else None
            if cur is None:
                sdp["c"] = ip
            else:
                cur["c"] = ip
        elif k == "m":
            parts = v.split()
            cur = {"type": parts[0] if parts else "", "port": int(parts[1].split("/")[0]) if len(parts) > 1 and parts[1].split("/")[0].isdigit() else 0,
                   "proto": parts[2] if len(parts) > 2 else "", "fmts": [], "rtpmap": {}, "fmtp": {},
                   "direction": None, "c": None, "ptime": None, "crypto": False, "rtcp_mux": False}
            for f in parts[3:]:
                if f.isdigit():
                    cur["fmts"].append(int(f))
            sdp["media"].append(cur)
        elif k == "a":
            name, _, val = v.partition(":")
            if name in ("sendrecv", "sendonly", "recvonly", "inactive"):
                if cur is None:
                    sdp["direction"] = name
                else:
                    cur["direction"] = name
            elif cur is None:
                continue
            elif name == "rtpmap":
                pt, _, enc = val.partition(" ")
                if pt.isdigit():
                    cur["rtpmap"][int(pt)] = enc.strip()
            elif name == "fmtp":
                pt, _, fv = val.partition(" ")
                if pt.isdigit():
                    cur["fmtp"][int(pt)] = fv.strip()
            elif name == "ptime":
                try:
                    cur["ptime"] = int(float(val))
                except ValueError:
                    pass
            elif name == "crypto":
                cur["crypto"] = True
            elif name == "rtcp-mux":
                cur["rtcp_mux"] = True
    for m in sdp["media"]:
        m["c"] = m["c"] or sdp["c"]
        m["direction"] = m["direction"] or sdp["direction"]
        m["codecs"] = [codec_name(m, pt) for pt in m["fmts"]]
    return sdp


def codec_name(media, pt):
    enc = media["rtpmap"].get(pt) or STATIC_PT.get(pt) or f"PT{pt}"
    return enc


def short_codec(enc):
    return enc.split("/")[0]


class SipMessage:
    __slots__ = ("idx", "ts", "src", "sport", "dst", "dport", "transport", "raw", "is_request", "method",
                 "ruri", "status", "reason", "headers", "body", "sdp", "frame", "retrans", "first_of",
                 "size", "notes", "origin")

    def __init__(self):
        self.retrans = 0          # n-th retransmission (0 = original)
        self.first_of = None      # idx of the original when this is a retransmission
        self.notes = []
        self.frame = None
        self.origin = ""

    # header access ------------------------------------------------------
    def h(self, name, default=""):
        name = name.lower()
        for k, v in self.headers:
            if k == name:
                return v
        return default

    def hall(self, name):
        name = name.lower()
        out = []
        for k, v in self.headers:
            if k == name:
                out.extend(split_commas(v) if k in ("via", "record-route", "route", "contact") else [v])
        return out

    @property
    def call_id(self):
        return self.h("call-id").strip()

    @property
    def cseq(self):
        parts = self.h("cseq").split()
        num = int(parts[0]) if parts and parts[0].isdigit() else 0
        return num, (parts[1].upper() if len(parts) > 1 else "")

    @property
    def label(self):
        if self.is_request:
            return self.method
        return f"{self.status} {self.reason}".strip()

    def to_dict(self):
        cs = self.cseq
        return {"idx": self.idx, "ts": self.ts, "src": self.src, "sport": self.sport, "dst": self.dst,
                "dport": self.dport, "transport": self.transport, "req": self.is_request,
                "method": self.method, "status": self.status, "reason": self.reason, "label": self.label,
                "cseq": f"{cs[0]} {cs[1]}", "cseq_method": cs[1], "call_id": self.call_id,
                "raw": self.raw, "has_sdp": self.sdp is not None, "sdp_summary": sdp_summary(self.sdp),
                "retrans": self.retrans, "frame": self.frame, "size": self.size, "origin": self.origin}


def split_commas(v):
    out, depth, cur, q = [], 0, "", False
    for ch in v:
        if ch == '"':
            q = not q
        if not q and ch == "<":
            depth += 1
        elif not q and ch == ">":
            depth -= 1
        if ch == "," and depth == 0 and not q:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def sdp_summary(sdp):
    if not sdp:
        return ""
    parts = []
    for m in sdp["media"]:
        codecs = ",".join(short_codec(c) for c in m["codecs"][:4])
        d = "" if m["direction"] == "sendrecv" else f" {m['direction']}"
        parts.append(f"{m['type']} {m['c']}:{m['port']} {codecs}{d}")
    return " | ".join(parts)


def parse_message(text, **meta):
    """Parse one SIP message from text. Returns SipMessage or None."""
    text = text.lstrip("\r\n")
    sep = re.search(r"\r?\n\r?\n", text)
    head, body = (text[:sep.start()], text[sep.end():]) if sep else (text, "")
    lines = head.replace("\r", "").split("\n")
    m = START_RE.match(lines[0].strip())
    if not m:
        return None
    msg = SipMessage()
    msg.is_request = m.group("method") is not None
    msg.method = m.group("method") or ""
    msg.ruri = m.group("ruri") or ""
    msg.status = int(m.group("status")) if m.group("status") else 0
    msg.reason = (m.group("reason") or "").strip()
    headers = []
    for line in lines[1:]:
        if line[:1] in (" ", "\t") and headers:  # folded header
            headers[-1] = (headers[-1][0], headers[-1][1] + " " + line.strip())
            continue
        name, colon, value = line.partition(":")
        if not colon:
            continue
        name = name.strip().lower()
        headers.append((COMPACT.get(name, name), value.strip()))
    msg.headers = headers
    msg.body = body
    if not msg.is_request:
        msg.method = msg.cseq[1]
    msg.sdp = parse_sdp(extract_sdp(msg)) if body.strip() else None
    msg.raw = text.rstrip()
    msg.size = len(text.encode("utf-8", "replace"))
    for k, v in meta.items():
        setattr(msg, k, v)
    return msg


def extract_sdp(msg):
    ctype = msg.h("content-type").lower()
    body = msg.body
    if "multipart" in ctype:
        b = param(msg.h("content-type"), "boundary")
        if b:
            for part in body.split("--" + b):
                if "application/sdp" in part.lower():
                    sep = re.search(r"\r?\n\r?\n", part)
                    return part[sep.end():] if sep else part
        return body if "m=" in body else ""
    if ctype and "sdp" not in ctype:
        return ""
    return body


def split_stream(text):
    """Split a byte-stream (TCP) decoded as text into consecutive SIP message texts using Content-Length."""
    out = []
    pos = 0
    n = len(text)
    while pos < n:
        while pos < n and text[pos] in "\r\n":
            pos += 1
        if pos >= n:
            break
        sep = re.compile(r"\r?\n\r?\n").search(text, pos)
        if not sep:
            out.append(text[pos:])
            break
        head = text[pos:sep.start()]
        cl = 0
        mm = re.search(r"^(?:content-length|l)\s*:\s*(\d+)", head, re.I | re.M)
        if mm:
            cl = int(mm.group(1))
        end = sep.end() + cl
        out.append(text[pos:end])
        pos = end
    return out
