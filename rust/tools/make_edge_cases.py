"""Write extra inputs that reach the rules the four samples do not:  py tools/make_edge_cases.py outdir"""
import random
import struct
import sys
from pathlib import Path

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)


def sip(start, src, dst, cid, cseq, extra=(), body="", to_tag="", branch="z9hG4bK1", via=None):
    head = [start, f"Via: SIP/2.0/UDP {via or src}:5060;branch={branch}", f"From: <sip:1001@{src}>;tag=a1",
            f"To: <sip:2002@{dst}>{';tag=' + to_tag if to_tag else ''}", f"Call-ID: {cid}", f"CSeq: {cseq}", *extra]
    if body:
        head.append("Content-Type: application/sdp")
    head.append(f"Content-Length: {len(body.encode())}")
    return "\r\n".join(head) + "\r\n\r\n" + body


def sdp(ip, port, pts="0 101", attrs=("rtpmap:101 telephone-event/8000",), proto="RTP/AVP", ver=1):
    return "\r\n".join(["v=0", f"o=- 5 {ver} IN IP4 {ip}", "s=-", f"c=IN IP4 {ip}", "t=0 0",
                        f"m=audio {port} {proto} {pts}", *[f"a={a}" for a in attrs]]) + "\r\n"


def ip4(src, dst, proto, payload, ident=1, frag=0):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, frag, 64, proto, 0,
                       bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    return b"\x00" * 12 + b"\x08\x00" + head + payload


def udp(src, sport, dst, dport, data):
    return ip4(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data)


def tcp(src, sport, dst, dport, seq, data, flags=0x18):
    return ip4(src, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 8192, 0, 0) + data)


def pcap(name, frames):
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for t, f in frames:
        data += struct.pack("<IIII", int(t), int(round((t % 1) * 1e6)), len(f), len(f)) + f
    (out / name).write_bytes(data)


def pcapng(name, frames):
    def block(kind, body):
        body += b"\x00" * (-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 65535))
    for t, f in frames:
        us = int(round(t * 1e6))
        data += block(6, struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(f), len(f)) + f)
    (out / name).write_bytes(data)


A, B, PUB, C = "10.1.1.1", "10.2.2.2", "203.0.113.9", "10.3.3.3"
T0 = 1_780_000_000.0
random.seed(7)

# registration failures, unanswered keepalives, retransmissions, NAT, routing oddities
msgs = []
t = T0


def send(src, dst, text, gap=0.2):
    global t
    t += gap
    msgs.append((t, udp(src, 5060, dst, 5060, text.encode())))


for n in range(2):
    send(A, B, sip("REGISTER sip:10.2.2.2 SIP/2.0", A, B, "reg1", f"{n + 1} REGISTER",
                   ["Authorization: Digest x"] if n else [], branch=f"z9hG4bKr{n}"))
    send(B, A, sip("SIP/2.0 401 Unauthorized", A, B, "reg1", f"{n + 1} REGISTER", branch=f"z9hG4bKr{n}", to_tag="r"))
send(A, B, sip("REGISTER sip:10.2.2.2 SIP/2.0", A, B, "reg2", "1 REGISTER"))
send(B, A, sip("SIP/2.0 403 Forbidden", A, B, "reg2", "1 REGISTER", to_tag="r"))
send(A, B, sip("REGISTER sip:10.2.2.2 SIP/2.0", A, B, "reg3", "1 REGISTER"))
send(B, A, sip("SIP/2.0 200 OK", A, B, "reg3", "1 REGISTER", ["Contact: <sip:1001@10.1.1.1>;expires=120"], to_tag="r"))
send(A, C, sip("REGISTER sip:10.3.3.3 SIP/2.0", A, C, "reg4", "1 REGISTER"))
for cid in ("opt1", "opt2", "opt3"):
    send(A, B, sip("OPTIONS sip:10.2.2.2 SIP/2.0", A, B, cid, "101 OPTIONS"))
    send(A, B, sip("OPTIONS sip:10.2.2.2 SIP/2.0", A, B, cid, "101 OPTIONS"), 0.5)
send(A, C, sip("OPTIONS sip:10.3.3.3 SIP/2.0", A, C, "opt4", "1 OPTIONS"))
send(C, A, sip("SIP/2.0 503 Service Unavailable", A, C, "opt4", "1 OPTIONS", to_tag="o"))
# public source with private Via / Contact / SDP; low Max-Forwards; 100rel; re-INVITE rejected; SRTP mismatch
send(PUB, B, sip("INVITE sip:2002@10.2.2.2 SIP/2.0", PUB, B, "nat1", "1 INVITE", ["Max-Forwards: 2", "Contact: <sip:x@192.168.1.5>",
                 "Session-Expires: 90", "User-Agent: Phone/1"], sdp("192.168.1.5", 20000), via="192.168.1.5"))
send(B, PUB, sip("SIP/2.0 183 Session Progress", PUB, B, "nat1", "1 INVITE", ["Require: 100rel", "RSeq: 1"], to_tag="t"), 6)
send(B, PUB, sip("SIP/2.0 200 OK", PUB, B, "nat1", "1 INVITE", ["Server: GW/2"],
                 sdp(B, 30000, "8", (), "RTP/SAVP", 1) + "a=ptime:30\r\n", to_tag="t"))
send(PUB, B, sip("ACK sip:2002@10.2.2.2 SIP/2.0", PUB, B, "nat1", "1 ACK", to_tag="t", branch="z9hG4bKa"))
send(PUB, B, sip("INVITE sip:2002@10.2.2.2 SIP/2.0", PUB, B, "nat1", "2 INVITE",
                 body=sdp("0.0.0.0", 20000, "0", ("sendonly",)), to_tag="t", branch="z9hG4bK2"), 2)
send(B, PUB, sip("SIP/2.0 488 Not Acceptable Here", PUB, B, "nat1", "2 INVITE", ['Reason: Q.850;cause=88', 'Warning: 304 x "no codec"'],
                 to_tag="t", branch="z9hG4bK2"))
send(B, PUB, sip("NOTIFY sip:1001@192.168.1.5 SIP/2.0", B, PUB, "nat1", "3 NOTIFY", ["Content-Type: message/sipfrag"], to_tag="t", branch="z9hG4bK3"))
send(PUB, B, sip("BYE sip:2002@10.2.2.2 SIP/2.0", PUB, B, "nat1", "4 BYE", to_tag="t", branch="z9hG4bK4"), 80)
# unanswered INVITE, cancelled call, auth loop, 503 with Retry-After, redirect, call with no ACK
for n in range(3):
    send(A, C, sip("INVITE sip:9999@10.3.3.3 SIP/2.0", A, C, "dead", "1 INVITE", body=sdp(A, 21000)), 1)
for cid, code, extra in (("f503", "503 Service Unavailable", ["Retry-After: 30"]), ("f302", "302 Moved Temporarily", ["Contact: <sip:5@10.9.9.9>"]),
                         ("f420", "420 Bad Extension", ["Unsupported: foo"]), ("f422", "422 Session Interval Too Small", ["Min-SE: 1800"]),
                         ("f699", "699 Odd", [])):
    send(A, B, sip("INVITE sip:2002@10.2.2.2 SIP/2.0", A, B, cid, "1 INVITE", ["Session-ID: abc123"], sdp(A, 22000)))
    send(B, A, sip(f"SIP/2.0 {code}", A, B, cid, "1 INVITE", extra, to_tag="t"))
send(A, B, sip("INVITE sip:2002@10.2.2.2 SIP/2.0", A, B, "canc", "1 INVITE", body=sdp(A, 23000)))
send(B, A, sip("SIP/2.0 180 Ringing", A, B, "canc", "1 INVITE", to_tag="t"))
send(A, B, sip("CANCEL sip:2002@10.2.2.2 SIP/2.0", A, B, "canc", "1 CANCEL"))
send(B, A, sip("SIP/2.0 487 Request Terminated", A, B, "canc", "1 INVITE", to_tag="t"))
for n in (1, 2):
    send(A, B, sip("INVITE sip:2002@10.2.2.2 SIP/2.0", A, B, "auth", f"{n} INVITE", body=sdp(A, 24000), branch=f"z9hG4bKx{n}"))
    send(B, A, sip("SIP/2.0 407 Proxy Authentication Required", A, B, "auth", f"{n} INVITE", to_tag="t", branch=f"z9hG4bKx{n}"))
send(A, B, sip("INVITE sip:2002@10.2.2.2 SIP/2.0", A, B, "noack", "1 INVITE", body=sdp(A, 25000)))
for n in range(3):
    send(C, A, sip("SIP/2.0 200 OK", A, B, "noack", "1 INVITE", body=sdp(B, 26000, "18", ()), to_tag="t"), 1)
send(A, B, sip("MESSAGE sip:2002@10.2.2.2 SIP/2.0", A, B, "msg", "1 MESSAGE"), 40)
pcap("signalling.pcap", msgs)

# audio: lossy, jittery, silent, DTMF, RTCP, odd payload type, wrap-around, oversized UDP, TCP segments, fragments
frames = []
big = ["X-Pad: " + "p" * 1400]
frames.append((T0, udp(A, 5060, B, 5060, sip("INVITE sip:2002@10.2.2.2 SIP/2.0", A, B, "au", "1 INVITE", big, sdp(A, 16000)).encode())))
frames.append((T0 + 0.1, udp(B, 5060, A, 5060, sip("SIP/2.0 200 OK", A, B, "au", "1 INVITE", [], sdp(B, 18000), to_tag="t").encode())))
frames.append((T0 + 0.2, udp(A, 5060, B, 5060, sip("ACK sip:2002@10.2.2.2 SIP/2.0", A, B, "au", "1 ACK", to_tag="t", branch="z9hG4bKa").encode())))


def rtp(src, sport, dst, dport, ssrc, count, start, loss=0.0, jitter=0.0, silent=False, pt=0, seq0=65400):
    for i in range(count):
        if random.random() < loss:
            continue
        payload = bytes([0xFF] * 160) if silent else bytes(random.randrange(256) for _ in range(160))
        hdr = struct.pack("!BBHII", 0x80, pt, (seq0 + i) & 0xFFFF, i * 160, ssrc)
        frames.append((T0 + start + i * 0.02 + random.random() * jitter, udp(src, sport, dst, dport, hdr + payload)))


rtp(A, 16000, B, 18000, 0x11, 600, 0.3, loss=0.08, jitter=0.15)
rtp(B, 18000, A, 16000, 0x22, 400, 0.3, silent=True)
rtp(C, 40000, B, 18000, 0x33, 100, 1.0, pt=96)
for i, (ev, rts) in enumerate(((1, 500), (2, 900), (11, 1300), (20, 1700))):
    hdr = struct.pack("!BBHII", 0x80, 101, 700 + i, rts, 0x11)
    frames.append((T0 + 5 + i * 0.1, udp(A, 16000, B, 18000, hdr + struct.pack("!BBH", ev, 0x80, 800))))
rr = struct.pack("!BBHI", 0x81, 201, 7, 0x22) + struct.pack("!IBBHIIII", 0x11, 40, 0, 12, 100, 55, 0, 0)
frames.append((T0 + 9, udp(B, 18001, A, 16001, rr)))
frames.append((T0 + 30, udp(A, 5060, B, 5060, sip("BYE sip:2002@10.2.2.2 SIP/2.0", A, B, "au", "2 BYE", to_tag="t", branch="z9hG4bKb").encode())))
text = sip("MESSAGE sip:2002@10.2.2.2 SIP/2.0", A, B, "tcp", "1 MESSAGE", body="") + \
    sip("OPTIONS sip:10.2.2.2 SIP/2.0", A, B, "tcp2", "1 OPTIONS")
raw = text.encode()
frames.append((T0 + 31, tcp(A, 40001, B, 5060, 999, b"", 0x02)))
for off in (0, 90, 90, 200):
    end = {0: 90, 90: 200, 200: len(raw)}[off]
    frames.append((T0 + 31 + off / 1000, tcp(A, 40001, B, 5060, 1000 + off, raw[off:end])))
frames.append((T0 + 32, tcp(A, 40002, B, 5061, 1, b"\x16\x03\x03\x00\x01x")))
frag = udp(A, 5060, B, 5060, sip("OPTIONS sip:10.2.2.2 SIP/2.0", A, B, "frag", "1 OPTIONS", big).encode())[34:]
frames.append((T0 + 33, ip4(A, B, 17, frag[:800], 9, 0x2000)))
frames.append((T0 + 33.001, ip4(A, B, 17, frag[800:], 9, 800 // 8)))
frames.sort(key=lambda x: x[0])
pcapng("audio.pcapng", frames)

# plain text logs in the other shapes: arrows, "from/to", Received/Sent, no context at all
(out / "mixed.log").write_text("\n".join([
    "2026/03/01 10:00:00.100 10.1.1.1:5060 -> 10.2.2.2:5060",
    sip("INVITE sip:2002@10.2.2.2 SIP/2.0", A, B, "txt", "1 INVITE", body=sdp(A, 27000)).replace("\r\n", "\n"),
    "Mar  1 10:00:01: message received from 10.2.2.2:5060",
    sip("SIP/2.0 180 Ringing", A, B, "txt", "1 INVITE", to_tag="t").replace("\r\n", "\n"),
    "Sent:",
    sip("SIP/2.0 486 Busy Here", A, B, "txt", "1 INVITE", ["Reason: Q.850;cause=34"], to_tag="t").replace("\r\n", "\n"),
    "",
    sip("BYE sip:2002@10.2.2.2 SIP/2.0", A, B, "lone", "9 BYE").replace("\r\n", "\n"),
]), encoding="utf-8")
(out / "utf16.txt").write_text(sip("REFER sip:2002@10.2.2.2 SIP/2.0", A, B, "u", "1 REFER"), encoding="utf-16")
(out / "empty.txt").write_text("nothing to see here\n", encoding="utf-8")
