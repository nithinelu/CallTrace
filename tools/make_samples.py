"""Generate sample captures/logs covering typical SIP problems (for testing and demo).

    py tools\\make_samples.py      -> samples\\demo_issues.pcap, samples\\cube_debug_ccsip.txt, samples\\cucm_sdl_trace.txt

Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
"""
import functools
import math
import random
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
random.seed(7)

CUCM, PHONE, PHONE2 = "10.10.1.10", "10.10.2.50", "10.10.2.51"
CUBE_IN, CUBE_OUT, ITSP, DEAD = "10.10.1.1", "198.51.100.10", "203.0.113.5", "203.0.113.99"
NAT_PUB, NAT_PRIV = "192.0.2.77", "192.168.1.20"
T0 = 1793700000.0  # 2026-11-03 ~ 09:20 local

frames = []


def ip_udp(src, sport, dst, dport, payload):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0xB8, 20 + len(udp), random.randint(0, 65535), 0, 64, 17, 0,
                     bytes(int(x) for x in src.split(".")), bytes(int(x) for x in dst.split(".")))
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    return eth + ip + udp


def send(ts, src, dst, text, sport=5060, dport=5060):
    text = text.strip("\n").replace("\n", "\r\n")
    head, _, body = text.partition("\r\n\r\n")
    body = body + "\r\n" if body else ""
    msg = head.replace("Content-Length: X", f"Content-Length: {len(body.encode())}") + "\r\n\r\n" + body
    frames.append((ts, ip_udp(src, sport, dst, dport, msg.encode())))


def sdp(ip, port, codecs=((0, "PCMU/8000"),), dtmf=True, direction="sendrecv", sess=1001, ver=1):
    pts = " ".join(str(p) for p, _ in codecs) + (" 101" if dtmf else "")
    lines = ["v=0", f"o=- {sess} {ver} IN IP4 {ip}", "s=SIP Call", f"c=IN IP4 {ip}", "t=0 0",
             f"m=audio {port} RTP/AVP {pts}"]
    lines += [f"a=rtpmap:{p} {n}" for p, n in codecs]
    if dtmf:
        lines += ["a=rtpmap:101 telephone-event/8000", "a=fmtp:101 0-16"]
    lines += ["a=ptime:20", f"a={direction}"]
    return "\n".join(lines)


def hdr(method_or_status, a, b, cid, cseq, ftag, ttag=None, branch="z9hG4bK1", ruri=None, from_user="1001",
        to_user="96871234567", extra="", body="", ua="Cisco-CUCM14.0", is_resp=False, via_host=None, contact_host=None):
    via_host = via_host or (b if is_resp else a)
    first = f"SIP/2.0 {method_or_status}" if is_resp else f"{method_or_status} {ruri or f'sip:{to_user}@{b}:5060'} SIP/2.0"
    meth = cseq.split()[1]
    lines = [first, f"Via: SIP/2.0/UDP {via_host}:5060;branch={branch}",
             f"From: <sip:{from_user}@{CUCM if not is_resp else a}>;tag={ftag}",
             f"To: <sip:{to_user}@{b if not is_resp else a}>" + (f";tag={ttag}" if ttag else ""),
             f"Call-ID: {cid}", f"CSeq: {cseq}", "Max-Forwards: 70" if not is_resp else "",
             f"Contact: <sip:{from_user}@{contact_host or (b if is_resp else a)}:5060>" if meth in ("INVITE",) else "",
             ("Server: " if is_resp else "User-Agent: ") + ua]
    lines = [l for l in lines if l]
    if extra:
        lines += extra.strip("\n").split("\n")
    if body:
        lines += ["Content-Type: application/sdp", "Content-Length: X", "", body]
    else:
        lines += ["Content-Length: 0"]
    return "\n".join(lines)


def hdrn(num, *args, **kw):
    return hdr(*args, to_user=num, **kw)


def call_flow(t, a, b, cid, ring=1.0, answer=2.5, talk=20.0, a_media=None, b_media=None, codecs=((0, "PCMU/8000"),),
              hangup="a", ua_a="Cisco-CUCM14.0", ua_b="Cisco-SIPGateway/IOS-17.9.4a", a_sdp_ip=None, via_a=None,
              contact_a=None, extra_200="", bye_reason="", skip_ack=False, ok_retrans=0, num="96871234567"):
    """Basic INVITE/100/180/200/ACK/BYE/200. Returns (answer_ts, end_ts)."""
    H = functools.partial(hdr, to_user=num)
    ft, tt = cid[:6] + "a", cid[:6] + "b"
    br = "z9hG4bK" + cid[:8]
    a_ip = a_sdp_ip or (a_media[0] if a_media else a)
    send(t, a, b, H("INVITE", a, b, cid, "101 INVITE", ft, branch=br, ua=ua_a, via_host=via_a, contact_host=contact_a,
                      extra="Session-Expires: 1800\nSupported: timer,replaces", body=sdp(a_ip, a_media[1], codecs)))
    send(t + 0.02, b, a, H("100 Trying", b, a, cid, "101 INVITE", ft, branch=br, is_resp=True, ua=ua_b, via_host=via_a))
    send(t + ring, b, a, H("180 Ringing", b, a, cid, "101 INVITE", ft, tt, branch=br, is_resp=True, ua=ua_b, via_host=via_a))
    ok = H("200 OK", b, a, cid, "101 INVITE", ft, tt, branch=br, is_resp=True, ua=ua_b, extra=extra_200, via_host=via_a,
             body=sdp(b_media[0], b_media[1], codecs, sess=2002))
    ans = t + answer
    send(ans, b, a, ok)
    for i in range(ok_retrans):
        send(ans + 0.5 * (2 ** i) if i < 3 else ans + 4 * (i - 1), b, a, ok)
    if not skip_ack:
        send(ans + 0.03, a, b, H("ACK", a, b, cid, "101 ACK", ft, tt, branch=br + "ack", ua=ua_a, via_host=via_a))
    end = ans + talk
    rs = f"Reason: Q.850;cause={bye_reason}" if bye_reason else ""
    if hangup == "a":
        send(end, a, b, H("BYE", a, b, cid, "102 BYE", ft, tt, branch=br + "bye", ua=ua_a, extra=rs, via_host=via_a))
        send(end + 0.02, b, a, H("200 OK", b, a, cid, "102 BYE", ft, tt, branch=br + "bye", is_resp=True, ua=ua_b, via_host=via_a))
    else:
        send(end, b, a, H("BYE", b, a, cid, "1 BYE", tt, ft, branch=br + "bye2", ua=ua_b, extra=rs,
                            from_user=num, to_user="1001"))
        send(end + 0.02, a, b, H("200 OK", a, b, cid, "1 BYE", tt, ft, branch=br + "bye2", is_resp=True, ua=ua_a,
                                   from_user=num, to_user="1001"))
    return ans, end


def lin2ulaw(s):
    BIAS, CLIP = 0x84, 32635
    sign = 0x80 if s < 0 else 0
    s = min(abs(s), CLIP) + BIAS
    exp = 7
    mask = 0x4000
    while exp > 0 and not s & mask:
        exp -= 1
        mask >>= 1
    man = (s >> (exp + 3)) & 0x0F
    return ~(sign | (exp << 4) | man) & 0xFF


def rtp(src, sport, dst, dport, t0, dur, ssrc, pt=0, loss=0.0, jitter=0.0, silent=False, freq=440, dtmf_at=(), burst=None):
    seq = random.randint(0, 60000)
    ts = random.randint(0, 2 ** 31)
    n = int(dur / 0.02)
    phase = 0
    dtmf, ev_ts = {}, {}
    for at, digit in dtmf_at:
        i0 = int(at / 0.02)
        ev_ts[digit] = ts + i0 * 160
        for k in range(5):
            dtmf[i0 + k] = (digit, k)
    for i in range(n):
        t = t0 + i * 0.02
        if silent:
            payload = bytes([0xFF]) * 160
        else:
            amp = 6000 * (0.5 + 0.5 * math.sin(i / 25.0))  # speech-like envelope
            payload = bytes(lin2ulaw(int(amp * math.sin(2 * math.pi * freq * (phase + k) / 8000))) for k in range(160))
        phase += 160
        drop = random.random() < loss or (burst and burst[0] <= i < burst[1])
        ev = dtmf.get(i)
        if ev:  # RFC 4733 event packet replaces the voice packet (last 3 carry the end bit)
            digit, k = ev
            pl = struct.pack("!BBH", digit, (0x80 if k >= 2 else 0) | 10, 160 * (k + 1))
            h = struct.pack("!BBHII", 0x80, 101 | (0x80 if k == 0 else 0), seq & 0xFFFF, ev_ts[digit] & 0xFFFFFFFF, ssrc)
            frames.append((t + 0.001, ip_udp(src, sport, dst, dport, h + pl)))
        elif not drop:
            j = abs(random.gauss(0, jitter)) / 1000.0 if jitter else random.uniform(0, 0.0015)
            hdr_ = struct.pack("!BBHII", 0x80, pt | (0x80 if i == 0 else 0), seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc)
            frames.append((t + j, ip_udp(src, sport, dst, dport, hdr_ + payload)))
        seq += 1
        ts += 160


def rtcp_rr(src, sport, dst, dport, t, ssrc_from, ssrc_about, frac):
    blk = struct.pack("!IBBHIIII", ssrc_about, int(frac * 256 / 100), 0, 120, 1000, 80, 0, 0)
    pkt = struct.pack("!BBHI", 0x81, 201, 7, ssrc_from) + blk
    frames.append((t, ip_udp(src, sport, dst, dport, pkt)))


def build_pcap():
    t = T0
    # 1) good call CUCM -> CUBE (inside) + outside leg CUBE -> ITSP, with DTMF
    ans, end = call_flow(t, CUCM, CUBE_IN, "a1b2c3d4-good-in@10.10.1.10", a_media=(PHONE, 24580), b_media=(CUBE_IN, 8000))
    rtp(PHONE, 24580, CUBE_IN, 8000, ans + 0.1, end - ans - 0.1, 0x1111, dtmf_at=((5, 1), (6, 2), (7, 3)))
    rtp(CUBE_IN, 8000, PHONE, 24580, ans + 0.1, end - ans - 0.1, 0x2222, freq=600)
    ans2, end2 = call_flow(t + 0.05, CUBE_OUT, ITSP, "f00d1234-good-out@198.51.100.10", a_media=(CUBE_OUT, 8002),
                           b_media=(ITSP, 30000), ua_a="Cisco-SIPGateway/IOS-17.9.4a", ua_b="ITSP-SBC/5.1")
    rtp(CUBE_OUT, 8002, ITSP, 30000, ans2 + 0.1, end2 - ans2 - 0.1, 0x3333)
    rtp(ITSP, 30000, CUBE_OUT, 8002, ans2 + 0.1, end2 - ans2 - 0.1, 0x4444, freq=600)

    # 2) one-way audio: no RTP from CUBE back to the phone
    t += 30
    ans, end = call_flow(t, CUCM, CUBE_IN, "bb22-oneway@10.10.1.10", num="96824111001", a_media=(PHONE2, 24600), b_media=(CUBE_IN, 8010),
                         ua_b="Cisco-SIPGateway/IOS-17.9.4a")
    rtp(PHONE2, 24600, CUBE_IN, 8010, ans + 0.1, end - ans - 0.1, 0x5555)

    # 3) 488 codec mismatch from ITSP (offer G.729 only)
    t += 25
    cid = "cc33-488@198.51.100.10"
    send(t, CUBE_OUT, ITSP, hdrn("96824222001", "INVITE", CUBE_OUT, ITSP, cid, "101 INVITE", "c3a", branch="z9hG4bKc3", ua="Cisco-SIPGateway/IOS-17.9.4a",
                                body=sdp(CUBE_OUT, 8020, ((18, "G729/8000"),))))
    send(t + 0.03, ITSP, CUBE_OUT, hdrn("96824222001", "100 Trying", ITSP, CUBE_OUT, cid, "101 INVITE", "c3a", branch="z9hG4bKc3", is_resp=True, ua="ITSP-SBC/5.1"))
    send(t + 0.08, ITSP, CUBE_OUT, hdrn("96824222001", "488 Not Acceptable Here", ITSP, CUBE_OUT, cid, "101 INVITE", "c3a", "c3b", branch="z9hG4bKc3",
                                       is_resp=True, ua="ITSP-SBC/5.1", extra='Reason: Q.850;cause=65;text="bearer capability not implemented"\nWarning: 305 sbc "Incompatible media format"'))
    send(t + 0.09, CUBE_OUT, ITSP, hdrn("96824222001", "ACK", CUBE_OUT, ITSP, cid, "101 ACK", "c3a", "c3b", branch="z9hG4bKc3", ua="Cisco-SIPGateway/IOS-17.9.4a"))

    # 4) missing ACK: 200 OK retransmitted, callee hangs up at ~32 s (cause 102)
    t += 5
    ans, end = call_flow(t, CUCM, CUBE_IN, "dd44-noack@10.10.1.10", num="96824111002", a_media=(PHONE, 24610), b_media=(CUBE_IN, 8030),
                         skip_ack=True, ok_retrans=7, talk=32.2, hangup="b", bye_reason="102", ua_b="Cisco-SIPGateway/IOS-17.9.4a",
                         contact_a=NAT_PRIV)
    rtp(PHONE, 24610, CUBE_IN, 8030, ans + 0.1, end - ans - 0.1, 0x6666)
    rtp(CUBE_IN, 8030, PHONE, 24610, ans + 0.1, end - ans - 0.1, 0x7777, freq=600)

    # 5) INVITE timeout to a dead peer
    t += 3
    cid = "ee55-timeout@198.51.100.10"
    inv = hdrn("96824222002", "INVITE", CUBE_OUT, DEAD, cid, "101 INVITE", "e5a", branch="z9hG4bKe5", ua="Cisco-SIPGateway/IOS-17.9.4a",
              body=sdp(CUBE_OUT, 8040))
    for k, d in enumerate((0, 0.5, 1.5, 3.5, 7.5, 15.5, 31.5)):
        send(t + d, CUBE_OUT, DEAD, inv)

    # 6) NAT'd remote phone: private SDP/Via from a public address, RTP only towards the private (unreachable) address
    t += 4
    ans, end = call_flow(t, NAT_PUB, CUBE_OUT, "ff66-nat@192.168.1.20", num="96824111003", a_media=(NAT_PRIV, 16400), b_media=(CUBE_OUT, 8050),
                         ua_a="Yealink SIP-T54W 96.86", ua_b="Cisco-SIPGateway/IOS-17.9.4a", via_a=NAT_PRIV, contact_a=NAT_PRIV, talk=15)
    rtp(NAT_PUB, 31000, CUBE_OUT, 8050, ans + 0.1, end - ans - 0.1, 0x8888)          # arrives from the NAT public port
    rtp(CUBE_OUT, 8050, NAT_PRIV, 16400, ans + 0.1, end - ans - 0.1, 0x9999, freq=600)  # sent to the private address

    # 7) poor quality: 6% loss + high jitter + a 600 ms burst gap; RTCP from far end reporting loss
    t += 20
    ans, end = call_flow(t, CUCM, CUBE_IN, "a777-quality@10.10.1.10", num="96824111004", a_media=(PHONE2, 24620), b_media=(CUBE_IN, 8060),
                         ua_b="Cisco-SIPGateway/IOS-17.9.4a", talk=25)
    rtp(PHONE2, 24620, CUBE_IN, 8060, ans + 0.1, end - ans - 0.1, 0xAAAA, loss=0.06, jitter=35, burst=(400, 430))
    rtp(CUBE_IN, 8060, PHONE2, 24620, ans + 0.1, end - ans - 0.1, 0xBBBB, freq=600, loss=0.004)
    for k in range(4):
        rtcp_rr(PHONE2, 24621, CUBE_IN, 8061, ans + 5 + 5 * k, 0xAAAA, 0xBBBB, 8.0)

    # 8) silent stream: RTP flows but the phone's mic is muted
    t += 5
    ans, end = call_flow(t, CUCM, CUBE_IN, "b888-silent@10.10.1.10", num="96824111005", a_media=(PHONE, 24630), b_media=(CUBE_IN, 8070),
                         ua_b="Cisco-SIPGateway/IOS-17.9.4a", talk=12)
    rtp(PHONE, 24630, CUBE_IN, 8070, ans + 0.1, end - ans - 0.1, 0xCCCC, silent=True)
    rtp(CUBE_IN, 8070, PHONE, 24630, ans + 0.1, end - ans - 0.1, 0xDDDD, freq=600)

    # 9) OPTIONS keepalive to dead peer, 10) REGISTER auth failure, 11) 503 from ITSP with cause 34
    t2 = T0 + 2
    for k in range(3):
        cid = f"opt{k}-keepalive@198.51.100.10"
        req = hdr("OPTIONS", CUBE_OUT, DEAD, cid, "101 OPTIONS", f"o{k}", branch=f"z9hG4bKo{k}", ruri=f"sip:{DEAD}:5060",
                  ua="Cisco-SIPGateway/IOS-17.9.4a")
        for d in (0, 0.5, 1.5):
            send(t2 + 30 * k + d, CUBE_OUT, DEAD, req)
    t3 = T0 + 50
    cid = "reg99-auth@198.51.100.10"
    reg = hdr("REGISTER", CUBE_OUT, ITSP, cid, "1 REGISTER", "r1", branch="z9hG4bKr1", ruri=f"sip:{ITSP}", to_user="96824000000",
              from_user="96824000000", ua="Cisco-SIPGateway/IOS-17.9.4a", extra="Expires: 3600")
    send(t3, CUBE_OUT, ITSP, reg)
    send(t3 + 0.05, ITSP, CUBE_OUT, hdr("401 Unauthorized", ITSP, CUBE_OUT, cid, "1 REGISTER", "r1", "r9", branch="z9hG4bKr1", is_resp=True,
                                        to_user="96824000000", ua="ITSP-SBC/5.1", extra='WWW-Authenticate: Digest realm="itsp.example",nonce="abc"'))
    send(t3 + 0.1, CUBE_OUT, ITSP, reg.replace("1 REGISTER", "2 REGISTER").replace("z9hG4bKr1", "z9hG4bKr2")
         .replace("Expires: 3600", 'Expires: 3600\r\nAuthorization: Digest username="96824000000",realm="itsp.example",nonce="abc",response="00"'))
    send(t3 + 0.15, ITSP, CUBE_OUT, hdr("401 Unauthorized", ITSP, CUBE_OUT, cid, "2 REGISTER", "r1", "r9", branch="z9hG4bKr2", is_resp=True,
                                        to_user="96824000000", ua="ITSP-SBC/5.1", extra='WWW-Authenticate: Digest realm="itsp.example",nonce="def"'))
    t4 = T0 + 140
    cid = "c503-busy@198.51.100.10"
    send(t4, CUBE_OUT, ITSP, hdrn("96824222003", "INVITE", CUBE_OUT, ITSP, cid, "101 INVITE", "s5a", branch="z9hG4bKs5", ua="Cisco-SIPGateway/IOS-17.9.4a",
                                 body=sdp(CUBE_OUT, 8090)))
    send(t4 + 0.04, ITSP, CUBE_OUT, hdrn("96824222003", "100 Trying", ITSP, CUBE_OUT, cid, "101 INVITE", "s5a", branch="z9hG4bKs5", is_resp=True, ua="ITSP-SBC/5.1"))
    send(t4 + 0.4, ITSP, CUBE_OUT, hdrn("96824222003", "503 Service Unavailable", ITSP, CUBE_OUT, cid, "101 INVITE", "s5a", "s5b", branch="z9hG4bKs5", is_resp=True,
                                       ua="ITSP-SBC/5.1", extra="Retry-After: 60\nReason: Q.850;cause=34"))
    send(t4 + 0.41, CUBE_OUT, ITSP, hdrn("96824222003", "ACK", CUBE_OUT, ITSP, cid, "101 ACK", "s5a", "s5b", branch="z9hG4bKs5", ua="Cisco-SIPGateway/IOS-17.9.4a"))

    frames.sort(key=lambda f: f[0])
    OUT.mkdir(exist_ok=True)
    with open(OUT / "demo_issues.pcap", "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, fr in frames:
            sec = int(ts)
            f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(fr), len(fr)))
            f.write(fr)
    print("wrote", OUT / "demo_issues.pcap", len(frames), "frames")


CUBE_LOG = """\
Nov  3 09:41:10.112: //-1/xxxxxxxxxxxx/SIP/Msg/ccsipDisplayMsg:
Received:
INVITE sip:96824555123@10.10.1.1:5060 SIP/2.0
Via: SIP/2.0/TCP 10.10.1.10:5060;branch=z9hG4bK3a1
From: "Reception" <sip:1001@10.10.1.10>;tag=111~aaa
To: <sip:96824555123@10.10.1.1>
Call-ID: 9f8e7d00-cube-log-1@10.10.1.10
CSeq: 101 INVITE
Contact: <sip:1001@10.10.1.10:5060;transport=tcp>
Max-Forwards: 69
User-Agent: Cisco-CUCM14.0
Session-ID: 7a1b0000000000000000000000000001;remote=00000000000000000000000000000000
Content-Type: application/sdp
Content-Length: 210

v=0
o=CiscoSystemsCCM-SIP 2000 1 IN IP4 10.10.1.10
s=SIP Call
c=IN IP4 10.10.2.50
t=0 0
m=audio 24700 RTP/AVP 0 8 101
a=rtpmap:0 PCMU/8000
a=rtpmap:8 PCMA/8000
a=rtpmap:101 telephone-event/8000
a=ptime:20

Nov  3 09:41:10.118: //-1/xxxxxxxxxxxx/SIP/Msg/ccsipDisplayMsg:
Sent:
SIP/2.0 100 Trying
Via: SIP/2.0/TCP 10.10.1.10:5060;branch=z9hG4bK3a1
From: "Reception" <sip:1001@10.10.1.10>;tag=111~aaa
To: <sip:96824555123@10.10.1.1>
Call-ID: 9f8e7d00-cube-log-1@10.10.1.10
CSeq: 101 INVITE
Server: Cisco-SIPGateway/IOS-17.9.4a
Content-Length: 0

Nov  3 09:41:10.140: //-1/xxxxxxxxxxxx/SIP/Msg/ccsipDisplayMsg:
Sent:
INVITE sip:96824555123@203.0.113.5:5060 SIP/2.0
Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK77b
From: <sip:24123456@198.51.100.10>;tag=CUBE1
To: <sip:96824555123@203.0.113.5>
Call-ID: 55AA-cube-log-2@198.51.100.10
CSeq: 101 INVITE
Contact: <sip:24123456@198.51.100.10:5060>
Max-Forwards: 69
User-Agent: Cisco-SIPGateway/IOS-17.9.4a
Session-ID: 7a1b0000000000000000000000000001;remote=00000000000000000000000000000000
Content-Type: application/sdp
Content-Length: 180

v=0
o=CiscoSystemsSIP-GW-UserAgent 1 1 IN IP4 198.51.100.10
s=SIP Call
c=IN IP4 198.51.100.10
t=0 0
m=audio 8100 RTP/AVP 0 101
a=rtpmap:0 PCMU/8000
a=rtpmap:101 telephone-event/8000

Nov  3 09:41:10.210: //-1/xxxxxxxxxxxx/SIP/Msg/ccsipDisplayMsg:
Received:
SIP/2.0 100 Trying
Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK77b
From: <sip:24123456@198.51.100.10>;tag=CUBE1
To: <sip:96824555123@203.0.113.5>
Call-ID: 55AA-cube-log-2@198.51.100.10
CSeq: 101 INVITE
Content-Length: 0

Nov  3 09:41:10.560: //-1/xxxxxxxxxxxx/SIP/Msg/ccsipDisplayMsg:
Received:
SIP/2.0 404 Not Found
Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK77b
From: <sip:24123456@198.51.100.10>;tag=CUBE1
To: <sip:96824555123@203.0.113.5>;tag=itsp-9
Call-ID: 55AA-cube-log-2@198.51.100.10
CSeq: 101 INVITE
Reason: Q.850;cause=1
Server: ITSP-SBC/5.1
Content-Length: 0

Nov  3 09:41:10.562: //-1/xxxxxxxxxxxx/SIP/Msg/ccsipDisplayMsg:
Sent:
ACK sip:96824555123@203.0.113.5:5060 SIP/2.0
Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK77b
From: <sip:24123456@198.51.100.10>;tag=CUBE1
To: <sip:96824555123@203.0.113.5>;tag=itsp-9
Call-ID: 55AA-cube-log-2@198.51.100.10
CSeq: 101 ACK
Content-Length: 0

Nov  3 09:41:10.570: //-1/xxxxxxxxxxxx/SIP/Msg/ccsipDisplayMsg:
Sent:
SIP/2.0 404 Not Found
Via: SIP/2.0/TCP 10.10.1.10:5060;branch=z9hG4bK3a1
From: "Reception" <sip:1001@10.10.1.10>;tag=111~aaa
To: <sip:96824555123@10.10.1.1>;tag=cube-55
Call-ID: 9f8e7d00-cube-log-1@10.10.1.10
CSeq: 101 INVITE
Reason: Q.850;cause=1
Server: Cisco-SIPGateway/IOS-17.9.4a
Content-Length: 0

Nov  3 09:41:10.590: //-1/xxxxxxxxxxxx/SIP/Msg/ccsipDisplayMsg:
Received:
ACK sip:96824555123@10.10.1.1:5060 SIP/2.0
Via: SIP/2.0/TCP 10.10.1.10:5060;branch=z9hG4bK3a1
From: "Reception" <sip:1001@10.10.1.10>;tag=111~aaa
To: <sip:96824555123@10.10.1.1>;tag=cube-55
Call-ID: 9f8e7d00-cube-log-1@10.10.1.10
CSeq: 101 ACK
Content-Length: 0
"""

CUCM_SDL = """\
00123456.001 |09:50:01.100 |AppInfo  |SIPTcp - wait_SdlReadRsp: Incoming SIP TCP message from 10.10.1.1 on port 5060 index 12 with 1012 bytes:
[45001,NET]
INVITE sip:2005@10.10.1.10:5060 SIP/2.0
Via: SIP/2.0/TCP 10.10.1.1:5060;branch=z9hG4bK1F2
From: <sip:96899887766@10.10.1.1>;tag=ABC1
To: <sip:2005@10.10.1.10>
Call-ID: 1234ABCD-sdl@10.10.1.1
CSeq: 101 INVITE
Contact: <sip:96899887766@10.10.1.1:5060;transport=tcp>
User-Agent: Cisco-SIPGateway/IOS-17.9.4a
Max-Forwards: 69
Supported: 100rel,timer
Content-Type: application/sdp
Content-Length: 200

v=0
o=CiscoSystemsSIP-GW-UserAgent 4 4 IN IP4 10.10.1.1
s=SIP Call
c=IN IP4 10.10.1.1
t=0 0
m=audio 8200 RTP/AVP 18 101
a=rtpmap:18 G729/8000
a=rtpmap:101 telephone-event/8000

00123457.001 |09:50:01.140 |AppInfo  |SIPTcp - wait_SdlSPISignal: Outgoing SIP TCP message to 10.10.1.1 on port 5060 index 12
[45002,NET]
SIP/2.0 100 Trying
Via: SIP/2.0/TCP 10.10.1.1:5060;branch=z9hG4bK1F2
From: <sip:96899887766@10.10.1.1>;tag=ABC1
To: <sip:2005@10.10.1.10>
Call-ID: 1234ABCD-sdl@10.10.1.1
CSeq: 101 INVITE
Content-Length: 0

00123458.001 |09:50:02.900 |AppInfo  |SIPTcp - wait_SdlSPISignal: Outgoing SIP TCP message to 10.10.1.1 on port 5060 index 12
[45003,NET]
SIP/2.0 183 Session Progress
Via: SIP/2.0/TCP 10.10.1.1:5060;branch=z9hG4bK1F2
From: <sip:96899887766@10.10.1.1>;tag=ABC1
To: <sip:2005@10.10.1.10>;tag=77~cucm
Call-ID: 1234ABCD-sdl@10.10.1.1
CSeq: 101 INVITE
Require: 100rel
RSeq: 1
Server: Cisco-CUCM14.0
Content-Type: application/sdp
Content-Length: 180

v=0
o=CiscoSystemsCCM-SIP 77 1 IN IP4 10.10.1.10
s=SIP Call
c=IN IP4 10.10.2.60
t=0 0
m=audio 25000 RTP/AVP 18
a=rtpmap:18 G729/8000
a=ptime:20

00123459.001 |09:50:05.200 |AppInfo  |SIPTcp - wait_SdlSPISignal: Outgoing SIP TCP message to 10.10.1.1 on port 5060 index 12
[45004,NET]
SIP/2.0 200 OK
Via: SIP/2.0/TCP 10.10.1.1:5060;branch=z9hG4bK1F2
From: <sip:96899887766@10.10.1.1>;tag=ABC1
To: <sip:2005@10.10.1.10>;tag=77~cucm
Call-ID: 1234ABCD-sdl@10.10.1.1
CSeq: 101 INVITE
Contact: <sip:2005@10.10.1.10:5060;transport=tcp>
Server: Cisco-CUCM14.0
Content-Type: application/sdp
Content-Length: 180

v=0
o=CiscoSystemsCCM-SIP 77 1 IN IP4 10.10.1.10
s=SIP Call
c=IN IP4 10.10.2.60
t=0 0
m=audio 25000 RTP/AVP 18
a=rtpmap:18 G729/8000
a=ptime:20

00123460.001 |09:50:05.260 |AppInfo  |SIPTcp - wait_SdlReadRsp: Incoming SIP TCP message from 10.10.1.1 on port 5060 index 12 with 400 bytes:
[45005,NET]
ACK sip:2005@10.10.1.10:5060;transport=tcp SIP/2.0
Via: SIP/2.0/TCP 10.10.1.1:5060;branch=z9hG4bK1F3
From: <sip:96899887766@10.10.1.1>;tag=ABC1
To: <sip:2005@10.10.1.10>;tag=77~cucm
Call-ID: 1234ABCD-sdl@10.10.1.1
CSeq: 101 ACK
Content-Length: 0

00123461.001 |09:50:44.010 |AppInfo  |SIPTcp - wait_SdlReadRsp: Incoming SIP TCP message from 10.10.1.1 on port 5060 index 12 with 400 bytes:
[45006,NET]
BYE sip:2005@10.10.1.10:5060;transport=tcp SIP/2.0
Via: SIP/2.0/TCP 10.10.1.1:5060;branch=z9hG4bK1F4
From: <sip:96899887766@10.10.1.1>;tag=ABC1
To: <sip:2005@10.10.1.10>;tag=77~cucm
Call-ID: 1234ABCD-sdl@10.10.1.1
CSeq: 102 BYE
Reason: Q.850;cause=16
Content-Length: 0

00123462.001 |09:50:44.030 |AppInfo  |SIPTcp - wait_SdlSPISignal: Outgoing SIP TCP message to 10.10.1.1 on port 5060 index 12
[45007,NET]
SIP/2.0 200 OK
Via: SIP/2.0/TCP 10.10.1.1:5060;branch=z9hG4bK1F4
From: <sip:96899887766@10.10.1.1>;tag=ABC1
To: <sip:2005@10.10.1.10>;tag=77~cucm
Call-ID: 1234ABCD-sdl@10.10.1.1
CSeq: 102 BYE
Content-Length: 0
"""

if __name__ == "__main__":
    build_pcap()
    (OUT / "cube_debug_ccsip.txt").write_text(CUBE_LOG, encoding="utf-8")
    (OUT / "cucm_sdl_trace.txt").write_text(CUCM_SDL, encoding="utf-8")
    print("wrote text samples")
