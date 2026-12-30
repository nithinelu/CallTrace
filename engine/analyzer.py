"""Correlate SIP messages into dialogs/calls, match RTP streams, detect issues and build recommendations.

Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
"""
import datetime as dt
import ipaddress
import os
import re

from . import kb, rtp
from .capture import CaptureError, read_capture
from .ccapi import diagnose, parse_gateway
from .sipmsg import param, parse_uri, parse_via, short_codec
from .textlog import parse_text

SEV_ORDER = {"critical": 0, "warning": 1, "info": 2}
VERSION = "1.1"


PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "fe80::/10", "::1/128")]


def _private(ip):
    """RFC 1918 / CGNAT / loopback / link-local only (documentation ranges count as public)."""
    try:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in PRIVATE_NETS if n.version == a.version)
    except ValueError:
        return False


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _tag(v):
    return param(v, "tag")


def load_sources(sources):
    """sources: list of file paths or {'name':..., 'text':...}. Returns (msgs, udp, notes, origins)."""
    msgs, udp = [], []
    notes = {"frames": 0, "tls_flows": set(), "fragments": 0, "big_udp_sip": 0, "ws_flows": 0,
             "pcap": False, "text": False, "errors": [], "gateway": []}
    origins = []
    for src in sources:
        if isinstance(src, dict):
            name, text = src.get("name", "pasted text"), src["text"]
            msgs.extend(parse_text(text, origin=name))
            notes["gateway"].extend(parse_gateway(text, origin=name))
            notes["text"] = True
            origins.append({"name": name, "type": "text"})
            continue
        name = os.path.basename(src)
        with open(src, "rb") as f:
            head = f.read(4)
        if head in (b"\x0a\x0d\x0d\x0a", b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            try:
                cap = read_capture(src)
            except CaptureError as e:
                notes["errors"].append(f"{name}: {e}")
                continue
            for m in cap.sip:
                m.origin = name
            msgs.extend(cap.sip)
            udp.extend(cap.udp_other)
            notes["pcap"] = True
            for k in ("frames", "fragments", "big_udp_sip", "ws_flows"):
                notes[k] += cap.notes[k]
            notes["tls_flows"] |= cap.notes["tls_flows"]
            origins.append({"name": name, "type": "capture", "frames": cap.notes["frames"]})
        else:
            raw = open(src, "rb").read()
            if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
                text = raw.decode("utf-16", "replace")
            else:
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    text = raw.decode("latin-1")
            msgs.extend(parse_text(text, origin=name))
            notes["gateway"].extend(parse_gateway(text, origin=name))
            notes["text"] = True
            origins.append({"name": name, "type": "text"})
    return msgs, udp, notes, origins


class Analysis:
    def __init__(self, sources):
        self.sources = sources
        self.issues = []
        self._opt_issues = {}
        self.calls = []
        self.streams = []

    # ------------------------------------------------------------------ issues
    def add(self, sev, cat, title, detail, recs, msgs=(), call=None, streams=(), ts=None):
        idxs = [m.idx if hasattr(m, "idx") else m for m in msgs]
        if ts is None and msgs:
            ts = msgs[0].ts if hasattr(msgs[0], "ts") else None
        iss = {"id": len(self.issues), "severity": sev, "category": cat, "title": title, "detail": detail,
               "recommendations": list(recs), "msgs": idxs, "call": call["id"] if call else None,
               "streams": list(streams), "ts": ts}
        self.issues.append(iss)
        if call is not None:
            call["issues"].append(iss["id"])
        return iss

    # ------------------------------------------------------------------ main
    def run(self):
        msgs, udp, notes, origins = load_sources(self.sources)
        self.notes, self.origins = notes, origins
        msgs.sort(key=lambda m: (m.ts, m.frame or 0))
        msgs = self._dedupe(msgs)
        for i, m in enumerate(msgs):
            m.idx = i
        self.msgs = msgs
        self._retrans()
        self._dialogs()
        self._endpoints()
        self._rtp(udp)
        self._global()
        for c in self.calls:
            self._call_rules(c)
        self._audio_rules()
        self._related()
        self._gateway_rules()
        return self.result()

    def _dedupe(self, msgs):
        out, seen = [], {}
        self.dup_capture = 0
        for m in msgs:
            k = (m.src, m.dst, m.raw)
            t = seen.get(k)
            if t is not None and abs(m.ts - t) < 0.002:
                self.dup_capture += 1
                continue
            seen[k] = m.ts
            out.append(m)
        return out

    def _retrans(self):
        seen, count = {}, {}
        for m in self.msgs:
            via = parse_via(m.h("via"))
            if m.is_request:
                k = ("q", m.call_id, m.h("cseq"), via.get("branch"), m.src, m.dst, m.method)
            else:
                k = ("r", m.call_id, m.h("cseq"), via.get("branch"), m.status, _tag(m.h("to")), m.src, m.dst)
            if k in seen:
                first = seen[k]
                count[first.idx] = count.get(first.idx, 0) + 1
                m.retrans = count[first.idx]
                m.first_of = first.idx
            else:
                seen[k] = m

    # ------------------------------------------------------------------ dialogs
    def _dialogs(self):
        groups = {}
        for m in self.msgs:
            groups.setdefault(m.call_id or f"nocallid-{m.idx}", []).append(m)
        for cid, ms in groups.items():
            first_req = next((m for m in ms if m.is_request), ms[0])
            method = first_req.method if first_req.is_request else first_req.cseq[1]
            kind = {"INVITE": "call", "REGISTER": "register", "OPTIONS": "options", "SUBSCRIBE": "subscribe",
                    "NOTIFY": "subscribe", "MESSAGE": "message", "PUBLISH": "subscribe", "REFER": "other"}.get(method, "other")
            fu, tu = parse_uri(first_req.h("from")), parse_uri(first_req.h("to"))
            call = {"id": len(self.calls), "call_id": cid, "kind": kind, "method": method,
                    "from": fu["user"] or fu["host"], "from_display": fu["display"], "to": tu["user"] or tu["host"],
                    "ruri": first_req.ruri, "caller": first_req.src, "callee": first_req.dst,
                    "start": ms[0].ts, "end": ms[-1].ts, "msgs": [m.idx for m in ms], "issues": [], "streams": [],
                    "state": "", "status": None, "related": None, "_ms": ms,
                    "session_id": (first_req.h("session-id").split(";")[0].strip() or None)}
            self._summarise(call)
            self.calls.append(call)
        self.calls.sort(key=lambda c: c["start"])
        for i, c in enumerate(self.calls):
            c["id"] = i

    def _summarise(self, c):
        ms = c["_ms"]
        orig = [m for m in ms if not m.retrans]
        if c["kind"] != "call":
            reqs = [m for m in orig if m.is_request]
            finals = [m for m in orig if not m.is_request and m.status >= 200]
            c["status"] = finals[-1].status if finals else None
            c["state"] = (f"{finals[-1].status} {finals[-1].reason}" if finals else
                          ("No response" if reqs else "Response only"))
            c["requests"] = len(reqs)
            return
        invites = [m for m in orig if m.is_request and m.method == "INVITE" and not _tag(m.h("to"))]
        c["invite"] = invites[-1] if invites else next((m for m in orig if m.method == "INVITE"), ms[0])
        inv = c["invite"]
        c["first_invite"] = invites[0] if invites else inv
        cseq = inv.cseq[0]
        resp = [m for m in orig if not m.is_request and m.cseq == (cseq, "INVITE")]
        prov = [m for m in resp if 100 < m.status < 200]
        final = next((m for m in resp if m.status >= 200), None)
        c["final"] = final
        c["status"] = final.status if final else None
        t0 = c["first_invite"].ts
        c["pdd_ms"] = round((prov[0].ts - t0) * 1000) if prov else None
        c["setup_ms"] = round((final.ts - t0) * 1000) if final else None
        cancel = next((m for m in orig if m.is_request and m.method == "CANCEL"), None)
        bye = next((m for m in orig if m.is_request and m.method == "BYE"), None)
        c["bye"] = bye
        c["answer_ts"] = final.ts if final and 200 <= final.status < 300 else None
        if final and 200 <= final.status < 300:
            if bye:
                who = "caller" if bye.src == inv.src else "callee"
                c["state"] = f"Completed - {who} hung up"
                c["hangup_by"] = who
                c["duration"] = round(bye.ts - final.ts, 1)
            else:
                c["state"] = "Answered - still up at end of trace"
                c["duration"] = round(ms[-1].ts - final.ts, 1)
        elif final:
            c["state"] = ("Cancelled by caller" if cancel and final.status == 487 else f"Failed - {final.status} {final.reason}")
        elif cancel:
            c["state"] = "Cancelled (no 487 seen)"
        elif prov:
            c["state"] = f"No final response (last {prov[-1].status})"
        else:
            c["state"] = "No response"
        users = {}
        for m in orig:
            ua = m.h("user-agent") if m.is_request else m.h("server")
            if ua:
                users[m.src] = ua
        c["agents"] = users

    # ------------------------------------------------------------------ endpoints
    def _endpoints(self):
        eps = {}
        for m in self.msgs:
            for ip in (m.src, m.dst):
                eps.setdefault(ip, {"ip": ip, "ua": "", "ports": set(), "count": 0, "private": _private(ip)})
            eps[m.src]["count"] += 1
            eps[m.src]["ports"].add(m.sport)
            ua = m.h("user-agent") if m.is_request else m.h("server")
            if ua and not eps[m.src]["ua"]:
                eps[m.src]["ua"] = ua
        self.endpoints = eps

    # ------------------------------------------------------------------ RTP
    def _rtp(self, udp):
        self.rtcp = []
        sdp_ports = set()
        for m in self.msgs:
            if m.sdp:
                for md in m.sdp["media"]:
                    if md["c"] and md["port"]:
                        sdp_ports.add((md["c"], md["port"]))
        if not udp:
            return
        streams, rtcp = rtp.collect(udp, sdp_ports)
        self.rtcp = rtp.parse_rtcp(rtcp)
        # media addresses per call: (ip, port) -> (call, side msg, media dict)
        addr = {}
        for c in self.calls:
            for m in c["_ms"]:
                if m.sdp:
                    for md in m.sdp["media"]:
                        if md["type"] == "audio" and md["port"]:
                            addr.setdefault((md["c"], md["port"]), []).append((c, m, md))
        for st in streams:
            cand = addr.get((st.dst, st.dport)) or addr.get((st.src, st.sport))
            nat = False
            if not cand:  # NAT: try port-only match within the call window
                cand = [x for (ip, port), lst in addr.items() if port in (st.dport, st.sport) for x in lst]
                nat = bool(cand)
            best = None
            for c, m, md in cand or []:
                end = (c["bye"].ts if c.get("bye") else c["end"]) + 10
                if c["start"] - 2 <= st.pkts[0][0] <= end:
                    best = (c, m, md)
            pt_map = {}
            if best:
                c, m, md = best
                for x in c["_ms"]:
                    if x.sdp:
                        for mdd in x.sdp["media"]:
                            for pt, enc in mdd["rtpmap"].items():
                                pt_map.setdefault(pt, enc)
                st.call = c["id"]
                st.nat = nat
                c["streams"].append(st.id)
            rtp.analyse_stream(st, pt_map)
            st.negotiated = set(pt_map) | {0, 8, 9, 18} if pt_map else set()
            self.streams.append(st)

    # ------------------------------------------------------------------ global
    def _global(self):
        n = self.notes
        if not self.msgs and not n["gateway"]:
            self.add("critical", "Capture", "No SIP messages found",
                     "No SIP signalling could be decoded from the input.",
                     ["If the trace is a pcap: check SIP is not on a non-standard transport (TLS on 5061 is encrypted) or WebSocket.",
                      "Capture with a filter like 'port 5060 or portrange 16384-32767' so both SIP and RTP are included.",
                      "For text logs: CUBE 'debug ccsip messages', CUCM SDL detailed traces and Asterisk/FreeSWITCH SIP debug are supported."])
        if n["tls_flows"]:
            self.add("warning", "Transport", f"SIP over TLS detected ({len(n['tls_flows'])} flow(s)) - encrypted, not decoded",
                     "These flows carry encrypted SIP; their calls are missing from the ladder: " + ", ".join(sorted(n["tls_flows"])[:5]),
                     ["Capture on an unencrypted leg, or temporarily use TCP/UDP for troubleshooting.",
                      "On CUBE/CUCM, use 'debug ccsip messages' / SDL traces which show decrypted SIP."])
        if n["ws_flows"]:
            self.add("info", "Transport", "SIP over WebSocket detected", "WebSocket-framed SIP is not decoded.", ["Use the server-side SIP logs for these calls."])
        if self.dup_capture:
            self.add("info", "Capture", f"{self.dup_capture} duplicate packet(s) removed",
                     "The same packet was captured twice (SPAN of both ingress and egress, or multiple interfaces).",
                     ["Harmless - duplicates were removed before analysis."])
        big = [m for m in self.msgs if m.transport == "UDP" and m.size > 1300 and not m.retrans]
        if big:
            self.add("warning", "Transport", f"{len(big)} SIP message(s) over UDP larger than 1300 bytes",
                     "Large UDP SIP messages get IP-fragmented. Firewalls/NAT often drop fragments, causing timeouts and one-way failures "
                     f"(largest {max(m.size for m in big)} bytes).",
                     ["Use TCP for this SIP trunk (RFC 3261 §18.1.1 says >1300 bytes should go over TCP).",
                      "Reduce message size: fewer codecs in SDP, remove unused headers / ISUP bodies."], msgs=big[:20])
        if n["pcap"] and not self.streams:
            any_call = any(c["kind"] == "call" and c.get("answer_ts") for c in self.calls)
            if any_call:
                self.add("info", "Audio", "No RTP found in the capture",
                         "Answered calls exist but the capture holds no RTP, so audio quality can't be analysed.",
                         ["Capture without a port filter (or include the RTP port range, e.g. 'udp portrange 16384-32767').",
                          "If the endpoints use SRTP the stream statistics still work - check whether media goes via another interface/path."])

    # ------------------------------------------------------------------ per call rules
    def _call_rules(self, c):
        ms = c["_ms"]
        orig = [m for m in ms if not m.retrans]
        self._transaction_rules(c, ms, orig)
        self._nat_rules(c, orig)
        if c["kind"] == "call":
            self._invite_rules(c, ms, orig)
            self._sdp_rules(c, orig)
        elif c["kind"] == "register":
            self._register_rules(c, orig)
        elif c["kind"] == "options":
            self._options_rules(c, orig)
        self._reason_rules(c, orig)

    def _responses_to(self, req, orig):
        via = parse_via(req.h("via")).get("branch")
        return [m for m in orig if not m.is_request and m.h("cseq") == req.h("cseq")
                and (parse_via(m.h("via")).get("branch") == via or not via)]

    def _transaction_rules(self, c, ms, orig):
        for req in [m for m in orig if m.is_request and m.method not in ("ACK",)]:
            resps = self._responses_to(req, orig)
            retr = [m for m in ms if m.first_of == req.idx]
            if not resps:
                if req.method in ("OPTIONS", "REGISTER"):
                    continue  # handled by kind rules
                if c["kind"] == "call" and req.method == "INVITE" and not _tag(req.h("to")):
                    continue  # handled by invite rules
                self.add("warning" if req.method != "BYE" else "warning", "Signaling",
                         f"No response to {req.method}",
                         f"{req.method} from {req.src} to {req.dst} got no response in the trace"
                         + (f" (retransmitted {len(retr)}x)." if retr else "."),
                         ["Check reachability of " + req.dst + " (routing / firewall / ACL).",
                          "Check that the request is sent to the address/port the far end listens on (Contact / Record-Route)."],
                         msgs=[req] + retr[:5], call=c)
            else:
                # response from an unexpected address (asymmetric routing / NAT)
                r0 = resps[0]
                if r0.src != req.dst and _is_ip(r0.src) and _is_ip(req.dst) and r0.dst == req.src:
                    self.add("warning", "NAT/Routing", f"Response to {req.method} came from a different IP",
                             f"Request sent to {req.dst} but the response came from {r0.src}. Firewalls/NAT that track the original "
                             "destination may drop it, and some devices discard responses from an unexpected address.",
                             ["Make the responder answer from the address it was reached on (bind/source-interface: CUBE 'voice-class sip bind control').",
                              "Check for asymmetric routing or a load-balancer in the path."], msgs=[req, r0], call=c)
                if retr and req.method != "INVITE":
                    self.add("warning", "Signaling", f"{req.method} retransmitted {len(retr)}x",
                             f"The {req.method} had to be retransmitted before a response arrived - packet loss or a slow peer.",
                             ["Check packet loss / latency between the two devices.",
                              "Consider TCP transport for reliability."], msgs=[req] + retr[:5], call=c)
            for r in resps:
                if r.status in (482, 483):
                    pass
            mf = req.h("max-forwards")
            if mf.isdigit() and int(mf) <= 3:
                self.add("warning", "Routing", f"Max-Forwards is {mf} - possible routing loop",
                         "A low Max-Forwards value means the request already passed many hops.",
                         ["Trace the route patterns / dial-peers along the path to find the loop."], msgs=[req], call=c)
        # error responses (all methods except INVITE initial, handled separately)
        for r in orig:
            if r.is_request or r.status < 300:
                continue
            if c["kind"] == "call" and c.get("final") is r:
                continue
            if c["kind"] in ("register", "options"):
                continue
            if r.status in (401, 407):
                continue
            sev, title, expl, recs = kb.RESPONSES.get(r.status, kb.GENERIC.get(r.status // 100, kb.GENERIC[4]))
            if r.method == "INVITE" and _tag(r.h("to")) and r.status != 487:
                title = f"re-INVITE rejected: {r.status} {r.reason}"
                expl = ("A mid-call re-INVITE (hold/resume, transfer, codec change or session refresh) was rejected. " + expl)
                recs = recs + ["Check what the re-INVITE tried to change (SDP direction/codec) - MTP or transcoder insertion often triggers this."]
                sev = "warning"
            elif r.status == 487 or r.method == "CANCEL":
                continue
            else:
                title = f"{r.method} rejected: {title}"
            self.add(sev if sev != "info" else "info", "Signaling", title, expl, recs, msgs=[r], call=c)
        # REFER / transfer outcome
        for n in orig:
            if n.is_request and n.method == "NOTIFY" and "sipfrag" in n.h("content-type").lower():
                mm = re.search(r"SIP/2\.0 (\d{3})", n.body)
                if mm and int(mm.group(1)) >= 300:
                    self.add("warning", "Transfer", f"Transfer failed (NOTIFY sipfrag {mm.group(1)})",
                             "The REFER/transfer target returned an error.",
                             ["Check the Refer-To target is routable from the transferee (CSS / dial-peer for the transfer target).",
                              "Check that the peer supports REFER; otherwise configure the trunk to use re-INVITE based transfer (CUBE 'no supplementary-service sip refer')."],
                             msgs=[n], call=c)

    def _invite_rules(self, c, ms, orig):
        inv = c["invite"]
        first = c["first_invite"]
        final = c["final"]
        retr = [m for m in ms if m.first_of == inv.idx]
        # authentication
        challenged = [m for m in orig if not m.is_request and m.status in (401, 407) and m.method == "INVITE"]
        if len(challenged) >= 2 and (not final or final.status in (401, 407, 403)):
            self.add("critical", "Authentication", "INVITE authentication failed",
                     f"The INVITE was challenged {len(challenged)} times - the credentials sent were not accepted.",
                     ["Verify the digest username/password and realm for this trunk/user (CUBE: 'authentication username ... realm ...').",
                      "Check that the From user / P-Asserted-Identity matches the account being authenticated."], msgs=challenged, call=c)
        if not final:
            any_resp = any(not m.is_request and m.method == "INVITE" for m in orig)
            if not any_resp:
                self.add("critical", "Signaling", "INVITE got no response",
                         f"INVITE from {inv.src} to {inv.dst} was sent {1 + len(retr)} time(s) with no response at all"
                         " (SIP Timer B: the call fails after ~32 s).",
                         [f"Check IP reachability from {inv.src} to {inv.dst}:{inv.dport} (ping/traceroute, routing).",
                          "Check firewalls/ACLs for SIP (UDP/TCP 5060) in both directions; for UDP, check large messages are not fragmented and dropped.",
                          f"Make sure {inv.dst} actually accepts calls from {inv.src} (trusted list / SIP trunk destination / 'sip-ua' bind)."],
                         msgs=[inv] + retr[:6], call=c)
            elif not any(m.method == "CANCEL" for m in orig):
                last = [m for m in orig if not m.is_request and m.method == "INVITE"][-1]
                self.add("warning", "Signaling", "Call never got a final response",
                         f"Last response was {last.status} {last.reason}; no 2xx/error until the trace ended.",
                         ["Trace may have stopped early - otherwise check the far end's no-answer timers and call forwarding."], msgs=[last], call=c)
        elif final.status >= 300:
            sev, title, expl, recs = kb.RESPONSES.get(final.status, kb.GENERIC.get(final.status // 100, kb.GENERIC[4]))
            if final.status == 487 and any(m.method == "CANCEL" for m in orig):
                sev, title = "info", "Call cancelled by caller before answer (487)"
            extra = ""
            w = final.h("warning")
            if w:
                extra += f" Warning header: {w}."
            if final.status == 488 and inv.sdp:
                extra += " Offered codecs: " + ", ".join(sorted({short_codec(x) for md in inv.sdp["media"] for x in md["codecs"]})) + "."
            if final.status == 420 and final.h("unsupported"):
                extra += f" Unsupported: {final.h('unsupported')}."
            if final.status == 422 and final.h("min-se"):
                extra += f" Min-SE required: {final.h('min-se')}."
            if final.status == 503 and final.h("retry-after"):
                extra += f" Retry-After: {final.h('retry-after')}."
            if final.status in (301, 302) and final.h("contact"):
                extra += f" New target: {final.h('contact')}."
            self.add(sev, "Call failure", f"Call failed: {title}" if sev != "info" else title,
                     f"{expl}{extra} Responder: {final.src}.", recs, msgs=[inv, final], call=c)
        # INVITE retransmissions before any response
        if retr and final is not None:
            firstresp = next((m for m in orig if not m.is_request and m.method == "INVITE" and m.cseq[0] == inv.cseq[0]), None)
            delay = (firstresp.ts - inv.ts) if firstresp else 0
            self.add("warning", "Signaling", f"INVITE retransmitted {len(retr)}x before a response",
                     f"First response came {delay * 1000:.0f} ms after the INVITE. A peer should send 100 Trying within 500 ms (Timer T1).",
                     ["Check for packet loss / high latency to " + inv.dst + ".",
                      "Check if the far end is overloaded (CPU) or doing slow DNS lookups."], msgs=[inv] + retr[:5], call=c)
        # post-dial delay
        if c.get("pdd_ms") and c["pdd_ms"] > 5000:
            self.add("warning", "Timing", f"Long post-dial delay ({c['pdd_ms'] / 1000:.1f} s)",
                     "Time from INVITE to first ringing/progress (180/183) exceeds 5 s.",
                     ["Check inter-digit timeout (T.302) on the originating side / overlap dialling.",
                      "Check for slow route-list hunting (first trunk member timing out before the next one is tried).",
                      "Check DNS SRV / A-record lookups on the path."], msgs=[first], call=c)
        # 18x with 100rel and no PRACK
        if any(m.method == "PRACK" for m in orig) is False:
            rel = [m for m in orig if not m.is_request and 100 < m.status < 200 and ("100rel" in m.h("require").lower() or m.h("rseq"))]
            if rel:
                retr18 = [m for m in ms if m.first_of in {r.idx for r in rel}]
                self.add("warning", "Signaling", "Reliable provisional response (100rel) without PRACK",
                         f"{rel[0].status} required PRACK (RSeq) but no PRACK was seen" + (f"; it was retransmitted {len(retr18)}x." if retr18 else "."),
                         ["Enable PRACK support on the side receiving the 18x, or disable 'Require: 100rel' on the sender (CUCM SIP profile: SIP Rel1XX Options).",
                          "Missing PRACK can make the far end cancel the call after 32 s."], msgs=rel + retr18[:3], call=c)
        if not final or final.status >= 300:
            return
        # ACK for 2xx
        ack = next((m for m in orig if m.is_request and m.method == "ACK" and m.cseq[0] == inv.cseq[0] and m.ts >= final.ts), None)
        ok_retr = [m for m in ms if m.first_of == final.idx]
        bye = c.get("bye")
        if not ack and (self.msgs[-1].ts - final.ts > 2 or bye):
            self.add("critical", "Signaling", "ACK for 200 OK not seen",
                     f"The 200 OK was sent {1 + len(ok_retr)} time(s) but no ACK arrived. The answering side will tear the call down after ~32 s (Timer H).",
                     ["Check the Contact and Record-Route headers in the 200 OK - the ACK is sent to that address; a private/unreachable Contact (NAT) is the usual cause.",
                      "Check firewall/NAT allows the ACK path; enable SIP ALG off / NAT traversal consistently (do not mix SIP ALG with a NAT-aware SBC).",
                      "On CUBE, check 'voice-class sip bind' so the Contact uses the reachable interface."], msgs=[final] + ok_retr[:5], call=c)
        elif ok_retr:
            self.add("warning", "Signaling", f"200 OK retransmitted {len(ok_retr)}x before ACK",
                     "The ACK arrived late or the first ACKs were lost.",
                     ["Check latency / packet loss between the endpoints, and the reachability of the 200 OK Contact address."], msgs=[final] + ok_retr[:5] + ([ack] if ack else []), call=c)
        if bye:
            dur = bye.ts - final.ts
            if 29 <= dur <= 36:
                self.add("warning", "Call drop", f"Call dropped ~{dur:.0f} s after answer",
                         "A call clearing about 32 s after answer is the classic symptom of the ACK (or PRACK) not reaching the far end, "
                         "even if an ACK appears in this trace.",
                         ["Verify the ACK reaches the device that sent the 200 OK (capture on the far side).",
                          "Check Record-Route / Contact addresses and NAT on the ACK path."], msgs=[final, bye], call=c)
            se = final.h("session-expires") or inv.h("session-expires")
            mm = re.match(r"\s*(\d+)", se or "")
            if mm:
                se_val = int(mm.group(1))
                refreshes = [m for m in orig if m.is_request and m.method in ("INVITE", "UPDATE") and _tag(m.h("to")) and m.ts > final.ts]
                if dur >= se_val - 5 and abs(dur - se_val) < 40 and not refreshes:
                    self.add("warning", "Call drop", "Call dropped at session-timer expiry",
                             f"Session-Expires was {se_val} s and the call ended after {dur:.0f} s with no session refresh (re-INVITE/UPDATE).",
                             ["Check which side is the refresher (refresher=uac/uas) and that it sends the refresh at half the interval.",
                              "If the peer doesn't support session timers, disable them on the trunk or make them non-mandatory.",
                              "If refreshes were sent but rejected (e.g. 481/488), fix that rejection."], msgs=[final, bye], call=c)
            # caller hang up after media stop handled in audio rules

    def _sdp_rules(self, c, orig):
        pairs = []  # (offer, answer) per RFC 3264
        pending = None
        for m in orig:
            if not m.sdp or (not m.is_request and m.status >= 300):
                continue
            if pending is None:
                pending = m
            elif m.src == pending.src:
                if m.is_request and m.method in ("INVITE", "UPDATE"):
                    pending = m  # new offer (e.g. re-sent after 401)
            elif m.is_request and m.method in ("INVITE", "UPDATE") and pending.is_request:
                pending = m  # crossing offers (glare) - take the newest
            else:
                pairs.append((pending, m))
                if not (100 < m.status < 200):
                    pending = None  # 18x answers keep the offer open until the 2xx
        c["sdp_pairs"] = [(o.idx, a.idx) for o, a in pairs]
        seen_ver = {}
        for o, a in pairs:
            oa = next((md for md in o.sdp["media"] if md["type"] == "audio"), None)
            aa = next((md for md in a.sdp["media"] if md["type"] == "audio"), None)
            if not oa or not aa:
                continue
            ocod = {short_codec(x).upper() for x in oa["codecs"]}
            acod = {short_codec(x).upper() for x in aa["codecs"]}
            voice_o = ocod - {"TELEPHONE-EVENT", "CN"}
            voice_a = acod - {"TELEPHONE-EVENT", "CN"}
            if aa["port"] == 0:
                self.add("critical", "SDP/Codec", "Audio stream rejected in SDP answer (port 0)",
                         f"The answer from {a.src} set the audio port to 0 - it refused the offered audio ({', '.join(sorted(voice_o))}).",
                         ["Align codecs on both sides (CUBE voice class codec / CUCM region & codec preference list).",
                          "Check SRTP requirements (RTP/SAVP vs RTP/AVP)."], msgs=[o, a], call=c)
                continue
            if voice_a and not (voice_a & voice_o):
                self.add("critical", "SDP/Codec", "Codec mismatch between offer and answer",
                         f"Offer ({o.src}) had {', '.join(sorted(voice_o))}; answer ({a.src}) chose {', '.join(sorted(voice_a))}.",
                         ["The answer must pick a codec from the offer (RFC 3264). Fix the answering device's codec list or insert a transcoder."], msgs=[o, a], call=c)
            if "TELEPHONE-EVENT" in ocod and "TELEPHONE-EVENT" not in acod and 100 < a.status < 300 or (a.is_request and "TELEPHONE-EVENT" in ocod and "TELEPHONE-EVENT" not in acod):
                self.add("warning", "DTMF", "RFC 2833 DTMF not accepted by the answerer",
                         f"The offer included telephone-event but the answer from {a.src} did not. DTMF (IVR / voicemail PIN) may fail or need in-band / KPML.",
                         ["Enable RFC 2833 (rtp-nte) on both sides (CUBE: 'dtmf-relay rtp-nte' on both dial-peers; CUCM: trunk DTMF signalling 'RFC 2833').",
                          "If one side can only do KPML/SIP INFO, CUCM inserts an MTP - make sure one is available."], msgs=[o, a], call=c)
            o_srtp = "SAVP" in oa["proto"] or oa["crypto"]
            a_srtp = "SAVP" in aa["proto"] or aa["crypto"]
            if o_srtp != a_srtp:
                self.add("warning", "SDP/Codec", "SRTP / RTP mismatch",
                         f"Offer uses {'SRTP' if o_srtp else 'RTP'} ({oa['proto']}), answer uses {'SRTP' if a_srtp else 'RTP'} ({aa['proto']}).",
                         ["Make SRTP policy consistent on both sides (CUBE 'srtp fallback' / 'srtp pass-thru'; CUCM 'SRTP Allowed' on the trunk)."], msgs=[o, a], call=c)
            if oa["ptime"] and aa["ptime"] and oa["ptime"] != aa["ptime"]:
                self.add("info", "SDP/Codec", f"Packetisation differs (offer {oa['ptime']} ms, answer {aa['ptime']} ms)",
                         "Different ptime is allowed but some gateways/SBCs handle it badly (choppy audio).",
                         ["Align packetisation (CUBE 'codec g711ulaw bytes 160' = 20 ms)."], msgs=[o, a], call=c)
            if aa["c"] in ("0.0.0.0",) or aa["direction"] in ("inactive", "sendonly", "recvonly"):
                kind = "hold" if a.ts > (c.get("answer_ts") or 1e18) or o.idx != c["invite"].idx else "initial answer"
                if kind == "initial answer":
                    self.add("warning", "SDP/Codec", f"Call answered with media {aa['direction'] if aa['c'] != '0.0.0.0' else 'c=0.0.0.0'}",
                             "The answer does not allow two-way audio from the start - will sound like one-way/no audio until a re-INVITE.",
                             ["Check MoH / hold-resume or MTP behaviour on the answering side."], msgs=[a], call=c)
            if oa["direction"] in ("sendonly", "inactive") or oa["c"] == "0.0.0.0":
                if o.ts > (c.get("answer_ts") or 1e18):
                    self.add("info", "Call event", f"Call put on hold by {o.src}", f"re-INVITE with a={oa['direction']}.", [], msgs=[o], call=c)
            for s in (o, a):
                md = next((x for x in s.sdp["media"] if x["type"] == "audio"), None)
                if md and md["c"] and _private(md["c"]) and _is_ip(s.src) and not _private(s.src):
                    self.add("warning", "NAT", f"Private IP {md['c']} in SDP from public address {s.src}",
                             "The device is behind NAT but advertises its private media address. The far end will send RTP to an unreachable address - "
                             "typical cause of one-way or no audio.",
                             ["Enable NAT traversal on the SBC (CUBE: 'nat force-rport'/'media-address', or use the SBC's public address in SDP).",
                              "Disable SIP ALG on the firewall if an SBC already fixes the SDP - ALGs often rewrite only part of it.",
                              "Make sure symmetric RTP / media latching is enabled on the far end."], msgs=[s], call=c)
        # SDP changed without o= version increment (RFC 3264 §8)
        for m in orig:
            if not m.sdp or not m.sdp.get("o_version"):
                continue
            body = re.sub(r"^o=.*$", "", m.sdp["raw"], flags=re.M).strip()
            k = (m.src, m.sdp["o"].split()[1] if len(m.sdp["o"].split()) > 1 else "")
            prev = seen_ver.get(k)
            if prev and prev[0] == m.sdp["o_version"] and prev[1] != body:
                self.add("warning", "SDP/Codec", "SDP changed without o= version increment",
                         f"{m.src} sent a different SDP with the same session version {m.sdp['o_version']}. Receivers may ignore the change (RFC 3264) - "
                         "a common cause of one-way audio after transfer/hold.",
                         ["Upgrade/fix the sending device, or let the SBC (CUBE: 'sdp session-version' handling) normalise the version."], msgs=[prev[2], m], call=c)
            seen_ver[k] = (m.sdp["o_version"], body, m)

    def _nat_rules(self, c, orig):
        flagged = set()
        for m in orig:
            if not m.is_request or not _is_ip(m.src) or m.src in flagged:
                continue
            via = parse_via(m.h("via"))
            if via["host"] and _is_ip(via["host"]) and via["host"] != m.src and _private(via["host"]) and not _private(m.src):
                flagged.add(m.src)
                self.add("warning", "NAT", f"Signalling from {m.src} is NATed (Via says {via['host']})",
                         "The top Via / Contact carry a private address while the packet comes from a public one. Responses, ACK and in-dialog requests "
                         "may be sent to the private address and get lost.",
                         ["Use an SBC / NAT-aware configuration (rport, Contact rewrite, 'nat force-rport' on registrar).",
                          "Disable SIP ALG on the firewall unless it is the only NAT fix in place."], msgs=[m], call=c)
            cont = m.h("contact")
            if cont and m.src not in flagged:
                host = parse_uri(cont)["host"]
                if _is_ip(host) and _private(host) and not _private(m.src):
                    flagged.add(m.src)
                    self.add("warning", "NAT", f"Private Contact {host} received from public {m.src}",
                             "In-dialog requests (ACK, BYE, re-INVITE) will be routed to the private Contact address and fail.",
                             ["Fix Contact on the NAT edge (SBC / registrar NAT handling)."], msgs=[m], call=c)

    def _register_rules(self, c, orig):
        regs = [m for m in orig if m.is_request and m.method == "REGISTER"]
        finals = [m for m in orig if not m.is_request and m.method == "REGISTER" and m.status >= 200]
        if regs and not finals:
            self.add("critical", "Registration", f"REGISTER to {regs[0].dst} got no response",
                     f"{len(regs)} REGISTER(s) were sent by {regs[0].src} without any answer.",
                     ["Check reachability of the registrar and that the firewall allows SIP to it.", "Check the registrar address/port/transport."],
                     msgs=regs[:5], call=c)
            return
        ch = [m for m in finals if m.status in (401, 407)]
        ok = [m for m in finals if 200 <= m.status < 300]
        authd = [m for m in regs if m.h("authorization") or m.h("proxy-authorization")]
        if not ok and authd and ch and ch[-1].ts > authd[0].ts:
            self.add("critical", "Registration", "Registration authentication failed",
                     f"REGISTER with credentials was challenged again by {ch[-1].src} - wrong username/password/realm.",
                     ["Verify the registration credentials and auth username (often differs from the number).",
                      "Check the realm in the WWW-Authenticate header matches what the client is configured for."], msgs=ch[-2:], call=c)
        for f in finals:
            if f.status >= 300 and f.status not in (401, 407):
                sev, title, expl, recs = kb.RESPONSES.get(f.status, kb.GENERIC.get(f.status // 100, kb.GENERIC[4]))
                self.add("critical" if f.status in (403, 404) else sev, "Registration", f"Registration failed: {title}", expl, recs, msgs=[f], call=c)
        if ok:
            exp = ok[-1].h("expires") or param(ok[-1].h("contact"), "expires")
            c["state"] = f"Registered (expires {exp})" if exp else "Registered"

    def _options_rules(self, c, orig):
        reqs = [m for m in orig if m.is_request]
        resp = [m for m in orig if not m.is_request]
        if reqs and not resp:
            key = (reqs[0].src, reqs[0].dst)
            prev = self._opt_issues.get(key)
            if prev:  # one issue per peer, listing every unanswered keepalive
                prev["count"] += len(reqs)
                prev["msgs"].extend(m.idx for m in reqs[:3])
                prev["detail"] = (f"{key[0]} sent {prev['count']} OPTIONS in {prev['dialogs'] + 1} keepalive cycles without any response. "
                                  "CUBE/CUCM will mark the trunk/dial-peer DOWN and reject calls (often 503).")
                prev["dialogs"] += 1
                c["issues"].append(prev["id"])
                return
            iss = self.add("critical", "Keepalive", f"OPTIONS ping to {reqs[0].dst} not answered",
                           f"{reqs[0].src} sent {len(reqs)} OPTIONS without response. CUBE/CUCM will mark the trunk/dial-peer DOWN and reject calls (often 503).",
                           ["Check reachability of " + reqs[0].dst + " and that it accepts OPTIONS from this source (trusted list/ACL).",
                            "If the peer intentionally ignores OPTIONS, disable the keepalive or set it to accept any response."], msgs=reqs[:3], call=c)
            iss["count"], iss["dialogs"] = len(reqs), 1
            self._opt_issues[key] = iss
        for r in resp:
            if r.status >= 400 and r.status not in (401, 407, 405, 404, 481):
                self.add("warning", "Keepalive", f"OPTIONS answered with {r.status} {r.reason}",
                         "Depending on the keepalive configuration, an error response may mark the trunk down.",
                         ["Check which responses the keepalive treats as 'up' (CUCM: OPTIONS ping, CUBE: voice-class sip options-keepalive)."], msgs=[r], call=c)

    def _reason_rules(self, c, orig):
        for m in orig:
            for rh in m.hall("reason"):
                mm = re.search(r"Q\.850\s*;\s*cause\s*=\s*(\d+)", rh, re.I)
                if not mm:
                    continue
                cause = int(mm.group(1))
                name, sev, rec = kb.Q850.get(cause, (f"Cause {cause}", "warning", ""))
                if sev in ("ok", "info") and cause != 102:
                    continue
                self.add(sev, "Q.850 cause", f"Q.850 cause {cause}: {name}",
                         f"{m.label} from {m.src} carried Reason: {rh}", [rec] if rec else [], msgs=[m], call=c)

    # ------------------------------------------------------------------ audio rules
    def _audio_rules(self):
        if not self.streams:
            return
        by_id = {s.id: s for s in self.streams}
        for c in self.calls:
            if c["kind"] != "call" or not c.get("answer_ts"):
                continue
            inv, final = c["invite"], c["final"]
            pairs = c.get("sdp_pairs") or []
            if not pairs:
                continue
            o, a = self.msgs[pairs[-1][0]], self.msgs[pairs[-1][1]]
            # use the final negotiated pair at answer time
            for oi, ai in pairs:
                if self.msgs[ai].ts <= final.ts + 0.5:
                    o, a = self.msgs[oi], self.msgs[ai]
            oa = next((md for md in o.sdp["media"] if md["type"] == "audio"), None)
            aa = next((md for md in a.sdp["media"] if md["type"] == "audio"), None)
            if not oa or not aa or aa["port"] == 0:
                continue
            streams = [by_id[i] for i in c["streams"]]
            end = c["bye"].ts if c.get("bye") else self.msgs[-1].ts
            # side A = offerer, side B = answerer
            to_b = [s for s in streams if (s.dst, s.dport) == (aa["c"], aa["port"]) or (s.src, s.sport) == (oa["c"], oa["port"])]
            to_a = [s for s in streams if (s.dst, s.dport) == (oa["c"], oa["port"]) or (s.src, s.sport) == (aa["c"], aa["port"])]
            # any other matched streams of this call (re-INVITE / MTP / NAT)
            others = [s for s in streams if s not in to_b and s not in to_a]
            for s in others:
                if s.src in (o.src, oa["c"]) or s.dst in (a.src, aa["c"]):
                    to_b.append(s)
                else:
                    to_a.append(s)
            dur = end - final.ts
            ev = [final] + ([c["bye"]] if c.get("bye") else [])
            a_name = f"{o.src} ({oa['c']}:{oa['port']})"
            b_name = f"{a.src} ({aa['c']}:{aa['port']})"
            want_ab = aa["direction"] in ("sendrecv", "recvonly") and oa["direction"] in ("sendrecv", "sendonly")
            want_ba = aa["direction"] in ("sendrecv", "sendonly") and oa["direction"] in ("sendrecv", "recvonly")
            if dur > 2:
                if not to_b and not to_a:
                    self.add("critical", "Audio", "No audio: no RTP in either direction",
                             f"The call was up for {dur:.0f} s but no RTP to/from the negotiated addresses was captured ({a_name} ⇄ {b_name}).",
                             ["Check that the capture point is in the media path (media may flow directly between phones, bypassing this point).",
                              "Check firewall rules for the RTP port range (CUCM/phones 16384-32767) in both directions.",
                              "Check the SDP addresses are routable from each side (NAT / private IPs).",
                              "If an MTP/transcoder is involved, check it is registered and reachable."], msgs=ev, call=c)
                elif want_ab and not to_b:
                    self._one_way(c, ev, a_name, b_name, oa, dur)
                elif want_ba and not to_a:
                    self._one_way(c, ev, b_name, a_name, aa, dur)
            for s in to_b + to_a:
                self._stream_rules(s, c, end)
        for s in self.streams:
            if s.call is None:
                self._stream_rules(s, None, None)
        # RTCP: far end reporting loss (loss downstream of the capture point)
        worst = {}
        for r in self.rtcp:
            if r["fraction_lost_pct"] >= 5 and (r["from"] not in worst or worst[r["from"]]["fraction_lost_pct"] < r["fraction_lost_pct"]):
                worst[r["from"]] = r
        by_ssrc = {s.ssrc: s for s in self.streams}
        for r in worst.values():
            about = by_ssrc.get(r["ssrc"])
            call = self.calls[about.call] if about is not None and about.call is not None else None
            self.add("warning", "Audio", f"RTCP: {r['from']} reports {r['fraction_lost_pct']}% packet loss",
                     "The receiver reports loss in its RTCP receiver report - loss may be happening after the capture point.",
                     ["Check QoS (DSCP EF for RTP) end-to-end, especially WAN/VPN links and Wi-Fi.",
                      "Compare with the loss measured in this capture to locate where packets are lost."],
                     call=call, streams=[about.id] if about is not None else [], ts=r["ts"])

    def _one_way(self, c, ev, sender, receiver, sender_sdp, dur):
        iss = self.add("critical", "Audio", f"One-way audio: no RTP from {sender.split(' ')[0]}",
                 f"RTP from {receiver} reaches {sender}, but nothing was captured in the other direction "
                 f"({sender} → {receiver}) during {dur:.0f} s of call. The party at {receiver.split(' ')[0]} hears nothing.",
                 [f"Check whether {sender.split(' ')[0]} can route to the address in the other side's SDP (NAT / missing route / firewall).",
                  "If the sender is behind NAT, enable symmetric RTP / media latching on the SBC, or fix the SDP address.",
                  "Check the RTP is not blocked one way by an ACL/firewall (UDP 16384-32767).",
                  "Capture closer to the sender to confirm whether it transmits at all (mic mute, MTP or transcoder issue)."], msgs=ev, call=c)
        media_ip = lambda x: re.search(r"\((.+):\d+\)", x).group(1)  # noqa: E731
        iss["ghost"] = {"from": media_ip(sender), "to": media_ip(receiver), "ts": ev[0].ts + 0.05,
                        "label": "no RTP captured"}

    def _stream_rules(self, s, c, end):
        st = s.stats
        lbl = f"RTP {s.src}→{s.dst} ({st['codec']})"
        sid = [s.id]
        if st["duration"] < 1 and st["packets"] < 50:
            return
        if st["loss_pct"] >= 1:
            sev = "critical" if st["loss_pct"] >= 5 else "warning"
            self.add(sev, "Audio", f"Packet loss {st['loss_pct']}% on {lbl}",
                     f"{st['lost']} of {st['expected']} packets lost. >1% loss is audible with G.711, >5% makes speech choppy/robotic.",
                     ["Check interface errors / drops and congestion on the path (WAN, VPN, Wi-Fi).",
                      "Apply QoS: mark RTP DSCP EF (46) at the source and honour it on every hop; prioritise voice in the LLQ.",
                      "Compare captures on both ends to locate the lossy segment."], call=c, streams=sid, ts=st["start"])
        if st["jitter_mean"] > 30 or st["jitter_max"] > 80:
            sev = "critical" if st["jitter_mean"] > 60 else "warning"
            self.add(sev, "Audio", f"High jitter on {lbl} (mean {st['jitter_mean']} ms, max {st['jitter_max']} ms)",
                     "Jitter beyond the jitter-buffer size causes late packets to be discarded (heard as clipping).",
                     ["Prioritise voice with QoS (EF/LLQ) and avoid congested links.",
                      "Check for Wi-Fi roaming, CPU-bound softphones, or VPN/SD-WAN re-routing.",
                      "Consider adaptive jitter buffers on gateways/endpoints."], call=c, streams=sid, ts=st["start"])
        if st["delta_max"] > 250 and st["duration"] > 2:
            self.add("warning", "Audio", f"Audio gap of {st['delta_max']:.0f} ms on {lbl}",
                     "A gap between RTP packets that long is heard as a drop-out.",
                     ["Look at what happened at that moment (re-INVITE, network event, Wi-Fi roam).",
                      "Check for silence suppression / VAD on the sender - it creates intentional gaps (disable VAD for clarity)."],
                     call=c, streams=sid, ts=st["delta_max_ts"])
        if st["mos"] < 3.6 and st["duration"] > 2:
            sev = "critical" if st["mos"] < 3.1 else "warning"
            self.add(sev, "Audio", f"Low estimated MOS {st['mos']} on {lbl}",
                     f"E-model estimate (R={st['r']}) based on codec, loss and jitter. 4.0+ good, 3.6 fair, below 3.1 poor.",
                     ["Fix the underlying loss/jitter first; consider a more robust codec (G.722/Opus with PLC) on lossy links."],
                     call=c, streams=sid, ts=st["start"])
        if s.negotiated:
            bad = [int(p) for p in st["pts"] if int(p) not in s.negotiated and st["pt_names"].get(p) not in ("CN", "TELEPHONE-EVENT")]
            if bad:
                self.add("warning", "Audio", f"Unexpected RTP payload type {bad} on {lbl}",
                         "The stream uses a payload type not negotiated in SDP - the receiver may discard it (no audio).",
                         ["Check codec negotiation and dynamic payload type mapping (e.g. telephone-event 101 vs 96) on both sides."],
                         call=c, streams=sid, ts=st["start"])
        lvl = st.get("level")
        if lvl and lvl["silent_pct"] > 95 and st["duration"] > 4:
            self.add("warning", "Audio", f"RTP flows but carries silence: {lbl}",
                     f"{lvl['silent_pct']}% of the stream is below -55 dBov - packets arrive but nobody can be heard "
                     "(muted mic, wrong audio device, or a transcoder/MTP producing silence).",
                     ["Check mute state and audio device on the sending endpoint.",
                      "If the stream passes an MTP/transcoder/conference bridge, check that resource.",
                      "Listen to the stream with the play button to confirm."], call=c, streams=sid, ts=st["start"])
        if st["out_of_order"] > 5:
            self.add("info", "Audio", f"{st['out_of_order']} out-of-order RTP packets on {lbl}",
                     "Packets arrive out of order - often load-balanced/multipath links.", ["Check ECMP / SD-WAN per-packet load balancing."],
                     call=c, streams=sid, ts=st["start"])
        if _private(s.dst) and _is_ip(s.src) and not _private(s.src):
            self.add("critical", "NAT", f"RTP sent to private address {s.dst}: {lbl}",
                     f"{s.src} (public) sends media to {s.dst}:{s.dport}, a private address taken from the far end's SDP. "
                     "It is not routable across the Internet, so the far end hears nothing (one-way audio).",
                     ["Fix the SDP address on the NAT side: SBC/ALG must replace the private c= address with the public one.",
                      "Or enable symmetric RTP / media latching so media is returned to the address RTP is received from "
                      "(CUBE: 'media flow-around' off + NAT settings; most ITSP SBCs: 'latching').",
                      "For remote phones, use Expressway/MRA or a VPN instead of plain NAT."],
                     call=c, streams=sid, ts=st["start"])
        if getattr(s, "nat", False):
            self.add("info", "NAT", f"RTP address differs from SDP for {lbl}",
                     "The stream matched the call only by port: the IP in the SDP is not the IP RTP actually uses (NAT).",
                     ["Make sure the far end uses symmetric RTP / latching, otherwise expect one-way audio."], call=c, streams=sid, ts=st["start"])
        if c is not None and end and c.get("bye") and end - st["end"] > 5 and st["duration"] > 1:
            self.add("warning", "Audio", f"Media stopped {end - st['end']:.0f} s before the call ended: {lbl}",
                     "RTP stopped while the call stayed up - users hear silence, and many devices clear the call on media inactivity.",
                     ["Check what happened when media stopped (re-INVITE to another address, network failure, hold).",
                      "Check for a mid-call re-INVITE that moved media to an MTP/another IP that is unreachable."],
                     call=c, streams=sid, ts=st["end"])

    # ------------------------------------------------------------------ dial-peer / CCAPI debugs
    def _gateway_rules(self):
        self.gateway = self.notes["gateway"]
        for n, g in enumerate(self.gateway):
            g["id"] = n
            worst = 3
            for sev, title, detail, recs in diagnose(g):
                iss = self.add(sev, "Dial-peer / CCAPI", title, detail, recs, ts=g["start"])
                iss["gw"] = n
                worst = min(worst, SEV_ORDER[sev])
            g["worst"] = ["critical", "warning", "info", "ok"][worst]

    # ------------------------------------------------------------------ related legs
    def _related(self):
        calls = [c for c in self.calls if c["kind"] == "call"]
        parent = {c["id"]: c["id"] for c in calls}

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def digits(s):
            d = re.sub(r"\D", "", s or "")
            return d[-7:] if len(d) >= 4 else None

        for i, a in enumerate(calls):
            for b in calls[i + 1:]:
                if b["start"] - a["start"] > 10:
                    break
                same_sid = a["session_id"] and b["session_id"] and a["session_id"] == b["session_id"]
                same_num = digits(a["to"]) and digits(a["to"]) == digits(b["to"])
                other_pair = {a["caller"], a["callee"]} != {b["caller"], b["callee"]}
                if same_sid or (same_num and other_pair):
                    parent[find(b["id"])] = find(a["id"])
        groups = {}
        for c in calls:
            groups.setdefault(find(c["id"]), []).append(c["id"])
        for root, ids in groups.items():
            if len(ids) > 1:
                for i in ids:
                    self.calls[i]["related"] = ids

    # ------------------------------------------------------------------ result
    def result(self):
        self.issues.sort(key=lambda x: (SEV_ORDER[x["severity"]], x["ts"] or 0))
        remap = {iss["id"]: i for i, iss in enumerate(self.issues)}
        for i, iss in enumerate(self.issues):
            iss["id"] = i
        calls_out = []
        for c in self.calls:
            c["issues"] = sorted(remap[i] for i in c["issues"])
            sev = min((SEV_ORDER[self.issues[i]["severity"]] for i in c["issues"]), default=3)
            out = {k: v for k, v in c.items() if not k.startswith("_") and k not in ("invite", "first_invite", "final", "bye")}
            out["worst"] = ["critical", "warning", "info", "ok"][sev]
            out["codec"] = None
            calls_out.append(out)
        streams_out = []
        for s in self.streams:
            d = dict(s.stats)
            d.update({"id": s.id, "src": s.src, "sport": s.sport, "dst": s.dst, "dport": s.dport,
                      "ssrc": f"0x{s.ssrc:08X}", "call": s.call, "issues": [i["id"] for i in self.issues if s.id in i["streams"]]})
            streams_out.append(d)
            if s.call is not None and not calls_out[s.call]["codec"]:
                calls_out[s.call]["codec"] = s.stats["codec"]
        for c in calls_out:
            if not c["codec"]:
                for m in (self.msgs[i] for i in c["msgs"]):
                    if m.sdp and not m.is_request and m.status < 300 and m.method == "INVITE":
                        md = next((x for x in m.sdp["media"] if x["type"] == "audio"), None)
                        if md and md["codecs"]:
                            c["codec"] = short_codec(md["codecs"][0])
        eps = {}
        for ip, e in self.endpoints.items():
            eps[ip] = {"ip": ip, "ua": e["ua"], "ports": sorted(p for p in e["ports"] if p), "count": e["count"], "private": e["private"]}
        sev_count = {k: sum(1 for i in self.issues if i["severity"] == k) for k in ("critical", "warning", "info")}
        call_list = [c for c in calls_out if c["kind"] == "call"]
        moses = [s["mos"] for s in streams_out if s["duration"] > 2]
        times = [m.ts for m in self.msgs] + [t for g in self.gateway for t in (g["start"], g["end"])]
        t0, t1 = (min(times), max(times)) if times else (0, 0)
        summary = {
            "messages": len(self.msgs), "dialogs": len(calls_out), "calls": len(call_list),
            "answered": sum(1 for c in call_list if c.get("answer_ts")),
            "failed": sum(1 for c in call_list if c["status"] and c["status"] >= 300 and c["status"] not in (487, 486)),
            "streams": len(streams_out), "issues": sev_count,
            "mos_min": min(moses) if moses else None, "mos_avg": round(sum(moses) / len(moses), 2) if moses else None,
            "start": t0, "end": t1, "gateway": len(self.gateway),
            "start_text": dt.datetime.fromtimestamp(t0).strftime("%Y-%m-%d %H:%M:%S") if t0 > 86400 * 365 else "",
            "time_only": 0 < t0 < 86400 * 2 or (self.notes["text"] and not self.notes["pcap"] and t0 < 86400 * 2),
            "has_pcap": self.notes["pcap"], "has_text": self.notes["text"], "errors": self.notes["errors"],
        }
        return {"version": VERSION, "generated": dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
                "sources": self.origins, "summary": summary, "endpoints": eps,
                "messages": [m.to_dict() for m in self.msgs], "calls": calls_out, "streams": streams_out,
                "issues": self.issues, "rtcp": self.rtcp[:500], "gateway": self.gateway}


def analyse(sources):
    a = Analysis(sources)
    res = a.run()
    return a, res
