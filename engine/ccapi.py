"""Parse CUBE/IOS 'debug voip ccapi inout' and 'debug voip dialpeer inout' into gateway call attempts
(incoming dial-peer, outgoing dial-peers, call progress, disconnect cause) and detect problems.

Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
"""
import re

from . import kb
from .textlog import _ts

# //<callid>/<GUID>/<MODULE>/<function>:   (older IOS omits nothing but may add text after the colon)
HEADER = re.compile(r"//(-?\d+)/([0-9A-Fa-fx]{12})/(CCAPI|DPM)/(\w+):?(.*)$")
STAMP = re.compile(r"^\s*(?:\d+:\s*)?\*?(?:[A-Z][a-z]{2} +\d{1,2}(?: +\d{4})? +|\d{4}[-/]\d\d[-/]\d\d[ T])?\d{1,2}:\d\d:\d\d(?:\.\d+)?(?: [A-Z]{2,5})?:?")
OTHER = re.compile(r"//-?\d+/[0-9A-Fa-fx]{12}/|%[A-Z0-9_]+-\d-[A-Z0-9_]+:|^(?:SIP/2\.0|[A-Z]{3,10} sips?:)")

WINDOW = 5.0  # seconds: entries without a GUID are joined to an attempt this recent


def _entries(text):
    out, cur = [], None
    for n, line in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        m = HEADER.search(line)
        if m:
            guid = m.group(2)
            cur = {"ts": _ts(line[:m.start()]), "cid": int(m.group(1)), "guid": None if "x" in guid.lower() else guid.upper(),
                   "module": m.group(3), "func": m.group(4), "body": [m.group(5).strip()] if m.group(5).strip() else [],
                   "line": n}
            out.append(cur)
        elif cur is not None:
            if not line.strip() or OTHER.search(line):
                cur = None
                continue
            stamp = STAMP.match(line)
            if stamp:  # some collectors prefix every line with a timestamp
                line = line[stamp.end():][1:]
                # a stamped line belongs to this entry only if it is indented or an obvious continuation
                if not re.match(r"\s|:|confID|cc_", line):
                    cur = None
                    continue
            cur["body"].append(line.strip())
    last = 0.0
    for e in out:
        if e["ts"] is None:
            e["ts"] = last + 0.001
        last = e["ts"]
        e["text"] = " ".join(e["body"])
    return out


def _find(text, pattern):
    m = re.search(pattern, text)
    return m.group(1).strip() if m else None


def _number(text, key):
    v = _find(text, key + r"=\s*(?:sips?:|tel:)?([+*#0-9A-Za-z._-]*)")
    return v or None


def _new(e):
    return {"guid": e["guid"], "cids": [], "calling": None, "called": None, "calling_out": None, "called_out": None,
            "in_dp": None, "in_rule": None, "out_dps": [], "tried": [], "legs": [], "no_match": False, "setup": False,
            "outbound": False, "proceeding": False, "alerted": False, "connected": False, "cause": None,
            "cause_from": None, "start": e["ts"], "end": e["ts"], "events": []}


def _pick(attempts, e, calling, called, incoming_start):
    """Which attempt does this entry belong to? GUID first, then call id, then numbers/time."""
    if e["guid"]:
        for a in reversed(attempts):
            if a["guid"] == e["guid"]:
                return a
    if e["cid"] >= 0:
        for a in reversed(attempts):
            if e["cid"] in a["cids"]:
                return a
    for a in reversed(attempts):
        if e["ts"] - a["end"] > WINDOW:
            continue
        if e["guid"] and a["guid"]:
            continue
        if incoming_start and (a["setup"] or a["in_dp"] is not None):
            continue  # a second incoming lookup is a new call
        nums = {a["calling"], a["called"], a["calling_out"], a["called_out"]} - {None}
        if (called and called in nums) or (not called and (not calling or calling in nums)):
            return a
        if not e["guid"] and called and a["outbound"] is False and a["in_dp"] is not None and not a["out_dps"]:
            return a  # outbound lookup with a translated number
    return None


def _apply(a, e):
    t, fn = e["text"], e["func"]
    calling = _number(t, "Calling Number")
    called = _number(t, "Called Number")
    note = None

    if e["cid"] >= 0 and e["cid"] not in a["cids"]:
        a["cids"].append(e["cid"])
    if e["guid"] and not a["guid"]:
        a["guid"] = e["guid"]

    if e["module"] == "DPM":
        incoming = "Incoming" in fn
        dp = _find(t, r"Incoming Dial-peer=(\d+)")
        if dp is not None:
            a["in_dp"] = int(dp)
            a["in_rule"] = _find(t, r"after (DP_MATCH_\w+)") or a["in_rule"]
            note = f"Incoming dial-peer {dp}" + (f" ({a['in_rule']})" if a["in_rule"] else "")
        tags = [int(x) for x in re.findall(r"Dial-peer Tag=(\d+)", t)]
        if tags:
            a["out_dps"] = tags
            a["no_match"] = False
            note = "Outgoing dial-peer match list: " + ", ".join(map(str, tags))
        elif not incoming and re.search(r"NO_MATCH|Result=(?:Fail\w*)?\(?-1", t):
            a["no_match"] = True
            note = "No outgoing dial-peer matched " + (called or a["called_out"] or a["called"] or "")
        elif incoming and re.search(r"NO_MATCH", t):
            a["in_dp"] = 0 if a["in_dp"] is None else a["in_dp"]
            note = "No incoming dial-peer matched"
        if incoming:
            a["calling"] = a["calling"] or calling
            a["called"] = a["called"] or called
        else:
            a["called_out"] = called or a["called_out"]
    else:
        inbound_setup = fn.startswith("cc_api_call_setup_ind")
        if inbound_setup:
            a["setup"] = True
            a["calling"] = calling or a["calling"]
            a["called"] = called or a["called"]
            dp = _find(t, r"Incoming Dial-peer=(\d+)")
            if dp is not None:
                a["in_dp"] = int(dp)
            note = f"Call setup received: {a['calling'] or '?'} -> {a['called'] or '?'}"
        elif fn in ("ccCallSetupRequest", "ccIFCallSetupRequestPrivate", "ccIFCallSetupRequest_event", "ccCallSetupContext"):
            a["outbound"] = True
            a["calling_out"] = calling or a["calling_out"]
            a["called_out"] = called or a["called_out"]
            dp = _find(t, r"Outgoing Dial-peer=(\d+)")
            if dp is not None and (not a["tried"] or a["tried"][-1] != int(dp)):
                a["tried"].append(int(dp))
                a["legs"].append({"dp": int(dp), "cause": None})
                note = f"Outbound setup on dial-peer {dp}"
        elif fn == "cc_api_call_proceeding":
            a["proceeding"], note = True, "Proceeding"
        elif fn in ("cc_api_call_alert", "cc_api_call_cut_progress"):
            a["alerted"], note = True, "Alerting" if fn.endswith("alert") else "Progress (early media)"
        elif fn == "cc_api_call_connected":
            a["connected"], note = True, "Connected"
        elif fn in ("cc_api_call_disconnected", "ccCallDisconnect"):
            cause = _find(t, r"Cause Value=(\d+)")
            if cause is not None:
                remote = fn == "cc_api_call_disconnected"
                who = "received from a call leg" if remote else "set by the gateway"
                # the first cause seen on each dial-peer attempt is the real one; later legs only echo it
                leg = a["legs"][-1] if a["legs"] else None
                if leg is not None and leg["cause"] is None:
                    leg["cause"] = int(cause)
                    if not a["connected"] or a["cause"] is None:
                        a["cause"], a["cause_from"] = int(cause), who
                elif a["cause"] is None:
                    a["cause"], a["cause_from"] = int(cause), who
                note = f"Disconnect, cause {cause} ({kb.Q850.get(int(cause), ('unknown',))[0]}), {who}"

    a["end"] = e["ts"]
    a["events"].append({"ts": e["ts"], "line": e["line"], "module": e["module"], "func": fn, "cid": e["cid"],
                        "note": note, "text": "\n".join(e["body"])[:4000]})


def parse_gateway(text, origin=""):
    """Return the list of gateway call attempts found in a debug log."""
    attempts = []
    for e in _entries(text):
        calling = _number(e["text"], "Calling Number")
        called = _number(e["text"], "Called Number")
        incoming_start = e["module"] == "DPM" and "Incoming" in e["func"] and bool(calling or called) \
            and "Result=" not in e["text"]
        a = _pick(attempts, e, calling, called, incoming_start)
        # the CCAPI setup indication that follows the incoming lookup must join it, not start again
        if a is None and e["func"].startswith(("cc_api_display_ie", "cc_api_call_setup")):
            a = next((x for x in reversed(attempts) if not x["setup"] and e["ts"] - x["end"] <= WINDOW
                      and x["guid"] in (None, e["guid"])), None)
        if a is None:
            if not (e["guid"] or calling or called):
                continue  # housekeeping (feature VSA etc.) with nothing to attach it to
            a = _new(e)
            a["origin"] = origin
            attempts.append(a)
        _apply(a, e)
    _evidence(text, attempts)
    return attempts


# ---------------------------------------------------------------------- rules
CAUSE_HELP = {
    1: ["Check the dial-peer 'destination-pattern' and any 'voice translation-rule' - the far end does not know this number.",
        "Test with 'show dialplan number <number>' and 'test voice translation-rule <n> <number>'."],
    3: ["Check IP routing to the 'session target' of the outgoing dial-peer."],
    21: ["Check the calling number (CLI) presented to the provider and any call-block / COR configuration."],
    28: ["Fix the digits sent: check translation profiles, 'forward-digits' / 'prefix' and the ISDN type/plan."],
    34: ["Check 'max-conn' on the dial-peers and free channels on the trunk ('show call active voice brief')."],
    38: ["Check the trunk: 'show sip-ua status registrar', OPTIONS keepalive state ('show dial-peer voice summary'), PRI layer 1/2."],
    41: ["Check the next hop answers SIP ('debug ccsip messages'); check the dial-peer is not busied out."],
    47: ["Check DSP / transcoder / CUBE session resources: 'show voice dsp group all', 'show sccp ccm group', CAC limits."],
    57: ["Check the bearer capability / COR configuration on the dial-peers."],
    63: ["Check codec and DTMF configuration on both dial-peers ('voice class codec')."],
    65: ["Codec mismatch: compare 'codec' / 'voice class codec' on both dial-peers, or add a transcoder."],
    88: ["Codec or media mismatch: compare 'codec' and 'dtmf-relay' on both dial-peers."],
    102: ["A timer expired: check signalling reaches the next hop and responses come back (ACL, firewall, 'bind' source interface)."],
    127: ["Interworking failure: collect 'debug ccsip messages' for the far leg to see the real SIP response."],
}


def diagnose(a):
    """Return [(severity, title, detail, recommendations)] for one attempt and set a['state']."""
    out = []
    num = a["called_out"] or a["called"] or "?"
    who = f"{a['calling'] or '?'} -> {a['called'] or num}"

    if a["connected"]:
        a["state"] = "Connected" if a["cause"] in (None, 16) else f"Connected, then cause {a['cause']}"
    elif a["cause"] is not None:
        a["state"] = f"Failed, cause {a['cause']}"
    elif a["no_match"]:
        a["state"] = "No outgoing dial-peer"
    elif a["alerted"]:
        a["state"] = "Ringing (log ends)"
    elif a["setup"] or a["outbound"]:
        a["state"] = "Setup (log ends)"
    else:
        a["state"] = "Dial-peer lookup only"

    if a["in_dp"] == 0:
        out.append(("critical", f"Incoming call matched default dial-peer 0 ({who})",
                    "No configured inbound dial-peer matched, so IOS uses dial-peer 0: no codec preference, DTMF relay, "
                    "VAD or binding settings of yours apply.",
                    ["Add an inbound dial-peer for this leg with 'incoming called-number', 'incoming uri via' or 'answer-address'.",
                     "For SIP trunks prefer 'incoming uri via <tag>' so the match depends on the peer's address."]))
    if a["no_match"] and not a["out_dps"] and not a["connected"]:
        out.append(("critical", f"No outgoing dial-peer matches {num}",
                    f"The dial-peer lookup for {who} returned no match, so the gateway rejects the call (usually cause 1 / SIP 404).",
                    [f"Run 'show dialplan number {num}' and check 'destination-pattern' on the outbound dial-peers.",
                     "Check the translation profile on the inbound dial-peer / trunk has not changed the number unexpectedly.",
                     "Check 'show dial-peer voice summary': the dial-peer must be admin up and operationally up."]))
    if len(a["tried"]) > 1:
        ok = a["connected"]
        out.append(("warning" if ok else "critical",
                    f"Dial-peer hunting: tried {', '.join(map(str, a['tried']))} for {num}",
                    ("The call connected only after failover from the first dial-peer." if ok else
                     "The gateway hunted through several dial-peers and none completed the call."),
                    [f"Find out why dial-peer {a['tried'][0]} fails: trunk state, OPTIONS keepalive, far-end response.",
                     "Check 'preference' and 'huntstop' give the order you intend."]))
    if len(a["out_dps"]) > 1 and len(a["tried"]) <= 1:
        out.append(("info", f"{len(a['out_dps'])} outgoing dial-peers match {num}: {', '.join(map(str, a['out_dps']))}",
                    "Selection follows longest match, then 'preference', then random order.",
                    ["If only one should be used, set 'preference' or make the destination-patterns more specific."]))
    failed = [(l["dp"], l["cause"]) for l in a["legs"] if l["cause"] not in (None, 16)]
    if not failed and a["cause"] not in (None, 16):
        failed = [(None, a["cause"])]
    for dp, c in failed:
        name, sev, advice = kb.Q850.get(c, ("Unknown cause", "warning", ""))
        sev = "info" if sev == "ok" else sev
        recs = CAUSE_HELP.get(c) or ([advice] if advice else [])
        out.append((sev, f"Disconnect cause {c}: {name}" + (f" on dial-peer {dp}" if dp else "") + f" ({who})",
                    ("The call dropped after it had connected." if a["connected"] else "The call failed before it connected."), recs))
    if a["called"] and a["called_out"] and a["called"] != a["called_out"]:
        out.append(("info", f"Called number changed: {a['called']} -> {a['called_out']}",
                    "Digit manipulation was applied between the incoming and outgoing leg.",
                    ["Confirm this is the number the far end expects."]))
    return a.get("evidence", []) + out


# ------------------------------------------------- reasons behind the cause code
GUID_RE = re.compile(r"//-?\d+/([0-9A-Fa-f]{12})/")


def _evidence(text, attempts):
    # Attach SIP/TLS/DNS error lines logged during each call, which say why it failed.
    if not attempts:
        return
    lines = text.replace("\r\n", "\n").split("\n")
    found = {}  # (attempt index, key) -> data
    ts, guid = None, None
    local_in = {}  # peer -> local address the peer's TLS/TCP connection arrived on
    host, sans = None, []

    def owner():
        if guid:
            for n in range(len(attempts) - 1, -1, -1):
                if attempts[n]["guid"] == guid:
                    return n
        for n in range(len(attempts) - 1, -1, -1):
            if ts is not None and attempts[n]["start"] - 1 <= ts <= attempts[n]["end"] + 1:
                return n
        return None

    def hit(key, **data):
        n = owner()
        if n is not None:
            d = found.setdefault((n, key), {"peers": []})
            peer = data.pop("peer", None)
            if peer and peer not in d["peers"]:
                d["peers"].append(peer)
            d.update(data)

    for line in lines:
        if "/CUBE_VT/" in line or "Cover Buffer" in line:
            continue  # per-call buffer repeats the log, often in another time zone
        if STAMP.match(line):
            ts = _ts(line)
            g = GUID_RE.search(line)
            guid = g.group(1).upper() if g else None
        m = re.search(r"sip_tcp_tls_handshake_success: TLS handshake success - remote_addr=([\d.]+).*?local_addr=([\d.]+)", line)
        if m:
            local_in[m.group(1)] = m.group(2)
        m = re.search(r"sipSPITransportSendMessage: msg=\S+, addr=([\d.]+), .*?local_addr=([\d.]+), is_req=0", line)
        if m and local_in.get(m.group(1), m.group(2)) != m.group(2):
            hit("bind", peer=m.group(1), inside=m.group(2), outside=local_in[m.group(1)])
        m = re.search(r"Destination hostname configured is (\S+)", line)
        if m:
            host, sans = m.group(1), []
        m = re.search(r"ccsip_tls_print_san_list_from_cert: (?!Subject)(\S+)\s*$", line)
        if m:
            sans.append(m.group(1))
        m = re.search(r"Peer certificate identity check failed.*?remote_addr=([\d.]+)", line)
        if m:
            hit("certname", peer=m.group(1), host=host, sans=list(sans))
        m = re.search(r"TLS handshake failure - remote_addr=([\d.]+)", line)
        if m:
            hit("tls", peer=m.group(1))
        m = re.search(r"DNS Query for (\S+) failed", line)
        if m:
            hit("dns", peer=m.group(1))
        m = re.search(r"Send Error to ([\d.]+:\d+) for transport (.+?)\s*$", line)
        if m:
            hit("send", peer=m.group(1), transport=m.group(2))
        if "SRTP session creation failed" in line:
            hit("srtp")

    for (n, key), d in found.items():
        peers = ", ".join(d["peers"])
        if key == "bind":
            item = ("critical", f"SIP replies to {peers} leave from {d['inside']}, but the request arrived on {d['outside']}",
                    f"The gateway cannot reuse the peer's connection and tries to open a new one from {d['inside']}, so "
                    "100/18x/200 responses can be queued and never delivered. The far end sees no answer.",
                    ["Bind signalling and media of the inbound leg to the outside interface: 'voice-class sip bind control "
                     "source-interface <outside>' and 'bind media ...' on the inbound dial-peer or its voice class tenant.",
                     "Check which inbound dial-peer matched and that it carries that tenant / bind ('show dialplan incall sip ...')."])
        elif key == "certname":
            names = d.get("sans") or []
            item = ("critical", f"TLS certificate name check failed for {d.get('host') or peers}",
                    f"The certificate from {peers} does not list the configured destination name"
                    + (f". Names in the certificate: {', '.join(names[:4])}" + (" ..." if len(names) > 4 else "") if names else "") + ".",
                    ["Make the name the gateway validates match the certificate: add it with 'cn-san <n> <name>' in the "
                     "'voice class tls-profile' used by this trunk, or use a session target that the certificate covers.",
                     "Confirm the exact command for your IOS XE release before changing production."])
        elif key == "tls":
            if (n, "certname") in found:
                continue
            item = ("critical", f"TLS handshake failed with {peers}", "The secure connection was never established.",
                    ["Check the trustpoint holds the peer's CA chain, the clock is right and TLS version / ciphers match."])
        elif key == "dns":
            item = ("warning" if (n, "certname") in found else "critical", f"DNS lookup failed for {peers}",
                    "The gateway had no usable address for this destination at that moment.",
                    ["Check 'ip name-server' and 'show hosts'; if every address was already tried and rejected, fix that first."])
        elif key == "send":
            if (n, "certname") in found:
                continue
            item = ("critical", f"SIP message could not be sent to {peers} ({d.get('transport')})",
                    "The transport connection failed or timed out, so the message never left the gateway.",
                    ["Check firewall rules for that address and port in the direction the gateway opens the connection.",
                     "For TLS, check the handshake completes (certificate, trustpoint, ciphers)."])
        else:
            item = ("warning", "SRTP session creation failed",
                    "The gateway logged that it could not set up SRTP on a leg; if audio is missing, start here.",
                    ["Check 'srtp' settings, crypto suites on both legs and SRTP-RTP interworking (DSP/CUBE support)."])
        attempts[n].setdefault("evidence", []).append(item)
