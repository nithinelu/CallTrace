//! Correlate SIP messages into dialogs/calls, match RTP streams, detect issues and recommend fixes.
use crate::capture::{is_capture, read_capture, Udp};
use crate::ccapi::{diagnose, parse_gateway, Attempt};
use crate::rtp::{self, Stream};
use crate::sipmsg::{param, parse_uri, parse_via, short_codec, Msg, Sdp};
use crate::textlog::parse_text;
use crate::util::{pf, round};
use crate::{kb, re};
use chrono::TimeZone;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;

pub const VERSION: &str = "1.1";

pub enum Source {
    File(PathBuf),
    Bytes { name: String, data: Vec<u8> },
    Text { name: String, text: String },
}

fn sev_order(s: &str) -> u8 {
    match s {
        "critical" => 0,
        "warning" => 1,
        "info" => 2,
        _ => 3,
    }
}

/// RFC 1918 / CGNAT / loopback / link-local only (documentation ranges count as public).
fn private(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            let o = a.octets();
            a.is_private() || a.is_loopback() || a.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        Ok(IpAddr::V6(a)) => {
            let s = a.segments()[0];
            a.is_loopback() || s & 0xfe00 == 0xfc00 || s & 0xffc0 == 0xfe80
        }
        Err(_) => false,
    }
}

fn is_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

fn tag(v: &str) -> Option<String> {
    param(v, "tag")
}

#[derive(Serialize, Clone)]
struct Ghost {
    from: String,
    to: String,
    ts: f64,
    label: &'static str,
}

#[derive(Serialize, Clone)]
struct Issue {
    id: usize,
    severity: &'static str,
    category: &'static str,
    title: String,
    detail: String,
    recommendations: Vec<String>,
    msgs: Vec<usize>,
    call: Option<usize>,
    streams: Vec<usize>,
    ts: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ghost: Option<Ghost>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gw: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dialogs: Option<usize>,
}

#[derive(Default)]
struct Call {
    id: usize,
    call_id: String,
    kind: &'static str,
    method: String,
    from: String,
    from_display: String,
    to: String,
    ruri: String,
    caller: String,
    callee: String,
    start: f64,
    end: f64,
    ms: Vec<usize>,
    issues: Vec<usize>,
    streams: Vec<usize>,
    state: String,
    status: Option<u32>,
    related: Option<Vec<usize>>,
    session_id: Option<String>,
    // non-INVITE dialogs
    requests: usize,
    // calls
    invite: usize,
    first_invite: usize,
    fin: Option<usize>,
    bye: Option<usize>,
    pdd_ms: Option<i64>,
    setup_ms: Option<i64>,
    answer_ts: Option<f64>,
    hangup_by: Option<&'static str>,
    duration: Option<f64>,
    agents: Vec<(String, String)>,
    sdp_pairs: Option<Vec<(usize, usize)>>,
}

struct Endpoint {
    ip: String,
    ua: String,
    ports: BTreeSet<u32>,
    count: usize,
    private: bool,
}

#[derive(Default)]
struct Input {
    msgs: Vec<Msg>,
    udp: Vec<Udp>,
    gateway: Vec<Attempt>,
    tls_flows: BTreeSet<String>,
    ws_flows: u64,
    pcap: bool,
    text: bool,
    errors: Vec<String>,
    origins: Vec<Value>,
}

fn decode_text(raw: &[u8]) -> String {
    if raw.starts_with(&[0xff, 0xfe]) || raw.starts_with(&[0xfe, 0xff]) {
        let le = raw[0] == 0xff;
        let units: Vec<u16> = raw[2..].chunks_exact(2)
            .map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        return String::from_utf16_lossy(&units);
    }
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => raw.iter().map(|&b| b as char).collect(),
    }
}

fn add_text(inp: &mut Input, name: &str, text: &str) {
    inp.msgs.extend(parse_text(text, name));
    inp.gateway.extend(parse_gateway(text, name));
    inp.text = true;
    inp.origins.push(json!({"name": name, "type": "text"}));
}

fn add_bytes(inp: &mut Input, name: &str, raw: &[u8]) {
    if !is_capture(raw) {
        return add_text(inp, name, &decode_text(raw));
    }
    match read_capture(raw) {
        Err(e) => inp.errors.push(format!("{name}: {e}")),
        Ok(mut cap) => {
            for m in &mut cap.sip {
                m.origin = name.to_string();
            }
            inp.origins.push(json!({"name": name, "type": "capture", "frames": cap.frames}));
            inp.msgs.append(&mut cap.sip);
            inp.udp.append(&mut cap.udp);
            inp.pcap = true;
            inp.ws_flows += cap.ws_flows;
            inp.tls_flows.append(&mut cap.tls_flows);
        }
    }
}

fn load(sources: &[Source]) -> Result<Input, String> {
    let mut inp = Input::default();
    for src in sources {
        match src {
            Source::Text { name, text } => add_text(&mut inp, name, text),
            Source::Bytes { name, data } => add_bytes(&mut inp, name, data),
            Source::File(path) => {
                let name = path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
                let raw = std::fs::read(path).map_err(|e| format!("{name}: {e}"))?;
                add_bytes(&mut inp, &name, &raw);
            }
        }
    }
    Ok(inp)
}

struct Analysis {
    msgs: Vec<Msg>,
    issues: Vec<Issue>,
    calls: Vec<Call>,
    streams: Vec<Stream>,
    rtcp: Vec<rtp::Report>,
    dup_capture: usize,
    /// (src, dst) -> issue id of the unanswered OPTIONS keepalive
    opt_issues: HashMap<(String, String), usize>,
}

impl Analysis {
    // ------------------------------------------------------------------ issues
    #[allow(clippy::too_many_arguments)]
    fn add(&mut self, sev: &'static str, cat: &'static str, title: impl Into<String>, detail: impl Into<String>,
           recs: &[&str], msgs: &[usize], call: Option<usize>, streams: &[usize], ts: Option<f64>) -> usize {
        let id = self.issues.len();
        let ts = ts.or_else(|| msgs.first().map(|&i| self.msgs[i].ts));
        self.issues.push(Issue {
            id, severity: sev, category: cat, title: title.into(), detail: detail.into(),
            recommendations: recs.iter().map(|s| s.to_string()).collect(), msgs: msgs.to_vec(), call,
            streams: streams.to_vec(), ts, ghost: None, gw: None, count: None, dialogs: None,
        });
        if let Some(c) = call {
            self.calls[c].issues.push(id);
        }
        id
    }

    fn dedupe(&mut self) {
        let mut seen: HashMap<(String, String, String), f64> = HashMap::new();
        let mut out = Vec::new();
        for m in std::mem::take(&mut self.msgs) {
            let k = (m.src.clone(), m.dst.clone(), m.raw.clone());
            if seen.get(&k).is_some_and(|t| (m.ts - t).abs() < 0.002) {
                self.dup_capture += 1;
                continue;
            }
            seen.insert(k, m.ts);
            out.push(m);
        }
        for (i, m) in out.iter_mut().enumerate() {
            m.idx = i;
        }
        self.msgs = out;
    }

    fn retrans(&mut self) {
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut count: HashMap<usize, u32> = HashMap::new();
        for i in 0..self.msgs.len() {
            let m = &self.msgs[i];
            let via = parse_via(m.h("via"));
            let k = if m.is_request {
                format!("q\0{}\0{}\0{:?}\0{}\0{}\0{}", m.call_id(), m.h("cseq"), via.branch, m.src, m.dst, m.method)
            } else {
                format!("r\0{}\0{}\0{:?}\0{}\0{:?}\0{}\0{}", m.call_id(), m.h("cseq"), via.branch, m.status, tag(m.h("to")), m.src, m.dst)
            };
            match seen.get(&k) {
                Some(&first) => {
                    let n = count.entry(first).or_insert(0);
                    *n += 1;
                    self.msgs[i].retrans = *n;
                    self.msgs[i].first_of = Some(first);
                }
                None => {
                    seen.insert(k, i);
                }
            }
        }
    }

    // ------------------------------------------------------------------ dialogs
    fn dialogs(&mut self) {
        let mut order: Vec<String> = Vec::new();
        let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
        for m in &self.msgs {
            let cid = if m.call_id().is_empty() { format!("nocallid-{}", m.idx) } else { m.call_id().to_string() };
            groups.entry(cid.clone()).or_insert_with(|| {
                order.push(cid);
                Vec::new()
            }).push(m.idx);
        }
        for cid in order {
            let ms = groups.remove(&cid).unwrap_or_default();
            let first = &self.msgs[ms.iter().copied().find(|&i| self.msgs[i].is_request).unwrap_or(ms[0])];
            let method = if first.is_request { first.method.clone() } else { first.cseq().1 };
            let kind = match method.as_str() {
                "INVITE" => "call",
                "REGISTER" => "register",
                "OPTIONS" => "options",
                "SUBSCRIBE" | "NOTIFY" | "PUBLISH" => "subscribe",
                "MESSAGE" => "message",
                _ => "other",
            };
            let (fu, tu) = (parse_uri(first.h("from")), parse_uri(first.h("to")));
            let either = |a: String, b: String| if a.is_empty() { b } else { a };
            let sid = first.h("session-id").split(';').next().unwrap_or("").trim().to_string();
            let mut call = Call {
                call_id: cid, kind, method, from: either(fu.user, fu.host), from_display: fu.display,
                to: either(tu.user, tu.host), ruri: first.ruri.clone(), caller: first.src.clone(), callee: first.dst.clone(),
                start: self.msgs[ms[0]].ts, end: self.msgs[ms[ms.len() - 1]].ts, ms, session_id: Some(sid).filter(|s| !s.is_empty()),
                ..Call::default()
            };
            self.summarise(&mut call);
            self.calls.push(call);
        }
        self.calls.sort_by(|a, b| a.start.total_cmp(&b.start));
        for (i, c) in self.calls.iter_mut().enumerate() {
            c.id = i;
        }
    }

    fn summarise(&self, c: &mut Call) {
        let msgs = &self.msgs;
        let orig: Vec<&Msg> = c.ms.iter().map(|&i| &msgs[i]).filter(|m| m.retrans == 0).collect();
        if c.kind != "call" {
            let requests = orig.iter().filter(|m| m.is_request).count();
            let last = orig.iter().filter(|m| !m.is_request && m.status >= 200).last();
            c.status = last.map(|m| m.status);
            c.state = match last {
                Some(m) => format!("{} {}", m.status, m.reason),
                None if requests > 0 => "No response".into(),
                None => "Response only".into(),
            };
            c.requests = requests;
            return;
        }
        let inv: &Msg = orig.iter().rev().find(|m| m.is_request && m.method == "INVITE" && tag(m.h("to")).is_none())
            .or_else(|| orig.iter().find(|m| m.method == "INVITE")).copied().unwrap_or(&msgs[c.ms[0]]);
        let first_inv = orig.iter().find(|m| m.is_request && m.method == "INVITE" && tag(m.h("to")).is_none()).copied().unwrap_or(inv);
        c.invite = inv.idx;
        c.first_invite = first_inv.idx;
        let cseq = inv.cseq().0;
        let resp: Vec<&&Msg> = orig.iter().filter(|m| !m.is_request && m.cseq() == (cseq, "INVITE".to_string())).collect();
        let prov: Vec<&&&Msg> = resp.iter().filter(|m| m.status > 100 && m.status < 200).collect();
        let fin: Option<&Msg> = resp.iter().find(|m| m.status >= 200).map(|m| **m);
        c.fin = fin.map(|m| m.idx);
        c.status = fin.map(|m| m.status);
        let t0 = first_inv.ts;
        let ms_since = |t: f64| ((t - t0) * 1000.0).round_ties_even() as i64;
        c.pdd_ms = prov.first().map(|m| ms_since(m.ts));
        c.setup_ms = fin.map(|m| ms_since(m.ts));
        let cancel = orig.iter().any(|m| m.is_request && m.method == "CANCEL");
        let bye: Option<&Msg> = orig.iter().find(|m| m.is_request && m.method == "BYE").copied();
        c.bye = bye.map(|m| m.idx);
        let ok = fin.filter(|m| (200..300).contains(&m.status));
        c.answer_ts = ok.map(|m| m.ts);
        c.state = if let Some(ok) = ok {
            match bye {
                Some(bye) => {
                    let who = if bye.src == inv.src { "caller" } else { "callee" };
                    c.hangup_by = Some(who);
                    c.duration = Some(round(bye.ts - ok.ts, 1));
                    format!("Completed - {who} hung up")
                }
                None => {
                    c.duration = Some(round(msgs[c.ms[c.ms.len() - 1]].ts - ok.ts, 1));
                    "Answered - still up at end of trace".into()
                }
            }
        } else if let Some(f) = fin {
            if cancel && f.status == 487 { "Cancelled by caller".into() } else { format!("Failed - {} {}", f.status, f.reason) }
        } else if cancel {
            "Cancelled (no 487 seen)".into()
        } else if let Some(p) = prov.last() {
            format!("No final response (last {})", p.status)
        } else {
            "No response".into()
        };
        for m in &orig {
            let ua = m.h(if m.is_request { "user-agent" } else { "server" });
            if !ua.is_empty() {
                match c.agents.iter_mut().find(|x| x.0 == m.src) {
                    Some(x) => x.1 = ua.to_string(),
                    None => c.agents.push((m.src.clone(), ua.to_string())),
                }
            }
        }
    }

    // ------------------------------------------------------------------ endpoints
    fn endpoints(&self) -> Vec<Endpoint> {
        let mut eps: Vec<Endpoint> = Vec::new();
        for m in &self.msgs {
            for ip in [&m.src, &m.dst] {
                if !eps.iter().any(|e| &e.ip == ip) {
                    eps.push(Endpoint { ip: ip.clone(), ua: String::new(), ports: BTreeSet::new(), count: 0, private: private(ip) });
                }
            }
            if let Some(e) = eps.iter_mut().find(|e| e.ip == m.src) {
                e.count += 1;
                e.ports.insert(m.sport);
                let ua = m.h(if m.is_request { "user-agent" } else { "server" });
                if !ua.is_empty() && e.ua.is_empty() {
                    e.ua = ua.to_string();
                }
            }
        }
        eps
    }

    // ------------------------------------------------------------------ RTP
    fn rtp(&mut self, udp: &[Udp]) {
        if udp.is_empty() {
            return;
        }
        let sdp_ports: HashSet<(String, u32)> = self.msgs.iter().filter_map(|m| m.sdp.as_ref()).flat_map(|s| &s.media)
            .filter(|md| !md.c.is_empty() && md.port != 0).map(|md| (md.c.clone(), md.port)).collect();
        let (streams, rtcp) = rtp::collect(udp, &sdp_ports);
        self.rtcp = rtp::parse_rtcp(&rtcp);
        // media addresses per call: (ip, port) -> (call, message), in order of first sight
        let mut addr: Vec<((String, u32), Vec<(usize, usize)>)> = Vec::new();
        for c in &self.calls {
            for &i in &c.ms {
                for md in self.msgs[i].sdp.iter().flat_map(|s| &s.media) {
                    if md.kind == "audio" && md.port != 0 {
                        let key = (md.c.clone(), md.port);
                        match addr.iter_mut().find(|a| a.0 == key) {
                            Some(a) => a.1.push((c.id, i)),
                            None => addr.push((key, vec![(c.id, i)])),
                        }
                    }
                }
            }
        }
        for mut st in streams {
            let at = |ip: &str, port: u32| addr.iter().find(|a| a.0 .0 == ip && a.0 .1 == port).map(|a| a.1.clone());
            let mut cand = at(&st.dst, st.dport).or_else(|| at(&st.src, st.sport));
            let mut nat = false;
            if cand.is_none() {
                // NAT: port-only match within the call window
                let v: Vec<(usize, usize)> = addr.iter().filter(|a| a.0 .1 == st.dport || a.0 .1 == st.sport)
                    .flat_map(|a| a.1.clone()).collect();
                nat = !v.is_empty();
                cand = Some(v);
            }
            let first_ts = st.first_ts();
            let mut best = None;
            for (c, _) in cand.unwrap_or_default() {
                let call = &self.calls[c];
                let end = call.bye.map_or(call.end, |b| self.msgs[b].ts) + 10.0;
                if call.start - 2.0 <= first_ts && first_ts <= end {
                    best = Some(c);
                }
            }
            let mut pt_map: Vec<(u32, String)> = Vec::new();
            if let Some(c) = best {
                for &i in &self.calls[c].ms {
                    for md in self.msgs[i].sdp.iter().flat_map(|s| &s.media) {
                        for (pt, enc) in &md.rtpmap {
                            if !pt_map.iter().any(|x| x.0 == *pt) {
                                pt_map.push((*pt, enc.clone()));
                            }
                        }
                    }
                }
                st.call = Some(c);
                st.nat = nat;
                self.calls[c].streams.push(st.id);
            }
            rtp::analyse_stream(&mut st, &pt_map);
            if !pt_map.is_empty() {
                st.negotiated = pt_map.iter().map(|x| x.0).chain([0, 8, 9, 18]).collect();
            }
            self.streams.push(st);
        }
    }

    // ------------------------------------------------------------------ global
    fn global(&mut self, inp: &Input) {
        if self.msgs.is_empty() && inp.gateway.is_empty() {
            self.add("critical", "Capture", "No SIP messages found", "No SIP signalling could be decoded from the input.",
                &["If the trace is a pcap: check SIP is not on a non-standard transport (TLS on 5061 is encrypted) or WebSocket.",
                    "Capture with a filter like 'port 5060 or portrange 16384-32767' so both SIP and RTP are included.",
                    "For text logs: CUBE 'debug ccsip messages', CUCM SDL detailed traces and Asterisk/FreeSWITCH SIP debug are supported."],
                &[], None, &[], None);
        }
        if !inp.tls_flows.is_empty() {
            let flows: Vec<&str> = inp.tls_flows.iter().take(5).map(String::as_str).collect();
            self.add("warning", "Transport", format!("SIP over TLS detected ({} flow(s)) - encrypted, not decoded", inp.tls_flows.len()),
                format!("These flows carry encrypted SIP; their calls are missing from the ladder: {}", flows.join(", ")),
                &["Capture on an unencrypted leg, or temporarily use TCP/UDP for troubleshooting.",
                    "On CUBE/CUCM, use 'debug ccsip messages' / SDL traces which show decrypted SIP."], &[], None, &[], None);
        }
        if inp.ws_flows > 0 {
            self.add("info", "Transport", "SIP over WebSocket detected", "WebSocket-framed SIP is not decoded.",
                &["Use the server-side SIP logs for these calls."], &[], None, &[], None);
        }
        if self.dup_capture > 0 {
            self.add("info", "Capture", format!("{} duplicate packet(s) removed", self.dup_capture),
                "The same packet was captured twice (SPAN of both ingress and egress, or multiple interfaces).",
                &["Harmless - duplicates were removed before analysis."], &[], None, &[], None);
        }
        let big: Vec<(usize, usize)> = self.msgs.iter().filter(|m| m.transport == "UDP" && m.size > 1300 && m.retrans == 0)
            .map(|m| (m.idx, m.size)).collect();
        if !big.is_empty() {
            let ids: Vec<usize> = big.iter().take(20).map(|x| x.0).collect();
            let largest = big.iter().map(|x| x.1).max().unwrap_or(0);
            self.add("warning", "Transport", format!("{} SIP message(s) over UDP larger than 1300 bytes", big.len()),
                format!("Large UDP SIP messages get IP-fragmented. Firewalls/NAT often drop fragments, causing timeouts and one-way failures (largest {largest} bytes)."),
                &["Use TCP for this SIP trunk (RFC 3261 §18.1.1 says >1300 bytes should go over TCP).",
                    "Reduce message size: fewer codecs in SDP, remove unused headers / ISUP bodies."], &ids, None, &[], None);
        }
        if inp.pcap && self.streams.is_empty() && self.calls.iter().any(|c| c.kind == "call" && c.answer_ts.is_some()) {
            self.add("info", "Audio", "No RTP found in the capture",
                "Answered calls exist but the capture holds no RTP, so audio quality can't be analysed.",
                &["Capture without a port filter (or include the RTP port range, e.g. 'udp portrange 16384-32767').",
                    "If the endpoints use SRTP the stream statistics still work - check whether media goes via another interface/path."],
                &[], None, &[], None);
        }
    }

    // ------------------------------------------------------------------ per call rules
    fn call_rules(&mut self, c: usize) {
        let ms = self.calls[c].ms.clone();
        let orig: Vec<usize> = ms.iter().copied().filter(|&i| self.msgs[i].retrans == 0).collect();
        self.transaction_rules(c, &ms, &orig);
        self.nat_rules(c, &orig);
        match self.calls[c].kind {
            "call" => {
                self.invite_rules(c, &ms, &orig);
                self.sdp_rules(c, &orig);
            }
            "register" => self.register_rules(c, &orig),
            "options" => self.options_rules(c, &orig),
            _ => {}
        }
        self.reason_rules(c, &orig);
    }

    fn copies(&self, ms: &[usize], of: usize) -> Vec<usize> {
        ms.iter().copied().filter(|&i| self.msgs[i].first_of == Some(of)).collect()
    }

    fn responses_to(&self, req: usize, orig: &[usize]) -> Vec<usize> {
        let r = &self.msgs[req];
        let via = parse_via(r.h("via")).branch;
        orig.iter().copied().filter(|&i| {
            let m = &self.msgs[i];
            !m.is_request && m.h("cseq") == r.h("cseq") && (via.is_none() || parse_via(m.h("via")).branch == via)
        }).collect()
    }

    fn transaction_rules(&mut self, c: usize, ms: &[usize], orig: &[usize]) {
        let kind = self.calls[c].kind;
        for &req in orig {
            let r = &self.msgs[req];
            if !r.is_request || r.method == "ACK" {
                continue;
            }
            let (method, src, dst) = (r.method.clone(), r.src.clone(), r.dst.clone());
            let initial = tag(r.h("to")).is_none();
            let mf = r.h("max-forwards").to_string();
            let resps = self.responses_to(req, orig);
            let retr = self.copies(ms, req);
            let with_retr: Vec<usize> = std::iter::once(req).chain(retr.iter().copied().take(5)).collect();
            if resps.is_empty() {
                if method == "OPTIONS" || method == "REGISTER" {
                    continue; // handled by kind rules
                }
                if kind == "call" && method == "INVITE" && initial {
                    continue; // handled by invite rules
                }
                let again = if retr.is_empty() { ".".to_string() } else { format!(" (retransmitted {}x).", retr.len()) };
                let check = format!("Check reachability of {dst} (routing / firewall / ACL).");
                self.add("warning", "Signaling", format!("No response to {method}"),
                    format!("{method} from {src} to {dst} got no response in the trace{again}"),
                    &[&check, "Check that the request is sent to the address/port the far end listens on (Contact / Record-Route)."],
                    &with_retr, Some(c), &[], None);
            } else {
                // response from an unexpected address (asymmetric routing / NAT)
                let r0 = resps[0];
                let (rsrc, rdst) = (self.msgs[r0].src.clone(), self.msgs[r0].dst.clone());
                if rsrc != dst && is_ip(&rsrc) && is_ip(&dst) && rdst == src {
                    self.add("warning", "NAT/Routing", format!("Response to {method} came from a different IP"),
                        format!("Request sent to {dst} but the response came from {rsrc}. Firewalls/NAT that track the original destination may drop it, and some devices discard responses from an unexpected address."),
                        &["Make the responder answer from the address it was reached on (bind/source-interface: CUBE 'voice-class sip bind control').",
                            "Check for asymmetric routing or a load-balancer in the path."], &[req, r0], Some(c), &[], None);
                }
                if !retr.is_empty() && method != "INVITE" {
                    self.add("warning", "Signaling", format!("{method} retransmitted {}x", retr.len()),
                        format!("The {method} had to be retransmitted before a response arrived - packet loss or a slow peer."),
                        &["Check packet loss / latency between the two devices.", "Consider TCP transport for reliability."],
                        &with_retr, Some(c), &[], None);
                }
            }
            if !mf.is_empty() && mf.parse::<u32>().is_ok_and(|v| v <= 3) {
                self.add("warning", "Routing", format!("Max-Forwards is {mf} - possible routing loop"),
                    "A low Max-Forwards value means the request already passed many hops.",
                    &["Trace the route patterns / dial-peers along the path to find the loop."], &[req], Some(c), &[], None);
            }
        }
        // error responses (all methods except the initial INVITE, handled separately)
        for &i in orig {
            let r = &self.msgs[i];
            if r.is_request || r.status < 300 || (kind == "call" && self.calls[c].fin == Some(i))
                || kind == "register" || kind == "options" || r.status == 401 || r.status == 407
            {
                continue;
            }
            let Some((mut sev, t, expl, recs)) = kb::response(r.status).or_else(|| kb::generic(r.status / 100)).or_else(|| kb::generic(4)) else { continue };
            let (mut title, mut expl, mut recs) = (t.to_string(), expl.to_string(), recs.to_vec());
            if r.method == "INVITE" && tag(r.h("to")).is_some() && r.status != 487 {
                title = format!("re-INVITE rejected: {} {}", r.status, r.reason);
                expl = format!("A mid-call re-INVITE (hold/resume, transfer, codec change or session refresh) was rejected. {expl}");
                recs.push("Check what the re-INVITE tried to change (SDP direction/codec) - MTP or transcoder insertion often triggers this.");
                sev = "warning";
            } else if r.status == 487 || r.method == "CANCEL" {
                continue;
            } else {
                title = format!("{} rejected: {title}", r.method);
            }
            self.add(sev, "Signaling", title, expl, &recs, &[i], Some(c), &[], None);
        }
        // REFER / transfer outcome
        for &i in orig {
            let n = &self.msgs[i];
            if !(n.is_request && n.method == "NOTIFY" && n.h("content-type").to_lowercase().contains("sipfrag")) {
                continue;
            }
            let Some(code) = re!(r"SIP/2\.0 (\d{3})").captures(&n.body).map(|m| m[1].to_string()) else { continue };
            if code.as_str() >= "300" {
                self.add("warning", "Transfer", format!("Transfer failed (NOTIFY sipfrag {code})"),
                    "The REFER/transfer target returned an error.",
                    &["Check the Refer-To target is routable from the transferee (CSS / dial-peer for the transfer target).",
                        "Check that the peer supports REFER; otherwise configure the trunk to use re-INVITE based transfer (CUBE 'no supplementary-service sip refer')."],
                    &[i], Some(c), &[], None);
            }
        }
    }

    fn invite_rules(&mut self, c: usize, ms: &[usize], orig: &[usize]) {
        let call = &self.calls[c];
        let (inv, first, fin, bye, pdd) = (call.invite, call.first_invite, call.fin, call.bye, call.pdd_ms);
        let retr = self.copies(ms, inv);
        let retr_with = |n: usize| -> Vec<usize> { std::iter::once(inv).chain(retr.iter().copied().take(n)).collect() };
        let (inv_src, inv_dst, inv_dport, inv_ts) = {
            let m = &self.msgs[inv];
            (m.src.clone(), m.dst.clone(), m.dport, m.ts)
        };
        let inv_cseq = self.msgs[inv].cseq().0;
        let cancelled = orig.iter().any(|&i| self.msgs[i].method == "CANCEL");
        let fin_status = fin.map(|i| self.msgs[i].status);
        let inv_resp: Vec<usize> = orig.iter().copied().filter(|&i| !self.msgs[i].is_request && self.msgs[i].method == "INVITE").collect();
        // authentication
        let challenged: Vec<usize> = inv_resp.iter().copied().filter(|&i| matches!(self.msgs[i].status, 401 | 407)).collect();
        if challenged.len() >= 2 && fin_status.is_none_or(|s| matches!(s, 401 | 407 | 403)) {
            self.add("critical", "Authentication", "INVITE authentication failed",
                format!("The INVITE was challenged {} times - the credentials sent were not accepted.", challenged.len()),
                &["Verify the digest username/password and realm for this trunk/user (CUBE: 'authentication username ... realm ...').",
                    "Check that the From user / P-Asserted-Identity matches the account being authenticated."], &challenged, Some(c), &[], None);
        }
        match fin {
            None => {
                if inv_resp.is_empty() {
                    let a = format!("Check IP reachability from {inv_src} to {inv_dst}:{inv_dport} (ping/traceroute, routing).");
                    let b = format!("Make sure {inv_dst} actually accepts calls from {inv_src} (trusted list / SIP trunk destination / 'sip-ua' bind).");
                    self.add("critical", "Signaling", "INVITE got no response",
                        format!("INVITE from {inv_src} to {inv_dst} was sent {} time(s) with no response at all (SIP Timer B: the call fails after ~32 s).", 1 + retr.len()),
                        &[&a, "Check firewalls/ACLs for SIP (UDP/TCP 5060) in both directions; for UDP, check large messages are not fragmented and dropped.", &b],
                        &retr_with(6), Some(c), &[], None);
                } else if !cancelled {
                    let last = inv_resp[inv_resp.len() - 1];
                    let detail = format!("Last response was {} {}; no 2xx/error until the trace ended.", self.msgs[last].status, self.msgs[last].reason);
                    self.add("warning", "Signaling", "Call never got a final response", detail,
                        &["Trace may have stopped early - otherwise check the far end's no-answer timers and call forwarding."], &[last], Some(c), &[], None);
                }
            }
            Some(f) if self.msgs[f].status >= 300 => {
                let status = self.msgs[f].status;
                if let Some((mut sev, t, expl, recs)) = kb::response(status).or_else(|| kb::generic(status / 100)).or_else(|| kb::generic(4)) {
                    let mut title = t.to_string();
                    if status == 487 && cancelled {
                        sev = "info";
                        title = "Call cancelled by caller before answer (487)".into();
                    }
                    let fm = &self.msgs[f];
                    let mut extra = String::new();
                    let w = fm.h("warning");
                    if !w.is_empty() {
                        extra += &format!(" Warning header: {w}.");
                    }
                    if status == 488 {
                        if let Some(sdp) = &self.msgs[inv].sdp {
                            let codecs: BTreeSet<&str> = sdp.media.iter().flat_map(|m| &m.codecs).map(|x| short_codec(x)).collect();
                            extra += &format!(" Offered codecs: {}.", codecs.into_iter().collect::<Vec<_>>().join(", "));
                        }
                    }
                    let mut header = |codes: &[u32], name: &str, label: &str| {
                        if codes.contains(&status) && !fm.h(name).is_empty() {
                            extra += &format!(" {label}: {}.", fm.h(name));
                        }
                    };
                    header(&[420], "unsupported", "Unsupported");
                    header(&[422], "min-se", "Min-SE required");
                    header(&[503], "retry-after", "Retry-After");
                    header(&[301, 302], "contact", "New target");
                    let detail = format!("{expl}{extra} Responder: {}.", fm.src);
                    let title = if sev != "info" { format!("Call failed: {title}") } else { title };
                    self.add(sev, "Call failure", title, detail, recs, &[inv, f], Some(c), &[], None);
                }
            }
            _ => {}
        }
        // INVITE retransmissions before any response
        if !retr.is_empty() && fin.is_some() {
            let delay = inv_resp.iter().find(|&&i| self.msgs[i].cseq().0 == inv_cseq).map_or(0.0, |&i| self.msgs[i].ts - inv_ts);
            let check = format!("Check for packet loss / high latency to {inv_dst}.");
            self.add("warning", "Signaling", format!("INVITE retransmitted {}x before a response", retr.len()),
                format!("First response came {:.0} ms after the INVITE. A peer should send 100 Trying within 500 ms (Timer T1).", delay * 1000.0),
                &[&check, "Check if the far end is overloaded (CPU) or doing slow DNS lookups."], &retr_with(5), Some(c), &[], None);
        }
        // post-dial delay
        if let Some(pdd) = pdd.filter(|&p| p > 5000) {
            self.add("warning", "Timing", format!("Long post-dial delay ({:.1} s)", pdd as f64 / 1000.0),
                "Time from INVITE to first ringing/progress (180/183) exceeds 5 s.",
                &["Check inter-digit timeout (T.302) on the originating side / overlap dialling.",
                    "Check for slow route-list hunting (first trunk member timing out before the next one is tried).",
                    "Check DNS SRV / A-record lookups on the path."], &[first], Some(c), &[], None);
        }
        // 18x with 100rel and no PRACK
        if !orig.iter().any(|&i| self.msgs[i].method == "PRACK") {
            let rel: Vec<usize> = orig.iter().copied().filter(|&i| {
                let m = &self.msgs[i];
                !m.is_request && m.status > 100 && m.status < 200 && (m.h("require").to_lowercase().contains("100rel") || !m.h("rseq").is_empty())
            }).collect();
            if let Some(&r0) = rel.first() {
                let retr18: Vec<usize> = ms.iter().copied().filter(|&i| self.msgs[i].first_of.is_some_and(|f| rel.contains(&f))).collect();
                let tail = if retr18.is_empty() { ".".to_string() } else { format!("; it was retransmitted {}x.", retr18.len()) };
                let detail = format!("{} required PRACK (RSeq) but no PRACK was seen{tail}", self.msgs[r0].status);
                let ids: Vec<usize> = rel.iter().copied().chain(retr18.iter().copied().take(3)).collect();
                self.add("warning", "Signaling", "Reliable provisional response (100rel) without PRACK", detail,
                    &["Enable PRACK support on the side receiving the 18x, or disable 'Require: 100rel' on the sender (CUCM SIP profile: SIP Rel1XX Options).",
                        "Missing PRACK can make the far end cancel the call after 32 s."], &ids, Some(c), &[], None);
            }
        }
        let Some(fin) = fin.filter(|&f| self.msgs[f].status < 300) else { return };
        // ACK for 2xx
        let fin_ts = self.msgs[fin].ts;
        let ack = orig.iter().copied().find(|&i| {
            let m = &self.msgs[i];
            m.is_request && m.method == "ACK" && m.cseq().0 == inv_cseq && m.ts >= fin_ts
        });
        let ok_retr = self.copies(ms, fin);
        let ok_with: Vec<usize> = std::iter::once(fin).chain(ok_retr.iter().copied().take(5)).collect();
        let trace_end = self.msgs.last().map_or(0.0, |m| m.ts);
        if ack.is_none() && (trace_end - fin_ts > 2.0 || bye.is_some()) {
            self.add("critical", "Signaling", "ACK for 200 OK not seen",
                format!("The 200 OK was sent {} time(s) but no ACK arrived. The answering side will tear the call down after ~32 s (Timer H).", 1 + ok_retr.len()),
                &["Check the Contact and Record-Route headers in the 200 OK - the ACK is sent to that address; a private/unreachable Contact (NAT) is the usual cause.",
                    "Check firewall/NAT allows the ACK path; enable SIP ALG off / NAT traversal consistently (do not mix SIP ALG with a NAT-aware SBC).",
                    "On CUBE, check 'voice-class sip bind' so the Contact uses the reachable interface."], &ok_with, Some(c), &[], None);
        } else if !ok_retr.is_empty() {
            let ids: Vec<usize> = ok_with.iter().copied().chain(ack).collect();
            self.add("warning", "Signaling", format!("200 OK retransmitted {}x before ACK", ok_retr.len()),
                "The ACK arrived late or the first ACKs were lost.",
                &["Check latency / packet loss between the endpoints, and the reachability of the 200 OK Contact address."], &ids, Some(c), &[], None);
        }
        let Some(bye) = bye else { return };
        let dur = self.msgs[bye].ts - fin_ts;
        if (29.0..=36.0).contains(&dur) {
            self.add("warning", "Call drop", format!("Call dropped ~{dur:.0} s after answer"),
                "A call clearing about 32 s after answer is the classic symptom of the ACK (or PRACK) not reaching the far end, even if an ACK appears in this trace.",
                &["Verify the ACK reaches the device that sent the 200 OK (capture on the far side).",
                    "Check Record-Route / Contact addresses and NAT on the ACK path."], &[fin, bye], Some(c), &[], None);
        }
        let se = Some(self.msgs[fin].h("session-expires")).filter(|s| !s.is_empty()).unwrap_or_else(|| self.msgs[inv].h("session-expires"));
        if let Some(se) = re!(r"^\s*(\d+)").captures(se).and_then(|m| m[1].parse::<u64>().ok()) {
            let refreshed = orig.iter().any(|&i| {
                let m = &self.msgs[i];
                m.is_request && matches!(m.method.as_str(), "INVITE" | "UPDATE") && tag(m.h("to")).is_some() && m.ts > fin_ts
            });
            if dur >= se as f64 - 5.0 && (dur - se as f64).abs() < 40.0 && !refreshed {
                self.add("warning", "Call drop", "Call dropped at session-timer expiry",
                    format!("Session-Expires was {se} s and the call ended after {dur:.0} s with no session refresh (re-INVITE/UPDATE)."),
                    &["Check which side is the refresher (refresher=uac/uas) and that it sends the refresh at half the interval.",
                        "If the peer doesn't support session timers, disable them on the trunk or make them non-mandatory.",
                        "If refreshes were sent but rejected (e.g. 481/488), fix that rejection."], &[fin, bye], Some(c), &[], None);
            }
        }
    }

    fn sdp_rules(&mut self, c: usize, orig: &[usize]) {
        let mut pairs: Vec<(usize, usize)> = Vec::new(); // (offer, answer) per RFC 3264
        let mut pending: Option<usize> = None;
        for &i in orig {
            let m = &self.msgs[i];
            if m.sdp.is_none() || (!m.is_request && m.status >= 300) {
                continue;
            }
            let offer = m.is_request && matches!(m.method.as_str(), "INVITE" | "UPDATE");
            match pending {
                None => pending = Some(i),
                Some(p) if m.src == self.msgs[p].src => {
                    if offer {
                        pending = Some(i); // new offer (e.g. re-sent after 401)
                    }
                }
                Some(p) if offer && self.msgs[p].is_request => pending = Some(i), // glare - take the newest
                Some(p) => {
                    pairs.push((p, i));
                    if !(m.status > 100 && m.status < 200) {
                        pending = None; // 18x answers keep the offer open until the 2xx
                    }
                }
            }
        }
        self.calls[c].sdp_pairs = Some(pairs.clone());
        let audio = |s: &Sdp| s.media.iter().position(|m| m.kind == "audio");
        for (o, a) in pairs {
            struct Side {
                codecs: BTreeSet<String>,
                proto: String,
                crypto: bool,
                port: u32,
                c: String,
                direction: String,
                ptime: Option<i64>,
                src: String,
                ts: f64,
            }
            let side = |m: &Msg| -> Option<Side> {
                let sdp = m.sdp.as_ref()?;
                let md = &sdp.media[audio(sdp)?];
                Some(Side {
                    codecs: md.codecs.iter().map(|x| short_codec(x).to_uppercase()).collect(),
                    proto: md.proto.clone(), crypto: md.crypto, port: md.port, c: md.c.clone(),
                    direction: md.direction.clone(), ptime: md.ptime.filter(|&p| p != 0), src: m.src.clone(), ts: m.ts,
                })
            };
            let (Some(off), Some(ans)) = (side(&self.msgs[o]), side(&self.msgs[a])) else { continue };
            let (a_req, a_status) = (self.msgs[a].is_request, self.msgs[a].status);
            let voice = |s: &BTreeSet<String>| -> Vec<String> {
                s.iter().filter(|x| *x != "TELEPHONE-EVENT" && *x != "CN").cloned().collect()
            };
            let (voice_o, voice_a) = (voice(&off.codecs), voice(&ans.codecs));
            if ans.port == 0 {
                self.add("critical", "SDP/Codec", "Audio stream rejected in SDP answer (port 0)",
                    format!("The answer from {} set the audio port to 0 - it refused the offered audio ({}).", ans.src, voice_o.join(", ")),
                    &["Align codecs on both sides (CUBE voice class codec / CUCM region & codec preference list).",
                        "Check SRTP requirements (RTP/SAVP vs RTP/AVP)."], &[o, a], Some(c), &[], None);
                continue;
            }
            if !voice_a.is_empty() && !voice_a.iter().any(|x| voice_o.contains(x)) {
                self.add("critical", "SDP/Codec", "Codec mismatch between offer and answer",
                    format!("Offer ({}) had {}; answer ({}) chose {}.", off.src, voice_o.join(", "), ans.src, voice_a.join(", ")),
                    &["The answer must pick a codec from the offer (RFC 3264). Fix the answering device's codec list or insert a transcoder."],
                    &[o, a], Some(c), &[], None);
            }
            let lost_dtmf = off.codecs.contains("TELEPHONE-EVENT") && !ans.codecs.contains("TELEPHONE-EVENT");
            if lost_dtmf && ((a_status > 100 && a_status < 300) || a_req) {
                self.add("warning", "DTMF", "RFC 2833 DTMF not accepted by the answerer",
                    format!("The offer included telephone-event but the answer from {} did not. DTMF (IVR / voicemail PIN) may fail or need in-band / KPML.", ans.src),
                    &["Enable RFC 2833 (rtp-nte) on both sides (CUBE: 'dtmf-relay rtp-nte' on both dial-peers; CUCM: trunk DTMF signalling 'RFC 2833').",
                        "If one side can only do KPML/SIP INFO, CUCM inserts an MTP - make sure one is available."], &[o, a], Some(c), &[], None);
            }
            let o_srtp = off.proto.contains("SAVP") || off.crypto;
            let a_srtp = ans.proto.contains("SAVP") || ans.crypto;
            if o_srtp != a_srtp {
                let name = |s: bool| if s { "SRTP" } else { "RTP" };
                self.add("warning", "SDP/Codec", "SRTP / RTP mismatch",
                    format!("Offer uses {} ({}), answer uses {} ({}).", name(o_srtp), off.proto, name(a_srtp), ans.proto),
                    &["Make SRTP policy consistent on both sides (CUBE 'srtp fallback' / 'srtp pass-thru'; CUCM 'SRTP Allowed' on the trunk)."],
                    &[o, a], Some(c), &[], None);
            }
            if let (Some(x), Some(y)) = (off.ptime, ans.ptime) {
                if x != y {
                    self.add("info", "SDP/Codec", format!("Packetisation differs (offer {x} ms, answer {y} ms)"),
                        "Different ptime is allowed but some gateways/SBCs handle it badly (choppy audio).",
                        &["Align packetisation (CUBE 'codec g711ulaw bytes 160' = 20 ms)."], &[o, a], Some(c), &[], None);
                }
            }
            let answered = self.calls[c].answer_ts.unwrap_or(1e18);
            if ans.c == "0.0.0.0" || matches!(ans.direction.as_str(), "inactive" | "sendonly" | "recvonly") {
                let hold = ans.ts > answered || o != self.calls[c].invite;
                if !hold {
                    let how = if ans.c != "0.0.0.0" { ans.direction.as_str() } else { "c=0.0.0.0" };
                    self.add("warning", "SDP/Codec", format!("Call answered with media {how}"),
                        "The answer does not allow two-way audio from the start - will sound like one-way/no audio until a re-INVITE.",
                        &["Check MoH / hold-resume or MTP behaviour on the answering side."], &[a], Some(c), &[], None);
                }
            }
            if (matches!(off.direction.as_str(), "sendonly" | "inactive") || off.c == "0.0.0.0") && off.ts > answered {
                self.add("info", "Call event", format!("Call put on hold by {}", off.src),
                    format!("re-INVITE with a={}.", off.direction), &[], &[o], Some(c), &[], None);
            }
            for (i, s) in [(o, &off), (a, &ans)] {
                if !s.c.is_empty() && private(&s.c) && is_ip(&s.src) && !private(&s.src) {
                    self.add("warning", "NAT", format!("Private IP {} in SDP from public address {}", s.c, s.src),
                        "The device is behind NAT but advertises its private media address. The far end will send RTP to an unreachable address - typical cause of one-way or no audio.",
                        &["Enable NAT traversal on the SBC (CUBE: 'nat force-rport'/'media-address', or use the SBC's public address in SDP).",
                            "Disable SIP ALG on the firewall if an SBC already fixes the SDP - ALGs often rewrite only part of it.",
                            "Make sure symmetric RTP / media latching is enabled on the far end."], &[i], Some(c), &[], None);
                }
            }
        }
        // SDP changed without o= version increment (RFC 3264 §8)
        let mut seen: HashMap<(String, String), (String, String, usize)> = HashMap::new();
        for &i in orig {
            let m = &self.msgs[i];
            let Some(sdp) = &m.sdp else { continue };
            let Some(ver) = sdp.o_version.clone() else { continue };
            let body = re!(r"(?m)^o=.*$").replace_all(&sdp.raw, "").trim().to_string();
            let key = (m.src.clone(), sdp.o.split_whitespace().nth(1).unwrap_or("").to_string());
            if let Some(prev) = seen.get(&key) {
                if prev.0 == ver && prev.1 != body {
                    let (detail, j) = (format!("{} sent a different SDP with the same session version {ver}. Receivers may ignore the change (RFC 3264) - a common cause of one-way audio after transfer/hold.", m.src), prev.2);
                    self.add("warning", "SDP/Codec", "SDP changed without o= version increment", detail,
                        &["Upgrade/fix the sending device, or let the SBC (CUBE: 'sdp session-version' handling) normalise the version."],
                        &[j, i], Some(c), &[], None);
                }
            }
            seen.insert(key, (ver, body, i));
        }
    }

    fn nat_rules(&mut self, c: usize, orig: &[usize]) {
        let mut flagged: HashSet<String> = HashSet::new();
        for &i in orig {
            let m = &self.msgs[i];
            if !m.is_request || !is_ip(&m.src) || flagged.contains(&m.src) {
                continue;
            }
            let src = m.src.clone();
            let via = parse_via(m.h("via"));
            let contact = m.h("contact").to_string();
            if is_ip(&via.host) && via.host != src && private(&via.host) && !private(&src) {
                flagged.insert(src.clone());
                self.add("warning", "NAT", format!("Signalling from {src} is NATed (Via says {})", via.host),
                    "The top Via / Contact carry a private address while the packet comes from a public one. Responses, ACK and in-dialog requests may be sent to the private address and get lost.",
                    &["Use an SBC / NAT-aware configuration (rport, Contact rewrite, 'nat force-rport' on registrar).",
                        "Disable SIP ALG on the firewall unless it is the only NAT fix in place."], &[i], Some(c), &[], None);
            }
            if !contact.is_empty() && !flagged.contains(&src) {
                let host = parse_uri(&contact).host;
                if is_ip(&host) && private(&host) && !private(&src) {
                    flagged.insert(src.clone());
                    self.add("warning", "NAT", format!("Private Contact {host} received from public {src}"),
                        "In-dialog requests (ACK, BYE, re-INVITE) will be routed to the private Contact address and fail.",
                        &["Fix Contact on the NAT edge (SBC / registrar NAT handling)."], &[i], Some(c), &[], None);
                }
            }
        }
    }

    fn register_rules(&mut self, c: usize, orig: &[usize]) {
        let regs: Vec<usize> = orig.iter().copied().filter(|&i| self.msgs[i].is_request && self.msgs[i].method == "REGISTER").collect();
        let finals: Vec<usize> = orig.iter().copied().filter(|&i| {
            let m = &self.msgs[i];
            !m.is_request && m.method == "REGISTER" && m.status >= 200
        }).collect();
        if !regs.is_empty() && finals.is_empty() {
            let (src, dst) = (self.msgs[regs[0]].src.clone(), self.msgs[regs[0]].dst.clone());
            self.add("critical", "Registration", format!("REGISTER to {dst} got no response"),
                format!("{} REGISTER(s) were sent by {src} without any answer.", regs.len()),
                &["Check reachability of the registrar and that the firewall allows SIP to it.", "Check the registrar address/port/transport."],
                &regs[..regs.len().min(5)], Some(c), &[], None);
            return;
        }
        let ch: Vec<usize> = finals.iter().copied().filter(|&i| matches!(self.msgs[i].status, 401 | 407)).collect();
        let ok = finals.iter().copied().filter(|&i| (200..300).contains(&self.msgs[i].status)).last();
        let authd = regs.iter().copied().find(|&i| {
            !self.msgs[i].h("authorization").is_empty() || !self.msgs[i].h("proxy-authorization").is_empty()
        });
        if let (None, Some(au), Some(&last)) = (ok, authd, ch.last()) {
            if self.msgs[last].ts > self.msgs[au].ts {
                let detail = format!("REGISTER with credentials was challenged again by {} - wrong username/password/realm.", self.msgs[last].src);
                self.add("critical", "Registration", "Registration authentication failed", detail,
                    &["Verify the registration credentials and auth username (often differs from the number).",
                        "Check the realm in the WWW-Authenticate header matches what the client is configured for."],
                    &ch[ch.len().saturating_sub(2)..], Some(c), &[], None);
            }
        }
        for &f in &finals {
            let status = self.msgs[f].status;
            if status >= 300 && !matches!(status, 401 | 407) {
                if let Some((sev, title, expl, recs)) = kb::response(status).or_else(|| kb::generic(status / 100)).or_else(|| kb::generic(4)) {
                    let sev = if matches!(status, 403 | 404) { "critical" } else { sev };
                    self.add(sev, "Registration", format!("Registration failed: {title}"), expl, recs, &[f], Some(c), &[], None);
                }
            }
        }
        if let Some(ok) = ok {
            let m = &self.msgs[ok];
            let exp = Some(m.h("expires").to_string()).filter(|e| !e.is_empty()).or_else(|| param(m.h("contact"), "expires"));
            self.calls[c].state = exp.map_or("Registered".into(), |e| format!("Registered (expires {e})"));
        }
    }

    fn options_rules(&mut self, c: usize, orig: &[usize]) {
        let reqs: Vec<usize> = orig.iter().copied().filter(|&i| self.msgs[i].is_request).collect();
        let resp: Vec<usize> = orig.iter().copied().filter(|&i| !self.msgs[i].is_request).collect();
        if !reqs.is_empty() && resp.is_empty() {
            let key = (self.msgs[reqs[0]].src.clone(), self.msgs[reqs[0]].dst.clone());
            if let Some(&id) = self.opt_issues.get(&key) {
                // one issue per peer, listing every unanswered keepalive
                let prev = &mut self.issues[id];
                let count = prev.count.unwrap_or(0) + reqs.len();
                let dialogs = prev.dialogs.unwrap_or(0) + 1;
                prev.count = Some(count);
                prev.dialogs = Some(dialogs);
                prev.msgs.extend(reqs.iter().take(3));
                prev.detail = format!("{} sent {count} OPTIONS in {dialogs} keepalive cycles without any response. CUBE/CUCM will mark the trunk/dial-peer DOWN and reject calls (often 503).", key.0);
                self.calls[c].issues.push(id);
                return;
            }
            let check = format!("Check reachability of {} and that it accepts OPTIONS from this source (trusted list/ACL).", key.1);
            let id = self.add("critical", "Keepalive", format!("OPTIONS ping to {} not answered", key.1),
                format!("{} sent {} OPTIONS without response. CUBE/CUCM will mark the trunk/dial-peer DOWN and reject calls (often 503).", key.0, reqs.len()),
                &[&check, "If the peer intentionally ignores OPTIONS, disable the keepalive or set it to accept any response."],
                &reqs[..reqs.len().min(3)], Some(c), &[], None);
            self.issues[id].count = Some(reqs.len());
            self.issues[id].dialogs = Some(1);
            self.opt_issues.insert(key, id);
        }
        for r in resp {
            let (status, reason) = (self.msgs[r].status, self.msgs[r].reason.clone());
            if status >= 400 && !matches!(status, 401 | 407 | 405 | 404 | 481) {
                self.add("warning", "Keepalive", format!("OPTIONS answered with {status} {reason}"),
                    "Depending on the keepalive configuration, an error response may mark the trunk down.",
                    &["Check which responses the keepalive treats as 'up' (CUCM: OPTIONS ping, CUBE: voice-class sip options-keepalive)."],
                    &[r], Some(c), &[], None);
            }
        }
    }

    fn reason_rules(&mut self, c: usize, orig: &[usize]) {
        for &i in orig {
            for rh in self.msgs[i].hall("reason") {
                let Some(cause) = re!(r"(?i)Q\.850\s*;\s*cause\s*=\s*(\d+)").captures(&rh).and_then(|m| m[1].parse::<u32>().ok()) else { continue };
                let (name, sev, rec) = match kb::q850(cause) {
                    Some((n, s, r)) => (n.to_string(), s, r),
                    None => (format!("Cause {cause}"), "warning", ""),
                };
                if matches!(sev, "ok" | "info") && cause != 102 {
                    continue;
                }
                let detail = format!("{} from {} carried Reason: {rh}", self.msgs[i].label(), self.msgs[i].src);
                let recs: Vec<&str> = if rec.is_empty() { Vec::new() } else { vec![rec] };
                self.add(sev, "Q.850 cause", format!("Q.850 cause {cause}: {name}"), detail, &recs, &[i], Some(c), &[], None);
            }
        }
    }

    // ------------------------------------------------------------------ audio rules
    fn audio_rules(&mut self) {
        if self.streams.is_empty() {
            return;
        }
        let streams = std::mem::take(&mut self.streams);
        for c in 0..self.calls.len() {
            let call = &self.calls[c];
            if call.kind != "call" || call.answer_ts.is_none() {
                continue;
            }
            let (Some(fin), bye, ids) = (call.fin, call.bye, call.streams.clone()) else { continue };
            let pairs = call.sdp_pairs.clone().unwrap_or_default();
            let Some(&(mut o, mut a)) = pairs.last() else { continue };
            // use the final negotiated pair at answer time
            let fin_ts = self.msgs[fin].ts;
            for &(oi, ai) in &pairs {
                if self.msgs[ai].ts <= fin_ts + 0.5 {
                    (o, a) = (oi, ai);
                }
            }
            let audio = |m: &Msg| {
                let md = m.sdp.as_ref()?.media.iter().find(|x| x.kind == "audio")?;
                Some((md.c.clone(), md.port, md.direction.clone()))
            };
            let (Some((oc, op, od)), Some((ac, ap, ad))) = (audio(&self.msgs[o]), audio(&self.msgs[a])) else { continue };
            if ap == 0 {
                continue;
            }
            let (o_src, a_src) = (self.msgs[o].src.clone(), self.msgs[a].src.clone());
            let mine: Vec<&Stream> = ids.iter().filter_map(|&i| streams.get(i)).collect();
            let end = bye.map_or_else(|| self.msgs.last().map_or(0.0, |m| m.ts), |b| self.msgs[b].ts);
            // side A = offerer, side B = answerer
            let at = |ip: &str, port: u32, ip2: &str, port2: u32| -> Vec<&Stream> {
                mine.iter().copied().filter(|s| (s.dst == ip && s.dport == port) || (s.src == ip2 && s.sport == port2)).collect()
            };
            let mut to_b = at(&ac, ap, &oc, op);
            let mut to_a = at(&oc, op, &ac, ap);
            // any other matched streams of this call (re-INVITE / MTP / NAT)
            let others: Vec<&Stream> = mine.iter().copied()
                .filter(|s| !to_b.iter().chain(&to_a).any(|x| x.id == s.id)).collect();
            for s in others {
                if s.src == o_src || s.src == oc || s.dst == a_src || s.dst == ac {
                    to_b.push(s);
                } else {
                    to_a.push(s);
                }
            }
            let dur = end - fin_ts;
            let ev: Vec<usize> = std::iter::once(fin).chain(bye).collect();
            let want_ab = matches!(ad.as_str(), "sendrecv" | "recvonly") && matches!(od.as_str(), "sendrecv" | "sendonly");
            let want_ba = matches!(ad.as_str(), "sendrecv" | "sendonly") && matches!(od.as_str(), "sendrecv" | "recvonly");
            if dur > 2.0 {
                if to_b.is_empty() && to_a.is_empty() {
                    self.add("critical", "Audio", "No audio: no RTP in either direction",
                        format!("The call was up for {dur:.0} s but no RTP to/from the negotiated addresses was captured ({o_src} ({oc}:{op}) ⇄ {a_src} ({ac}:{ap}))."),
                        &["Check that the capture point is in the media path (media may flow directly between phones, bypassing this point).",
                            "Check firewall rules for the RTP port range (CUCM/phones 16384-32767) in both directions.",
                            "Check the SDP addresses are routable from each side (NAT / private IPs).",
                            "If an MTP/transcoder is involved, check it is registered and reachable."], &ev, Some(c), &[], None);
                } else if want_ab && to_b.is_empty() {
                    self.one_way(c, &ev, (&o_src, &oc, op), (&a_src, &ac, ap), dur);
                } else if want_ba && to_a.is_empty() {
                    self.one_way(c, &ev, (&a_src, &ac, ap), (&o_src, &oc, op), dur);
                }
            }
            for s in to_b.into_iter().chain(to_a) {
                self.stream_rules(s, Some(c), Some(end));
            }
        }
        for s in streams.iter().filter(|s| s.call.is_none()) {
            self.stream_rules(s, None, None);
        }
        // RTCP: far end reporting loss (loss downstream of the capture point)
        let mut worst: Vec<rtp::Report> = Vec::new();
        for r in self.rtcp.iter().filter(|r| r.fraction_lost_pct >= 5.0) {
            match worst.iter_mut().find(|w| w.from == r.from) {
                Some(w) if w.fraction_lost_pct < r.fraction_lost_pct => *w = r.clone(),
                Some(_) => {}
                None => worst.push(r.clone()),
            }
        }
        for r in worst {
            let about = streams.iter().rev().find(|s| s.ssrc == r.ssrc);
            let call = about.and_then(|s| s.call);
            let ids: Vec<usize> = about.map(|s| s.id).into_iter().collect();
            self.add("warning", "Audio", format!("RTCP: {} reports {}% packet loss", r.from, pf(r.fraction_lost_pct)),
                "The receiver reports loss in its RTCP receiver report - loss may be happening after the capture point.",
                &["Check QoS (DSCP EF for RTP) end-to-end, especially WAN/VPN links and Wi-Fi.",
                    "Compare with the loss measured in this capture to locate where packets are lost."], &[], call, &ids, Some(r.ts));
        }
        self.streams = streams;
    }

    fn one_way(&mut self, c: usize, ev: &[usize], sender: (&str, &str, u32), receiver: (&str, &str, u32), dur: f64) {
        let sender_full = format!("{} ({}:{})", sender.0, sender.1, sender.2);
        let receiver_full = format!("{} ({}:{})", receiver.0, receiver.1, receiver.2);
        let (s0, r0) = (sender.0, receiver.0);
        let check = format!("Check whether {s0} can route to the address in the other side's SDP (NAT / missing route / firewall).");
        let id = self.add("critical", "Audio", format!("One-way audio: no RTP from {s0}"),
            format!("RTP from {receiver_full} reaches {sender_full}, but nothing was captured in the other direction ({sender_full} → {receiver_full}) during {dur:.0} s of call. The party at {r0} hears nothing."),
            &[&check, "If the sender is behind NAT, enable symmetric RTP / media latching on the SBC, or fix the SDP address.",
                "Check the RTP is not blocked one way by an ACL/firewall (UDP 16384-32767).",
                "Capture closer to the sender to confirm whether it transmits at all (mic mute, MTP or transcoder issue)."], ev, Some(c), &[], None);
        let ts = self.msgs[ev[0]].ts + 0.05;
        self.issues[id].ghost = Some(Ghost { from: sender.1.to_string(), to: receiver.1.to_string(), ts, label: "no RTP captured" });
    }

    fn stream_rules(&mut self, s: &Stream, c: Option<usize>, end: Option<f64>) {
        let st = &s.stats;
        let lbl = format!("RTP {}→{} ({})", s.src, s.dst, st.codec);
        let sid = [s.id];
        if st.duration < 1.0 && st.packets < 50 {
            return;
        }
        let start = Some(st.start);
        if st.loss_pct >= 1.0 {
            let sev = if st.loss_pct >= 5.0 { "critical" } else { "warning" };
            self.add(sev, "Audio", format!("Packet loss {}% on {lbl}", pf(st.loss_pct)),
                format!("{} of {} packets lost. >1% loss is audible with G.711, >5% makes speech choppy/robotic.", st.lost, st.expected),
                &["Check interface errors / drops and congestion on the path (WAN, VPN, Wi-Fi).",
                    "Apply QoS: mark RTP DSCP EF (46) at the source and honour it on every hop; prioritise voice in the LLQ.",
                    "Compare captures on both ends to locate the lossy segment."], &[], c, &sid, start);
        }
        if st.jitter_mean > 30.0 || st.jitter_max > 80.0 {
            let sev = if st.jitter_mean > 60.0 { "critical" } else { "warning" };
            self.add(sev, "Audio", format!("High jitter on {lbl} (mean {} ms, max {} ms)", pf(st.jitter_mean), pf(st.jitter_max)),
                "Jitter beyond the jitter-buffer size causes late packets to be discarded (heard as clipping).",
                &["Prioritise voice with QoS (EF/LLQ) and avoid congested links.",
                    "Check for Wi-Fi roaming, CPU-bound softphones, or VPN/SD-WAN re-routing.",
                    "Consider adaptive jitter buffers on gateways/endpoints."], &[], c, &sid, start);
        }
        if st.delta_max > 250.0 && st.duration > 2.0 {
            self.add("warning", "Audio", format!("Audio gap of {:.0} ms on {lbl}", st.delta_max),
                "A gap between RTP packets that long is heard as a drop-out.",
                &["Look at what happened at that moment (re-INVITE, network event, Wi-Fi roam).",
                    "Check for silence suppression / VAD on the sender - it creates intentional gaps (disable VAD for clarity)."],
                &[], c, &sid, st.delta_max_ts);
        }
        if st.mos < 3.6 && st.duration > 2.0 {
            let sev = if st.mos < 3.1 { "critical" } else { "warning" };
            self.add(sev, "Audio", format!("Low estimated MOS {} on {lbl}", pf(st.mos)),
                format!("E-model estimate (R={}) based on codec, loss and jitter. 4.0+ good, 3.6 fair, below 3.1 poor.", pf(st.r)),
                &["Fix the underlying loss/jitter first; consider a more robust codec (G.722/Opus with PLC) on lossy links."], &[], c, &sid, start);
        }
        if !s.negotiated.is_empty() {
            let bad: Vec<String> = st.pts.keys().filter(|p| {
                let known = p.parse::<u32>().is_ok_and(|v| s.negotiated.contains(&v));
                let name = st.pt_names.get(*p).and_then(Value::as_str).unwrap_or("");
                !known && name != "CN" && name != "TELEPHONE-EVENT"
            }).cloned().collect();
            if !bad.is_empty() {
                self.add("warning", "Audio", format!("Unexpected RTP payload type [{}] on {lbl}", bad.join(", ")),
                    "The stream uses a payload type not negotiated in SDP - the receiver may discard it (no audio).",
                    &["Check codec negotiation and dynamic payload type mapping (e.g. telephone-event 101 vs 96) on both sides."], &[], c, &sid, start);
            }
        }
        if let Some(lvl) = &st.level {
            if lvl.silent_pct > 95.0 && st.duration > 4.0 {
                self.add("warning", "Audio", format!("RTP flows but carries silence: {lbl}"),
                    format!("{}% of the stream is below -55 dBov - packets arrive but nobody can be heard (muted mic, wrong audio device, or a transcoder/MTP producing silence).", pf(lvl.silent_pct)),
                    &["Check mute state and audio device on the sending endpoint.",
                        "If the stream passes an MTP/transcoder/conference bridge, check that resource.",
                        "Listen to the stream with the play button to confirm."], &[], c, &sid, start);
            }
        }
        if st.out_of_order > 5 {
            self.add("info", "Audio", format!("{} out-of-order RTP packets on {lbl}", st.out_of_order),
                "Packets arrive out of order - often load-balanced/multipath links.", &["Check ECMP / SD-WAN per-packet load balancing."], &[], c, &sid, start);
        }
        if private(&s.dst) && is_ip(&s.src) && !private(&s.src) {
            self.add("critical", "NAT", format!("RTP sent to private address {}: {lbl}", s.dst),
                format!("{} (public) sends media to {}:{}, a private address taken from the far end's SDP. It is not routable across the Internet, so the far end hears nothing (one-way audio).", s.src, s.dst, s.dport),
                &["Fix the SDP address on the NAT side: SBC/ALG must replace the private c= address with the public one.",
                    "Or enable symmetric RTP / media latching so media is returned to the address RTP is received from (CUBE: 'media flow-around' off + NAT settings; most ITSP SBCs: 'latching').",
                    "For remote phones, use Expressway/MRA or a VPN instead of plain NAT."], &[], c, &sid, start);
        }
        if s.nat {
            self.add("info", "NAT", format!("RTP address differs from SDP for {lbl}"),
                "The stream matched the call only by port: the IP in the SDP is not the IP RTP actually uses (NAT).",
                &["Make sure the far end uses symmetric RTP / latching, otherwise expect one-way audio."], &[], c, &sid, start);
        }
        if let (Some(ci), Some(end)) = (c, end) {
            if self.calls[ci].bye.is_some() && end - st.end > 5.0 && st.duration > 1.0 {
                self.add("warning", "Audio", format!("Media stopped {:.0} s before the call ended: {lbl}", end - st.end),
                    "RTP stopped while the call stayed up - users hear silence, and many devices clear the call on media inactivity.",
                    &["Check what happened when media stopped (re-INVITE to another address, network failure, hold).",
                        "Check for a mid-call re-INVITE that moved media to an MTP/another IP that is unreachable."], &[], c, &sid, Some(st.end));
            }
        }
    }

    // ------------------------------------------------------------------ dial-peer / CCAPI debugs
    fn gateway_rules(&mut self, gateway: &mut [Attempt]) {
        for (n, g) in gateway.iter_mut().enumerate() {
            g.id = n;
            let mut worst = 3;
            for (sev, title, detail, recs) in diagnose(g) {
                let recs: Vec<&str> = recs.iter().map(String::as_str).collect();
                let id = self.add(sev, "Dial-peer / CCAPI", title, detail, &recs, &[], None, &[], Some(g.start));
                self.issues[id].gw = Some(n);
                worst = worst.min(sev_order(sev));
            }
            g.worst = ["critical", "warning", "info", "ok"][worst as usize];
        }
    }

    // ------------------------------------------------------------------ related legs
    fn related(&mut self) {
        let calls: Vec<usize> = self.calls.iter().filter(|c| c.kind == "call").map(|c| c.id).collect();
        let mut parent: Vec<usize> = (0..self.calls.len()).collect();
        fn find(p: &mut [usize], mut x: usize) -> usize {
            while p[x] != x {
                p[x] = p[p[x]];
                x = p[x];
            }
            x
        }
        let digits = |s: &str| {
            let d: String = s.chars().filter(char::is_ascii_digit).collect();
            (d.len() >= 4).then(|| d[d.len().saturating_sub(7)..].to_string())
        };
        for (i, &a) in calls.iter().enumerate() {
            for &b in &calls[i + 1..] {
                let (x, y) = (&self.calls[a], &self.calls[b]);
                if y.start - x.start > 10.0 {
                    break;
                }
                let same_sid = x.session_id.is_some() && x.session_id == y.session_id;
                let same_num = digits(&x.to).is_some() && digits(&x.to) == digits(&y.to);
                let pair = |c: &Call| BTreeSet::from([c.caller.clone(), c.callee.clone()]);
                if same_sid || (same_num && pair(x) != pair(y)) {
                    let (ra, rb) = (find(&mut parent, a), find(&mut parent, b));
                    parent[rb] = ra;
                }
            }
        }
        let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
        for &c in &calls {
            groups.entry(find(&mut parent, c)).or_default().push(c);
        }
        for ids in groups.into_values().filter(|g| g.len() > 1) {
            for &i in &ids {
                self.calls[i].related = Some(ids.clone());
            }
        }
    }
}

/// What the window needs to keep after an analysis, for audio playback and export.
pub struct Outcome {
    pub data: Value,
    pub streams: Vec<Stream>,
}

pub fn analyse(sources: &[Source]) -> Result<Outcome, String> {
    let mut inp = load(sources)?;
    let mut msgs = std::mem::take(&mut inp.msgs);
    msgs.sort_by(|a, b| a.ts.total_cmp(&b.ts).then(a.frame.unwrap_or(0).cmp(&b.frame.unwrap_or(0))));
    let udp = std::mem::take(&mut inp.udp);
    let mut gateway = std::mem::take(&mut inp.gateway);
    inp.gateway = Vec::new();
    let mut a = Analysis {
        msgs, issues: Vec::new(), calls: Vec::new(), streams: Vec::new(), rtcp: Vec::new(), dup_capture: 0,
        opt_issues: HashMap::new(),
    };
    a.dedupe();
    a.retrans();
    a.dialogs();
    let endpoints = a.endpoints();
    a.rtp(&udp);
    drop(udp);
    let has_gateway = !gateway.is_empty();
    if has_gateway {
        inp.gateway = vec![Attempt::default()]; // tells global() there is something to show
    }
    a.global(&inp);
    for c in 0..a.calls.len() {
        a.call_rules(c);
    }
    a.audio_rules();
    a.related();
    a.gateway_rules(&mut gateway);
    let data = result(&mut a, &inp, &gateway, endpoints);
    Ok(Outcome { data, streams: a.streams })
}

fn result(a: &mut Analysis, inp: &Input, gateway: &[Attempt], endpoints: Vec<Endpoint>) -> Value {
    a.issues.sort_by(|x, y| sev_order(x.severity).cmp(&sev_order(y.severity)).then(x.ts.unwrap_or(0.0).total_cmp(&y.ts.unwrap_or(0.0))));
    let remap: HashMap<usize, usize> = a.issues.iter().enumerate().map(|(i, s)| (s.id, i)).collect();
    for (i, s) in a.issues.iter_mut().enumerate() {
        s.id = i;
    }
    let codecs: Vec<Option<String>> = a.calls.iter().map(|c| {
        let from_rtp = a.streams.iter().find(|s| s.call == Some(c.id)).map(|s| s.stats.codec.clone());
        from_rtp.or_else(|| {
            c.ms.iter().filter_map(|&i| {
                let m = &a.msgs[i];
                let sdp = m.sdp.as_ref().filter(|_| !m.is_request && m.status < 300 && m.method == "INVITE")?;
                let md = sdp.media.iter().find(|x| x.kind == "audio")?;
                md.codecs.first().map(|x| short_codec(x).to_string())
            }).last()
        })
    }).collect();
    let calls_out: Vec<Value> = a.calls.iter().zip(codecs).map(|(c, codec)| {
        let mut issues: Vec<usize> = c.issues.iter().map(|i| remap[i]).collect();
        issues.sort_unstable();
        let worst = issues.iter().map(|&i| sev_order(a.issues[i].severity)).min().unwrap_or(3);
        let mut o = Map::new();
        let mut put = |k: &str, v: Value| {
            o.insert(k.into(), v);
        };
        put("id", json!(c.id));
        put("call_id", json!(c.call_id));
        put("kind", json!(c.kind));
        put("method", json!(c.method));
        put("from", json!(c.from));
        put("from_display", json!(c.from_display));
        put("to", json!(c.to));
        put("ruri", json!(c.ruri));
        put("caller", json!(c.caller));
        put("callee", json!(c.callee));
        put("start", json!(c.start));
        put("end", json!(c.end));
        put("msgs", json!(c.ms));
        put("issues", json!(issues));
        put("streams", json!(c.streams));
        put("state", json!(c.state));
        put("status", json!(c.status));
        put("related", json!(c.related));
        put("session_id", json!(c.session_id));
        if c.kind == "call" {
            put("pdd_ms", json!(c.pdd_ms));
            put("setup_ms", json!(c.setup_ms));
            put("answer_ts", json!(c.answer_ts));
            if let Some(h) = c.hangup_by {
                put("hangup_by", json!(h));
            }
            if let Some(d) = c.duration {
                put("duration", json!(d));
            }
            put("agents", Value::Object(c.agents.iter().map(|x| (x.0.clone(), json!(x.1))).collect()));
            if let Some(p) = &c.sdp_pairs {
                put("sdp_pairs", json!(p));
            }
        } else {
            put("requests", json!(c.requests));
        }
        put("worst", json!(["critical", "warning", "info", "ok"][worst as usize]));
        put("codec", json!(codec));
        Value::Object(o)
    }).collect();
    let streams_out: Vec<Value> = a.streams.iter().map(|s| {
        let mut d = serde_json::to_value(&s.stats).unwrap_or_default();
        let issues: Vec<usize> = a.issues.iter().filter(|i| i.streams.contains(&s.id)).map(|i| i.id).collect();
        if let Some(o) = d.as_object_mut() {
            for (k, v) in [("id", json!(s.id)), ("src", json!(s.src)), ("sport", json!(s.sport)), ("dst", json!(s.dst)),
                ("dport", json!(s.dport)), ("ssrc", json!(format!("0x{:08X}", s.ssrc))), ("call", json!(s.call)), ("issues", json!(issues))]
            {
                o.insert(k.into(), v);
            }
        }
        d
    }).collect();
    let eps: Map<String, Value> = endpoints.into_iter().map(|e| {
        let ports: Vec<u32> = e.ports.into_iter().filter(|&p| p != 0).collect();
        (e.ip.clone(), json!({"ip": e.ip, "ua": e.ua, "ports": ports, "count": e.count, "private": e.private}))
    }).collect();
    let sev = |k: &str| a.issues.iter().filter(|i| i.severity == k).count();
    let calls: Vec<&Call> = a.calls.iter().filter(|c| c.kind == "call").collect();
    let mos: Vec<f64> = a.streams.iter().filter(|s| s.stats.duration > 2.0).map(|s| s.stats.mos).collect();
    let times: Vec<f64> = a.msgs.iter().map(|m| m.ts).chain(gateway.iter().flat_map(|g| [g.start, g.end])).collect();
    let t0 = times.iter().copied().reduce(f64::min).unwrap_or(0.0);
    let t1 = times.iter().copied().reduce(f64::max).unwrap_or(0.0);
    let start_text = if t0 > 86400.0 * 365.0 {
        chrono::Local.timestamp_opt(t0.floor() as i64, 0).earliest()
            .map_or(String::new(), |d| d.format("%Y-%m-%d %H:%M:%S").to_string())
    } else {
        String::new()
    };
    let summary = json!({
        "messages": a.msgs.len(), "dialogs": calls_out.len(), "calls": calls.len(),
        "answered": calls.iter().filter(|c| c.answer_ts.is_some()).count(),
        "failed": calls.iter().filter(|c| c.status.is_some_and(|s| s >= 300 && s != 487 && s != 486)).count(),
        "streams": streams_out.len(),
        "issues": {"critical": sev("critical"), "warning": sev("warning"), "info": sev("info")},
        "mos_min": mos.iter().copied().reduce(f64::min),
        "mos_avg": (!mos.is_empty()).then(|| round(mos.iter().sum::<f64>() / mos.len() as f64, 2)),
        "start": t0, "end": t1, "gateway": gateway.len(), "start_text": start_text,
        "time_only": (t0 > 0.0 && t0 < 86400.0 * 2.0) || (inp.text && !inp.pcap && t0 < 86400.0 * 2.0),
        "has_pcap": inp.pcap, "has_text": inp.text, "errors": inp.errors,
    });
    let messages: Vec<_> = a.msgs.iter().map(Msg::out).collect();
    json!({
        "version": VERSION,
        "generated": chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
        "sources": inp.origins,
        "summary": summary,
        "endpoints": eps,
        "messages": messages,
        "calls": calls_out,
        "streams": streams_out,
        "issues": a.issues,
        "rtcp": &a.rtcp[..a.rtcp.len().min(500)],
        "gateway": gateway,
    })
}
