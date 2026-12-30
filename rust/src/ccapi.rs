//! CUBE/IOS 'debug voip ccapi inout' and 'debug voip dialpeer inout': dial-peers, progress, causes.
use crate::textlog::ts;
use crate::util::{cap, head, lines};
use crate::{kb, re};
use regex::Regex;
use serde::Serialize;

const WINDOW: f64 = 5.0; // seconds: entries without a GUID are joined to an attempt this recent

struct Entry {
    ts: Option<f64>,
    time: f64,
    cid: i64,
    guid: Option<String>,
    module: String,
    func: String,
    body: Vec<String>,
    text: String,
    line: usize,
}

#[derive(Serialize)]
pub struct Event {
    ts: f64,
    line: usize,
    module: String,
    func: String,
    cid: i64,
    note: Option<String>,
    text: String,
}

#[derive(Serialize)]
pub struct Leg {
    dp: u64,
    cause: Option<u32>,
}

pub type Finding = (&'static str, String, String, Vec<String>);

#[derive(Serialize, Default)]
pub struct Attempt {
    pub guid: Option<String>,
    pub cids: Vec<i64>,
    pub calling: Option<String>,
    pub called: Option<String>,
    pub calling_out: Option<String>,
    pub called_out: Option<String>,
    pub in_dp: Option<u64>,
    pub in_rule: Option<String>,
    pub out_dps: Vec<u64>,
    pub tried: Vec<u64>,
    pub legs: Vec<Leg>,
    pub no_match: bool,
    pub setup: bool,
    pub outbound: bool,
    pub proceeding: bool,
    pub alerted: bool,
    pub connected: bool,
    pub cause: Option<u32>,
    pub cause_from: Option<String>,
    pub start: f64,
    pub end: f64,
    pub events: Vec<Event>,
    pub origin: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Finding>,
    pub id: usize,
    pub worst: &'static str,
    pub state: String,
}

fn stamp() -> &'static Regex {
    re!(r"^\s*(?:\d+:\s*)?\*?(?:[A-Z][a-z]{2} +\d{1,2}(?: +\d{4})? +|\d{4}[-/]\d\d[-/]\d\d[ T])?\d{1,2}:\d\d:\d\d(?:\.\d+)?(?: [A-Z]{2,5})?:?")
}

fn entries(text: &str) -> Vec<Entry> {
    // //<callid>/<GUID>/<MODULE>/<function>:
    let header = re!(r"//(-?\d+)/([0-9A-Fa-fx]{12})/(CCAPI|DPM)/(\w+):?(.*)$");
    let other = re!(r"//-?\d+/[0-9A-Fa-fx]{12}/|%[A-Z0-9_]+-\d-[A-Z0-9_]+:|^(?:SIP/2\.0|[A-Z]{3,10} sips?:)");
    let continuation = re!(r"^(?:\s|:|confID|cc_)");
    let mut out: Vec<Entry> = Vec::new();
    let mut open = false;
    for (n, line) in lines(text).iter().enumerate() {
        if let Some(m) = header.captures(line) {
            let guid = &m[2];
            let rest = m[5].trim();
            out.push(Entry {
                ts: ts(&line[..m.get(0).map_or(0, |x| x.start())]),
                time: 0.0,
                cid: m[1].parse().unwrap_or(-1),
                guid: (!guid.to_lowercase().contains('x')).then(|| guid.to_uppercase()),
                module: m[3].to_string(),
                func: m[4].to_string(),
                body: if rest.is_empty() { Vec::new() } else { vec![rest.to_string()] },
                text: String::new(),
                line: n + 1,
            });
            open = true;
        } else if open {
            if line.trim().is_empty() || other.is_match(line) {
                open = false;
                continue;
            }
            let mut line = line.as_str();
            if let Some(s) = stamp().find(line) {
                // a stamped line belongs to this entry only if it is indented or an obvious continuation
                let mut rest = line[s.end()..].chars();
                rest.next();
                line = rest.as_str();
                if !continuation.is_match(line) {
                    open = false;
                    continue;
                }
            }
            if let Some(cur) = out.last_mut() {
                cur.body.push(line.trim().to_string());
            }
        }
    }
    let mut last = 0.0;
    for e in &mut out {
        e.time = e.ts.unwrap_or(last + 0.001);
        last = e.time;
        e.text = e.body.join(" ");
    }
    out
}

fn some(v: Option<&str>) -> Option<String> {
    v.map(str::to_string).filter(|s| !s.is_empty())
}

fn calling_number(t: &str) -> Option<String> {
    some(cap(re!(r"Calling Number=\s*(?:sips?:|tel:)?([+*#0-9A-Za-z._-]*)"), t))
}

fn called_number(t: &str) -> Option<String> {
    some(cap(re!(r"Called Number=\s*(?:sips?:|tel:)?([+*#0-9A-Za-z._-]*)"), t))
}

/// Which attempt does this entry belong to? GUID first, then call id, then numbers/time.
fn pick(attempts: &[Attempt], e: &Entry, calling: &Option<String>, called: &Option<String>, incoming_start: bool) -> Option<usize> {
    if e.guid.is_some() {
        if let Some(i) = attempts.iter().rposition(|a| a.guid == e.guid) {
            return Some(i);
        }
    }
    if e.cid >= 0 {
        if let Some(i) = attempts.iter().rposition(|a| a.cids.contains(&e.cid)) {
            return Some(i);
        }
    }
    attempts.iter().rposition(|a| {
        if e.time - a.end > WINDOW || (e.guid.is_some() && a.guid.is_some()) || (incoming_start && (a.setup || a.in_dp.is_some())) {
            return false;
        }
        let nums = [&a.calling, &a.called, &a.calling_out, &a.called_out];
        let known = |n: &Option<String>| n.is_some() && nums.contains(&n);
        let by_number = match called {
            Some(_) => known(called),
            None => calling.is_none() || known(calling),
        };
        // the outbound lookup may carry a translated number
        by_number || (e.guid.is_none() && called.is_some() && !a.outbound && a.in_dp.is_some() && a.out_dps.is_empty())
    })
}

fn q850_name(c: u32) -> &'static str {
    kb::q850(c).map_or("unknown", |x| x.0)
}

fn apply(a: &mut Attempt, e: &Entry) {
    let (t, f) = (e.text.as_str(), e.func.as_str());
    let (calling, called) = (calling_number(t), called_number(t));
    let mut note = None;
    if e.cid >= 0 && !a.cids.contains(&e.cid) {
        a.cids.push(e.cid);
    }
    if e.guid.is_some() && a.guid.is_none() {
        a.guid = e.guid.clone();
    }
    let in_dp = cap(re!(r"Incoming Dial-peer=(\d+)"), t).and_then(|d| d.parse::<u64>().ok());

    if e.module == "DPM" {
        let incoming = f.contains("Incoming");
        if let Some(dp) = in_dp {
            a.in_dp = Some(dp);
            a.in_rule = some(cap(re!(r"after (DP_MATCH_\w+)"), t)).or(a.in_rule.take());
            let rule = a.in_rule.as_ref().map_or(String::new(), |r| format!(" ({r})"));
            note = Some(format!("Incoming dial-peer {dp}{rule}"));
        }
        let tags: Vec<u64> = re!(r"Dial-peer Tag=(\d+)").captures_iter(t).filter_map(|c| c[1].parse().ok()).collect();
        if !tags.is_empty() {
            note = Some(format!("Outgoing dial-peer match list: {}", join(&tags, ", ")));
            a.out_dps = tags;
            a.no_match = false;
        } else if !incoming && re!(r"NO_MATCH|Result=(?:Fail\w*)?\(?-1").is_match(t) {
            a.no_match = true;
            let num = called.as_ref().or(a.called_out.as_ref()).or(a.called.as_ref()).cloned().unwrap_or_default();
            note = Some(format!("No outgoing dial-peer matched {num}"));
        } else if incoming && t.contains("NO_MATCH") {
            a.in_dp = a.in_dp.or(Some(0));
            note = Some("No incoming dial-peer matched".into());
        }
        if incoming {
            a.calling = a.calling.take().or(calling);
            a.called = a.called.take().or(called);
        } else {
            a.called_out = called.or(a.called_out.take());
        }
    } else if f.starts_with("cc_api_call_setup_ind") {
        a.setup = true;
        a.calling = calling.or(a.calling.take());
        a.called = called.or(a.called.take());
        a.in_dp = in_dp.or(a.in_dp);
        note = Some(format!("Call setup received: {} -> {}", a.calling.as_deref().unwrap_or("?"), a.called.as_deref().unwrap_or("?")));
    } else if matches!(f, "ccCallSetupRequest" | "ccIFCallSetupRequestPrivate" | "ccIFCallSetupRequest_event" | "ccCallSetupContext") {
        a.outbound = true;
        a.calling_out = calling.or(a.calling_out.take());
        a.called_out = called.or(a.called_out.take());
        if let Some(dp) = cap(re!(r"Outgoing Dial-peer=(\d+)"), t).and_then(|d| d.parse::<u64>().ok()) {
            if a.tried.last() != Some(&dp) {
                a.tried.push(dp);
                a.legs.push(Leg { dp, cause: None });
                note = Some(format!("Outbound setup on dial-peer {dp}"));
            }
        }
    } else if f == "cc_api_call_proceeding" {
        a.proceeding = true;
        note = Some("Proceeding".into());
    } else if f == "cc_api_call_alert" || f == "cc_api_call_cut_progress" {
        a.alerted = true;
        note = Some(if f.ends_with("alert") { "Alerting" } else { "Progress (early media)" }.into());
    } else if f == "cc_api_call_connected" {
        a.connected = true;
        note = Some("Connected".into());
    } else if f == "cc_api_call_disconnected" || f == "ccCallDisconnect" {
        if let Some(cause) = cap(re!(r"Cause Value=(\d+)"), t).and_then(|c| c.parse::<u32>().ok()) {
            let who = if f == "cc_api_call_disconnected" { "received from a call leg" } else { "set by the gateway" };
            // the first cause seen on each dial-peer attempt is the real one; later legs only echo it
            match a.legs.last_mut() {
                Some(leg) if leg.cause.is_none() => {
                    leg.cause = Some(cause);
                    if !a.connected || a.cause.is_none() {
                        a.cause = Some(cause);
                        a.cause_from = Some(who.into());
                    }
                }
                _ if a.cause.is_none() => {
                    a.cause = Some(cause);
                    a.cause_from = Some(who.into());
                }
                _ => {}
            }
            note = Some(format!("Disconnect, cause {cause} ({}), {who}", q850_name(cause)));
        }
    }

    a.end = e.time;
    let body = e.body.join("\n");
    a.events.push(Event {
        ts: e.time, line: e.line, module: e.module.clone(), func: e.func.clone(), cid: e.cid, note,
        text: head(&body, 4000).to_string(),
    });
}

fn join(v: &[u64], sep: &str) -> String {
    v.iter().map(u64::to_string).collect::<Vec<_>>().join(sep)
}

/// The gateway call attempts found in a debug log.
pub fn parse_gateway(text: &str, origin: &str) -> Vec<Attempt> {
    let mut attempts: Vec<Attempt> = Vec::new();
    for e in entries(text) {
        let (calling, called) = (calling_number(&e.text), called_number(&e.text));
        let incoming_start = e.module == "DPM" && e.func.contains("Incoming") && (calling.is_some() || called.is_some())
            && !e.text.contains("Result=");
        let mut found = pick(&attempts, &e, &calling, &called, incoming_start);
        // the CCAPI setup indication that follows the incoming lookup must join it, not start again
        if found.is_none() && (e.func.starts_with("cc_api_display_ie") || e.func.starts_with("cc_api_call_setup")) {
            found = attempts.iter().rposition(|x| !x.setup && e.time - x.end <= WINDOW && (x.guid.is_none() || x.guid == e.guid));
        }
        let i = match found {
            Some(i) => i,
            None => {
                if e.guid.is_none() && calling.is_none() && called.is_none() {
                    continue; // housekeeping (feature VSA etc.) with nothing to attach it to
                }
                attempts.push(Attempt {
                    guid: e.guid.clone(), start: e.time, end: e.time, origin: origin.into(), ..Attempt::default()
                });
                attempts.len() - 1
            }
        };
        apply(&mut attempts[i], &e);
    }
    evidence(text, &mut attempts);
    attempts
}

fn cause_help(c: u32) -> Option<&'static [&'static str]> {
    Some(match c {
        1 => &["Check the dial-peer 'destination-pattern' and any 'voice translation-rule' - the far end does not know this number.",
            "Test with 'show dialplan number <number>' and 'test voice translation-rule <n> <number>'."],
        3 => &["Check IP routing to the 'session target' of the outgoing dial-peer."],
        21 => &["Check the calling number (CLI) presented to the provider and any call-block / COR configuration."],
        28 => &["Fix the digits sent: check translation profiles, 'forward-digits' / 'prefix' and the ISDN type/plan."],
        34 => &["Check 'max-conn' on the dial-peers and free channels on the trunk ('show call active voice brief')."],
        38 => &["Check the trunk: 'show sip-ua status registrar', OPTIONS keepalive state ('show dial-peer voice summary'), PRI layer 1/2."],
        41 => &["Check the next hop answers SIP ('debug ccsip messages'); check the dial-peer is not busied out."],
        47 => &["Check DSP / transcoder / CUBE session resources: 'show voice dsp group all', 'show sccp ccm group', CAC limits."],
        57 => &["Check the bearer capability / COR configuration on the dial-peers."],
        63 => &["Check codec and DTMF configuration on both dial-peers ('voice class codec')."],
        65 => &["Codec mismatch: compare 'codec' / 'voice class codec' on both dial-peers, or add a transcoder."],
        88 => &["Codec or media mismatch: compare 'codec' and 'dtmf-relay' on both dial-peers."],
        102 => &["A timer expired: check signalling reaches the next hop and responses come back (ACL, firewall, 'bind' source interface)."],
        127 => &["Interworking failure: collect 'debug ccsip messages' for the far leg to see the real SIP response."],
        _ => return None,
    })
}

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// Findings for one attempt; also sets its state.
pub fn diagnose(a: &mut Attempt) -> Vec<Finding> {
    let mut out: Vec<Finding> = a.evidence.clone();
    let num = a.called_out.clone().or_else(|| a.called.clone()).unwrap_or_else(|| "?".into());
    let who = format!("{} -> {}", a.calling.as_deref().unwrap_or("?"), a.called.as_deref().unwrap_or(&num));

    a.state = if a.connected {
        match a.cause {
            None | Some(16) => "Connected".into(),
            Some(c) => format!("Connected, then cause {c}"),
        }
    } else if let Some(c) = a.cause {
        format!("Failed, cause {c}")
    } else if a.no_match {
        "No outgoing dial-peer".into()
    } else if a.alerted {
        "Ringing (log ends)".into()
    } else if a.setup || a.outbound {
        "Setup (log ends)".into()
    } else {
        "Dial-peer lookup only".into()
    };

    if a.in_dp == Some(0) {
        out.push(("critical", format!("Incoming call matched default dial-peer 0 ({who})"),
            "No configured inbound dial-peer matched, so IOS uses dial-peer 0: no codec preference, DTMF relay, VAD or binding settings of yours apply.".into(),
            owned(&["Add an inbound dial-peer for this leg with 'incoming called-number', 'incoming uri via' or 'answer-address'.",
                "For SIP trunks prefer 'incoming uri via <tag>' so the match depends on the peer's address."])));
    }
    if a.no_match && a.out_dps.is_empty() && !a.connected {
        out.push(("critical", format!("No outgoing dial-peer matches {num}"),
            format!("The dial-peer lookup for {who} returned no match, so the gateway rejects the call (usually cause 1 / SIP 404)."),
            vec![format!("Run 'show dialplan number {num}' and check 'destination-pattern' on the outbound dial-peers."),
                "Check the translation profile on the inbound dial-peer / trunk has not changed the number unexpectedly.".into(),
                "Check 'show dial-peer voice summary': the dial-peer must be admin up and operationally up.".into()]));
    }
    if a.tried.len() > 1 {
        out.push((if a.connected { "warning" } else { "critical" },
            format!("Dial-peer hunting: tried {} for {num}", join(&a.tried, ", ")),
            if a.connected { "The call connected only after failover from the first dial-peer." }
            else { "The gateway hunted through several dial-peers and none completed the call." }.into(),
            vec![format!("Find out why dial-peer {} fails: trunk state, OPTIONS keepalive, far-end response.", a.tried[0]),
                "Check 'preference' and 'huntstop' give the order you intend.".into()]));
    }
    if a.out_dps.len() > 1 && a.tried.len() <= 1 {
        out.push(("info", format!("{} outgoing dial-peers match {num}: {}", a.out_dps.len(), join(&a.out_dps, ", ")),
            "Selection follows longest match, then 'preference', then random order.".into(),
            owned(&["If only one should be used, set 'preference' or make the destination-patterns more specific."])));
    }
    let mut failed: Vec<(Option<u64>, u32)> = a.legs.iter()
        .filter_map(|l| l.cause.filter(|&c| c != 16).map(|c| (Some(l.dp), c))).collect();
    if failed.is_empty() {
        if let Some(c) = a.cause.filter(|&c| c != 16) {
            failed.push((None, c));
        }
    }
    for (dp, c) in failed {
        let (name, sev, advice) = kb::q850(c).unwrap_or(("Unknown cause", "warning", ""));
        let sev = if sev == "ok" { "info" } else { sev };
        let recs = cause_help(c).map(owned).unwrap_or_else(|| if advice.is_empty() { Vec::new() } else { owned(&[advice]) });
        let on = dp.filter(|&d| d != 0).map_or(String::new(), |d| format!(" on dial-peer {d}"));
        out.push((sev, format!("Disconnect cause {c}: {name}{on} ({who})"),
            if a.connected { "The call dropped after it had connected." } else { "The call failed before it connected." }.into(), recs));
    }
    if let (Some(x), Some(y)) = (&a.called, &a.called_out) {
        if x != y {
            out.push(("info", format!("Called number changed: {x} -> {y}"),
                "Digit manipulation was applied between the incoming and outgoing leg.".into(),
                owned(&["Confirm this is the number the far end expects."])));
        }
    }
    out
}

#[derive(Default)]
struct Data {
    peers: Vec<String>,
    inside: String,
    outside: String,
    host: Option<String>,
    sans: Vec<String>,
    transport: String,
}

/// Attach SIP/TLS/DNS error lines logged during each call, which say why it failed.
fn evidence(text: &str, attempts: &mut [Attempt]) {
    if attempts.is_empty() {
        return;
    }
    let guid_re = re!(r"//-?\d+/([0-9A-Fa-f]{12})/");
    let mut found: Vec<((usize, &'static str), Data)> = Vec::new();
    let (mut time, mut guid) = (None::<f64>, None::<String>);
    let mut local_in: std::collections::HashMap<String, String> = Default::default();
    let (mut host, mut sans) = (None::<String>, Vec::<String>::new());

    for line in text.replace("\r\n", "\n").split('\n') {
        if line.contains("/CUBE_VT/") || line.contains("Cover Buffer") {
            continue; // per-call buffer repeats the log, often in another time zone
        }
        if stamp().is_match(line) {
            time = ts(line);
            guid = guid_re.captures(line).map(|g| g[1].to_uppercase());
        }
        let mut hits: Vec<(&'static str, Option<String>, Data)> = Vec::new();
        if let Some(m) = re!(r"sip_tcp_tls_handshake_success: TLS handshake success - remote_addr=([\d.]+).*?local_addr=([\d.]+)").captures(line) {
            local_in.insert(m[1].to_string(), m[2].to_string());
        }
        if let Some(m) = re!(r"sipSPITransportSendMessage: msg=\S+, addr=([\d.]+), .*?local_addr=([\d.]+), is_req=0").captures(line) {
            if let Some(outside) = local_in.get(&m[1]).filter(|o| o.as_str() != &m[2]) {
                hits.push(("bind", Some(m[1].to_string()), Data { inside: m[2].to_string(), outside: outside.clone(), ..Data::default() }));
            }
        }
        if let Some(h) = cap(re!(r"Destination hostname configured is (\S+)"), line) {
            host = Some(h.to_string());
            sans.clear();
        }
        if let Some(s) = cap(re!(r"ccsip_tls_print_san_list_from_cert: (\S+)\s*$"), line) {
            if !s.starts_with("Subject") {
                sans.push(s.to_string());
            }
        }
        if let Some(p) = cap(re!(r"Peer certificate identity check failed.*?remote_addr=([\d.]+)"), line) {
            hits.push(("certname", Some(p.to_string()), Data { host: host.clone(), sans: sans.clone(), ..Data::default() }));
        }
        if let Some(p) = cap(re!(r"TLS handshake failure - remote_addr=([\d.]+)"), line) {
            hits.push(("tls", Some(p.to_string()), Data::default()));
        }
        if let Some(p) = cap(re!(r"DNS Query for (\S+) failed"), line) {
            hits.push(("dns", Some(p.to_string()), Data::default()));
        }
        if let Some(m) = re!(r"Send Error to ([\d.]+:\d+) for transport (.+?)\s*$").captures(line) {
            hits.push(("send", Some(m[1].to_string()), Data { transport: m[2].to_string(), ..Data::default() }));
        }
        if line.contains("SRTP session creation failed") {
            hits.push(("srtp", None, Data::default()));
        }
        for (key, peer, data) in hits {
            let by_guid = guid.as_ref().and_then(|g| attempts.iter().rposition(|a| a.guid.as_ref() == Some(g)));
            let by_time = || time.and_then(|t| attempts.iter().rposition(|a| a.start - 1.0 <= t && t <= a.end + 1.0));
            let Some(n) = by_guid.or_else(by_time) else { continue };
            let i = match found.iter().position(|f| f.0 == (n, key)) {
                Some(i) => i,
                None => {
                    found.push(((n, key), Data::default()));
                    found.len() - 1
                }
            };
            let d = &mut found[i].1;
            if let Some(p) = peer {
                if !d.peers.contains(&p) {
                    d.peers.push(p);
                }
            }
            let peers = std::mem::take(&mut d.peers);
            *d = Data { peers, ..data };
        }
    }

    let has_cert: Vec<usize> = found.iter().filter(|f| f.0 .1 == "certname").map(|f| f.0 .0).collect();
    for ((n, key), d) in found {
        let peers = d.peers.join(", ");
        let cert = has_cert.contains(&n);
        let item: Finding = match key {
            "bind" => ("critical", format!("SIP replies to {peers} leave from {}, but the request arrived on {}", d.inside, d.outside),
                format!("The gateway cannot reuse the peer's connection and tries to open a new one from {}, so 100/18x/200 responses can be queued and never delivered. The far end sees no answer.", d.inside),
                owned(&["Bind signalling and media of the inbound leg to the outside interface: 'voice-class sip bind control source-interface <outside>' and 'bind media ...' on the inbound dial-peer or its voice class tenant.",
                    "Check which inbound dial-peer matched and that it carries that tenant / bind ('show dialplan incall sip ...')."])),
            "certname" => {
                let names = if d.sans.is_empty() { String::new() } else {
                    format!(". Names in the certificate: {}{}", d.sans[..d.sans.len().min(4)].join(", "), if d.sans.len() > 4 { " ..." } else { "" })
                };
                ("critical", format!("TLS certificate name check failed for {}", d.host.as_deref().unwrap_or(&peers)),
                    format!("The certificate from {peers} does not list the configured destination name{names}."),
                    owned(&["Make the name the gateway validates match the certificate: add it with 'cn-san <n> <name>' in the 'voice class tls-profile' used by this trunk, or use a session target that the certificate covers.",
                        "Confirm the exact command for your IOS XE release before changing production."]))
            }
            "tls" if cert => continue,
            "tls" => ("critical", format!("TLS handshake failed with {peers}"), "The secure connection was never established.".into(),
                owned(&["Check the trustpoint holds the peer's CA chain, the clock is right and TLS version / ciphers match."])),
            "dns" => (if cert { "warning" } else { "critical" }, format!("DNS lookup failed for {peers}"),
                "The gateway had no usable address for this destination at that moment.".into(),
                owned(&["Check 'ip name-server' and 'show hosts'; if every address was already tried and rejected, fix that first."])),
            "send" if cert => continue,
            "send" => ("critical", format!("SIP message could not be sent to {peers} ({})", d.transport),
                "The transport connection failed or timed out, so the message never left the gateway.".into(),
                owned(&["Check firewall rules for that address and port in the direction the gateway opens the connection.",
                    "For TLS, check the handshake completes (certificate, trustpoint, ciphers)."])),
            _ => ("warning", "SRTP session creation failed".into(),
                "The gateway logged that it could not set up SRTP on a leg; if audio is missing, start here.".into(),
                owned(&["Check 'srtp' settings, crypto suites on both legs and SRTP-RTP interworking (DSP/CUBE support)."])),
        };
        attempts[n].evidence.push(item);
    }
}
