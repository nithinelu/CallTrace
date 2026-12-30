//! SIP messages from text logs: CUBE/IOS debug, CUCM SDL, Asterisk / FreeSWITCH / ngrep, or plain SIP.
use crate::re;
use crate::sipmsg::{parse_message, parse_uri, parse_via, Msg};
use crate::util::{head, lines};
use chrono::{Datelike, NaiveDate};
use std::collections::{HashMap, HashSet};

macro_rules! ip {
    () => {
        r"\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,}:[0-9a-fA-F:]+)\]?"
    };
}

/// Time of a log line as seconds since 1970 (seconds of day when the line carries no date).
pub fn ts(line: &str) -> Option<f64> {
    let re = re!(concat!(
        r"(?:(?P<y>\d{4})[-/](?P<mo>\d{1,2})[-/](?P<d>\d{1,2})|(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<d2>\d{1,2})(?:\s+(?P<y2>\d{4}))?)?",
        r"[ T,]*(?P<h>\d{1,2}):(?P<mi>\d{2}):(?P<s>\d{2})(?:[.,](?P<f>\d{1,6}))?"
    ));
    let c = re.captures(line)?;
    let num = |n: &str| c.name(n).and_then(|m| m.as_str().parse::<u32>().ok());
    let (h, mi, s) = (num("h")?, num("mi")?, num("s")?);
    if h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let frac = c.name("f").map_or(0.0, |m| m.as_str().parse::<f64>().unwrap_or(0.0) / 10f64.powi(m.len() as i32));
    let date = if let Some(y) = num("y") {
        NaiveDate::from_ymd_opt(y as i32, num("mo").unwrap_or(0), num("d").unwrap_or(0))
    } else if let Some(mon) = c.name("mon") {
        let month = "JanFebMarAprMayJunJulAugSepOctNovDec".find(mon.as_str()).map_or(0, |i| i as u32 / 3 + 1);
        let year = num("y2").map_or_else(|| chrono::Local::now().year(), |y| y as i32);
        NaiveDate::from_ymd_opt(year, month, num("d2").unwrap_or(0))
    } else {
        None
    };
    let base = date.map_or(0, |d| d.signed_duration_since(NaiveDate::from_ymd_opt(1970, 1, 1).unwrap_or_default()).num_seconds());
    Some(base as f64 + (h * 3600 + mi * 60 + s) as f64 + frac)
}

fn local_name(text: &str) -> &'static str {
    let has = |s: &str| text.contains(s);
    if has("SIPTcp") || has("SIPUdp") || has("|AppInfo") {
        "CUCM"
    } else if has("ccsip") || has("//-1/") || has("SIP/Msg") {
        "CUBE"
    } else if has("Asterisk") || has("<--- SIP read") {
        "PBX"
    } else {
        "Local"
    }
}

fn plausible(ip: &str) -> bool {
    ip.contains(':') || ip.split('.').all(|p| p.parse::<u32>().map_or(true, |v| v <= 255))
}

#[derive(Clone, Copy, PartialEq)]
enum Dir {
    None,
    Arrow,
    In,
    Out,
}

pub fn parse_text(text: &str, origin: &str) -> Vec<Msg> {
    let lines = lines(text);
    let local = local_name(head(text, 200_000));
    let start = re!(r"(?:^|\s)((?:[A-Z]{3,10} (?:sips?|tel):\S+ SIP/2\.0|SIP/2\.0 \d{3}(?: [^\r\n]*)?))\s*$");
    let fromto = re!(concat!(r"\bfrom\s+", ip!(), r":(\d{2,5})\s+to\s+", ip!(), r":(\d{2,5})"));
    let arrow = re!(concat!(ip!(), r"[:.](\d{2,5})\s*-+>\s*", ip!(), r"[:.](\d{2,5})"));
    let in_re = re!(concat!(r"(?i)\b(incoming|received|receive|recv|read|rcvd|from)\b[^\r\n]*?", ip!(), r"(?:(?:\]?:| on port | port |\]?\.)(\d{2,5}))?"));
    let out_re = re!(concat!(r"(?i)\b(outgoing|sent|send|sending|transmitting|to)\b[^\r\n]*?", ip!(), r"(?:(?:\]?:| on port | port |\]?\.)(\d{2,5}))?"));
    let dir_only = re!(r"(?i)^\s*(Received|Sent)\s*:\s*$");
    let logline = re!(r"^(?:\d{8}\.\d{3} +\||\*?[A-Z][a-z]{2} +\d{1,2} +\d|\d{4}[-/]\d{2}[-/]\d{2}[ T]\d|\[\d|\d{2}:\d{2}:\d{2}|<-{2,}|-{3,}|[UT] \d|#|\d+: |//-?\d+/)");
    let attr = re!(r"^[a-z]=");

    let starts: Vec<(usize, usize)> = lines.iter().enumerate()
        .filter_map(|(i, l)| start.captures(l).and_then(|c| c.get(1)).map(|m| (i, m.start())))
        .collect();
    let mut msgs: Vec<(Msg, Dir)> = Vec::new();
    let mut vt: Vec<bool> = Vec::new();
    let mut last_ts: Option<f64> = None;
    for (n, &(i, col)) in starts.iter().enumerate() {
        let nxt = starts.get(n + 1).map_or(lines.len(), |s| s.0);
        let prefix = &lines[i][..col];
        let mut block = vec![lines[i][col..].to_string()];
        let mut j = i + 1;
        while j < nxt && !lines[j].trim().is_empty() {
            block.push(lines[j].trim().to_string());
            j += 1;
        }
        block.push(String::new());
        j += 1;
        let mut body: Vec<&str> = Vec::new();
        while j < nxt {
            let ln = &lines[j];
            if logline.is_match(ln) || dir_only.is_match(ln) || (in_re.is_match(ln) && ln.contains("SIP")) {
                break;
            }
            body.push(ln.trim());
            j += 1;
        }
        while body.last().is_some_and(|b| b.is_empty()) {
            body.pop();
        }
        if !body.iter().any(|b| attr.is_match(b)) && !body.iter().any(|b| b.contains("--")) {
            body.clear();
        }
        let msg_text = block.join("\r\n") + &body.join("\r\n");
        // context: prefix of the start line + up to 4 lines before it (stop at previous message)
        let prev_end = if n > 0 { starts[n - 1].0 + 1 } else { 0 };
        let mut ctx: Vec<&str> = vec![prefix];
        ctx.extend((prev_end.max(i.saturating_sub(5))..i).rev().map(|k| lines[k].as_str()));
        let mut time = None;
        let (mut src, mut dst) = (String::new(), String::new());
        let (mut sport, mut dport) = (0u32, 0u32);
        let mut dir = Dir::None;
        for c in &ctx {
            if time.is_none() {
                time = ts(c);
            }
            if src.is_empty() && dst.is_empty() {
                if let Some(a) = arrow.captures(c).or_else(|| fromto.captures(c)) {
                    src = a[1].to_string();
                    sport = a[2].parse().unwrap_or(0);
                    dst = a[3].to_string();
                    dport = a[4].parse().unwrap_or(0);
                    dir = Dir::Arrow;
                    continue;
                }
                let (mi, mo) = (in_re.captures(c), out_re.captures(c));
                let at = |x: &Option<regex::Captures>| x.as_ref().and_then(|x| x.get(0)).map(|m| m.start());
                let port = |x: &regex::Captures| x.get(3).and_then(|p| p.as_str().parse().ok()).unwrap_or(0);
                let in_first = at(&mo).is_none_or(|o| at(&mi).is_some_and(|i| i <= o));
                match (&mi, &mo) {
                    (Some(a), _) if in_first && plausible(&a[2]) => {
                        src = a[2].to_string();
                        sport = port(a);
                        dir = Dir::In;
                    }
                    (_, Some(b)) if plausible(&b[2]) => {
                        dst = b[2].to_string();
                        dport = port(b);
                        dir = Dir::Out;
                    }
                    _ => {}
                }
            }
            if dir == Dir::None {
                if let Some(d) = dir_only.captures(c) {
                    dir = if d[1].eq_ignore_ascii_case("received") { Dir::In } else { Dir::Out };
                }
            }
        }
        let time = time.unwrap_or_else(|| last_ts.map_or(0.0, |t| t + 0.001));
        last_ts = Some(time);
        let Some(mut msg) = parse_message(&msg_text) else { continue };
        msg.ts = time;
        msg.src = src;
        msg.sport = sport;
        msg.dst = dst;
        msg.dport = dport;
        msg.transport = "LOG";
        msg.frame = Some(i as u64 + 1);
        msg.origin = origin.to_string();
        vt.push(ctx.iter().any(|c| c.contains("/CUBE_VT/")));
        msgs.push((msg, dir));
    }
    let mut msgs = merge_cover_buffer(msgs, &vt, &lines);
    fill_addresses(&mut msgs, local);
    msgs.into_iter().map(|m| m.0).collect()
}

/// IOS 'Cover Buffer' dumps repeat a failed call's messages, often stamped in UTC: drop the copies
/// and move the rest onto the main log's clock.
fn merge_cover_buffer(msgs: Vec<(Msg, Dir)>, vt: &[bool], lines: &[String]) -> Vec<(Msg, Dir)> {
    if !vt.iter().any(|&v| v) {
        return msgs;
    }
    let re = re!(r"//-?\d+/([0-9A-F]{12})/(CUBE_VT/)?");
    let mut first: Vec<((String, bool), f64)> = Vec::new();
    for line in lines {
        let Some(m) = re.captures(line) else { continue };
        let Some(t) = ts(line) else { continue };
        let key = (m[1].to_string(), m.get(2).is_some());
        match first.iter_mut().find(|x| x.0 == key) {
            Some(x) => x.1 = x.1.min(t),
            None => first.push((key, t)),
        }
    }
    let offset = first.iter().filter(|x| x.0 .1).find_map(|x| {
        first.iter().find(|y| !y.0 .1 && y.0 .0 == x.0 .0).map(|y| ((y.1 - x.1) / 1800.0).round_ties_even() * 1800.0)
    }).unwrap_or(0.0);
    let key = |m: &Msg| (m.raw.split('\n').next().unwrap_or("").trim().to_string(), m.call_id().to_string(), m.h("cseq").to_string());
    let seen: HashSet<_> = msgs.iter().zip(vt).filter(|x| !*x.1).map(|x| key(&x.0 .0)).collect();
    msgs.into_iter().zip(vt).filter_map(|((mut m, d), &is_vt)| {
        if is_vt {
            if seen.contains(&key(&m)) {
                return None;
            }
            m.ts += offset;
        }
        Some((m, d))
    }).collect()
}

fn via_addr(msg: &Msg) -> (String, u32) {
    let v = parse_via(msg.h("via"));
    let port = v.rport.filter(|&p| p != 0).or(v.port.filter(|&p| p != 0)).unwrap_or(5060);
    (v.received.unwrap_or(v.host), port)
}

fn peer_from_contact(msg: &Msg) -> Option<String> {
    let c = msg.h("contact");
    Some(parse_uri(c).host).filter(|h| !c.is_empty() && !h.is_empty())
}

/// Fill unknown src/dst using the log's point of view (local node) and Via/Request-URI.
fn fill_addresses(msgs: &mut [(Msg, Dir)], local: &str) {
    let txn = |m: &Msg| (m.call_id().to_string(), m.h("cseq").to_string(), parse_via(m.h("via")).branch);
    let by_txn: HashMap<_, (String, u32)> = msgs.iter().filter(|m| m.0.is_request)
        .map(|m| (txn(&m.0), (m.0.dst.clone(), m.0.dport))).collect();
    // a request's own destination may only be filled in this pass, so remember updates as we go
    let mut by_txn = by_txn;
    for (msg, dir) in msgs.iter_mut() {
        if !msg.src.is_empty() && !msg.dst.is_empty() {
            continue;
        }
        let or_remote = |h: String| if h.is_empty() { "Remote".to_string() } else { h };
        let ruri_dest = |msg: &Msg| {
            let route = msg.h("route");
            let u = parse_uri(if route.is_empty() { &msg.ruri } else { route });
            (or_remote(u.host), u.port.filter(|&p| p != 0).unwrap_or(5060))
        };
        match dir {
            Dir::In => {
                if msg.dst.is_empty() {
                    msg.dst = local.into();
                }
                if msg.src.is_empty() {
                    if msg.is_request {
                        (msg.src, msg.sport) = via_addr(msg);
                    } else {
                        msg.src = by_txn.get(&txn(msg)).map(|r| r.0.clone()).filter(|d| !d.is_empty() && d != local)
                            .or_else(|| peer_from_contact(msg)).unwrap_or_else(|| "Remote".into());
                    }
                }
            }
            Dir::Out => {
                if msg.src.is_empty() {
                    msg.src = local.into();
                }
                if msg.dst.is_empty() {
                    (msg.dst, msg.dport) = if msg.is_request { ruri_dest(msg) } else { via_addr(msg) };
                }
            }
            _ => {
                if msg.is_request {
                    (msg.src, msg.sport) = via_addr(msg);
                    let u = parse_uri(&msg.ruri);
                    msg.dst = or_remote(u.host);
                    msg.dport = u.port.filter(|&p| p != 0).unwrap_or(5060);
                } else {
                    (msg.dst, msg.dport) = via_addr(msg);
                    (msg.src, msg.sport) = match by_txn.get(&txn(msg)) {
                        Some(r) => r.clone(),
                        None => (peer_from_contact(msg).unwrap_or_else(|| "Remote".into()), 0),
                    };
                }
            }
        }
        if msg.sport == 0 {
            msg.sport = 5060;
        }
        if msg.dport == 0 {
            msg.dport = 5060;
        }
        if msg.is_request {
            by_txn.insert(txn(msg), (msg.dst.clone(), msg.dport));
        }
    }
}
