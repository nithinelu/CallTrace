//! SIP message + SDP parsing.
use crate::re;
use regex::Regex;
use serde::Serialize;

pub const METHODS: [&str; 14] = ["INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "PRACK", "UPDATE",
    "INFO", "SUBSCRIBE", "NOTIFY", "REFER", "MESSAGE", "PUBLISH"];

fn compact(name: &str) -> &str {
    match name {
        "i" => "call-id", "m" => "contact", "e" => "content-encoding", "l" => "content-length",
        "c" => "content-type", "f" => "from", "s" => "subject", "k" => "supported", "t" => "to",
        "v" => "via", "x" => "session-expires", "o" => "event", "u" => "allow-events",
        "r" => "refer-to", "b" => "referred-by", "a" => "accept-contact", "y" => "identity",
        other => other,
    }
}

pub fn is_sip_start(data: &[u8]) -> bool {
    if data.starts_with(b"SIP/2.0 ") {
        return true;
    }
    let head = &data[..data.len().min(24)];
    match head.iter().position(|&b| b == b' ') {
        Some(sp) if sp > 2 && sp <= 10 => {
            let next = &data[(sp + 1).min(data.len())..(sp + 5).min(data.len())];
            METHODS.iter().any(|m| m.as_bytes() == &head[..sp]) && matches!(next, b"sip:" | b"sips" | b"tel:")
        }
        _ => false,
    }
}

pub struct Uri {
    pub user: String,
    pub host: String,
    pub port: Option<u32>,
    pub display: String,
}

fn bracketed(hp: &str) -> Option<(String, Option<u32>)> {
    let c = re!(r"^\[([^\]]+)\](?::(\d+))?").captures(hp)?;
    Some((c[1].to_string(), c.get(2).and_then(|m| m.as_str().parse().ok())))
}

pub fn parse_uri(value: &str) -> Uri {
    if value.is_empty() {
        return Uri { user: String::new(), host: String::new(), port: None, display: String::new() };
    }
    let uri = match re!(r"<([^>]*)>|((?:sips?|tel):[^;,\s]+)").captures(value) {
        Some(c) => c.get(1).filter(|m| !m.as_str().is_empty()).or_else(|| c.get(2)).map_or("", |m| m.as_str()).to_string(),
        None => value.split(';').next().unwrap_or("").trim().to_string(),
    };
    let display = value.find('<').map_or(String::new(), |i| value[..i].trim().trim_matches('"').to_string());
    let rest = re!(r"^(sips?|tel):").replace(&uri, "").to_string();
    let rest = rest.split(';').next().unwrap_or("").split('?').next().unwrap_or("").to_string();
    let (user, mut host) = if uri.starts_with("tel:") {
        (rest.clone(), String::new())
    } else {
        match rest.split_once('@') {
            Some((u, h)) => (u.to_string(), h.to_string()),
            None => (String::new(), rest.clone()),
        }
    };
    let mut port = None;
    if host.starts_with('[') {
        if let Some((h, p)) = bracketed(&host) {
            host = h;
            port = p;
        }
    } else if let Some((h, p)) = host.rsplit_once(':') {
        port = p.parse().ok();
        host = h.to_string();
    }
    Uri { user, host, port, display }
}

pub fn param(value: &str, name: &str) -> Option<String> {
    let re = Regex::new(&format!(r#"(?i);\s*{}\s*=\s*"?([^;,"\s>]+)"#, regex::escape(name))).ok()?;
    re.captures(value).map(|c| c[1].to_string())
}

#[derive(Default)]
pub struct Via {
    pub host: String,
    pub port: Option<u32>,
    pub received: Option<String>,
    pub rport: Option<u32>,
    pub branch: Option<String>,
}

pub fn parse_via(value: &str) -> Via {
    let Some(c) = re!(r"(?i)^\s*SIP\s*/\s*2\.0\s*/\s*(\w+)\s+([^;\s,]+)").captures(value) else {
        return Via::default();
    };
    let hp = &c[2];
    let (host, port) = if hp.starts_with('[') {
        bracketed(hp).unwrap_or((hp.to_string(), None))
    } else if let Some((h, p)) = hp.rsplit_once(':') {
        (h.to_string(), p.parse().ok())
    } else {
        (hp.to_string(), None)
    };
    Via {
        host,
        port,
        received: param(value, "received"),
        rport: param(value, "rport").and_then(|p| p.parse().ok()),
        branch: param(value, "branch"),
    }
}

pub struct Media {
    pub kind: String,
    pub port: u32,
    pub proto: String,
    pub fmts: Vec<u32>,
    pub rtpmap: Vec<(u32, String)>,
    pub direction: String,
    pub c: String,
    pub ptime: Option<i64>,
    pub crypto: bool,
    pub codecs: Vec<String>,
}

pub struct Sdp {
    pub o: String,
    pub o_version: Option<String>,
    pub media: Vec<Media>,
    pub raw: String,
}

fn static_pt(pt: u32) -> Option<&'static str> {
    Some(match pt {
        0 => "PCMU/8000", 3 => "GSM/8000", 4 => "G723/8000", 8 => "PCMA/8000", 9 => "G722/8000",
        13 => "CN/8000", 15 => "G728/8000", 18 => "G729/8000", 34 => "H263/90000", _ => return None,
    })
}

pub fn parse_sdp(text: &str) -> Option<Sdp> {
    if !text.contains("m=") {
        return None;
    }
    let mut session_c = String::new();
    let mut session_dir = String::from("sendrecv");
    let mut sdp = Sdp { o: String::new(), o_version: None, media: Vec::new(), raw: text.to_string() };
    for line in text.replace('\r', "").split('\n') {
        let line = line.trim();
        let mut chars = line.chars();
        let (Some(k), Some('=')) = (chars.next(), chars.next()) else { continue };
        let v = chars.as_str().trim();
        match k {
            'o' => {
                sdp.o = v.to_string();
                let parts: Vec<&str> = v.split_whitespace().collect();
                if parts.len() >= 6 {
                    sdp.o_version = Some(parts[2].to_string());
                }
            }
            'c' => {
                let ip = v.split_whitespace().last().map_or("", |p| p.split('/').next().unwrap_or("")).to_string();
                match sdp.media.last_mut() {
                    Some(m) => m.c = ip,
                    None => session_c = ip,
                }
            }
            'm' => {
                let parts: Vec<&str> = v.split_whitespace().collect();
                sdp.media.push(Media {
                    kind: parts.first().unwrap_or(&"").to_string(),
                    port: parts.get(1).and_then(|p| p.split('/').next()).and_then(|p| p.parse().ok()).unwrap_or(0),
                    proto: parts.get(2).unwrap_or(&"").to_string(),
                    fmts: parts.iter().skip(3).filter_map(|f| f.parse().ok()).collect(),
                    rtpmap: Vec::new(),
                    direction: String::new(),
                    c: String::new(),
                    ptime: None,
                    crypto: false,
                    codecs: Vec::new(),
                });
            }
            'a' => {
                let (name, val) = v.split_once(':').unwrap_or((v, ""));
                if matches!(name, "sendrecv" | "sendonly" | "recvonly" | "inactive") {
                    match sdp.media.last_mut() {
                        Some(m) => m.direction = name.to_string(),
                        None => session_dir = name.to_string(),
                    }
                    continue;
                }
                let Some(cur) = sdp.media.last_mut() else { continue };
                match name {
                    "rtpmap" => {
                        let (pt, enc) = val.split_once(' ').unwrap_or((val, ""));
                        if let Ok(pt) = pt.parse::<u32>() {
                            cur.rtpmap.retain(|x| x.0 != pt);
                            cur.rtpmap.push((pt, enc.trim().to_string()));
                        }
                    }
                    "ptime" => {
                        if let Ok(p) = val.trim().parse::<f64>() {
                            cur.ptime = Some(p as i64);
                        }
                    }
                    "crypto" => cur.crypto = true,
                    _ => {}
                }
            }
            _ => {}
        }
    }
    for m in &mut sdp.media {
        if m.c.is_empty() {
            m.c = session_c.clone();
        }
        if m.direction.is_empty() {
            m.direction = session_dir.clone();
        }
        m.codecs = m.fmts.iter().map(|&pt| {
            m.rtpmap.iter().find(|x| x.0 == pt).map(|x| x.1.clone()).filter(|e| !e.is_empty())
                .or_else(|| static_pt(pt).map(str::to_string)).unwrap_or_else(|| format!("PT{pt}"))
        }).collect();
    }
    Some(sdp)
}

pub fn short_codec(enc: &str) -> &str {
    enc.split('/').next().unwrap_or("")
}

#[derive(Default)]
pub struct Msg {
    pub idx: usize,
    pub ts: f64,
    pub src: String,
    pub sport: u32,
    pub dst: String,
    pub dport: u32,
    pub transport: &'static str,
    pub raw: String,
    pub is_request: bool,
    pub method: String,
    pub ruri: String,
    pub status: u32,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub sdp: Option<Sdp>,
    pub frame: Option<u64>,
    pub retrans: u32,
    pub first_of: Option<usize>,
    pub size: usize,
    pub origin: String,
}

#[derive(Serialize)]
pub struct MsgOut<'a> {
    idx: usize,
    ts: f64,
    src: &'a str,
    sport: u32,
    dst: &'a str,
    dport: u32,
    transport: &'a str,
    req: bool,
    method: &'a str,
    status: u32,
    reason: &'a str,
    label: String,
    cseq: String,
    cseq_method: String,
    call_id: &'a str,
    raw: &'a str,
    has_sdp: bool,
    sdp_summary: String,
    retrans: u32,
    frame: Option<u64>,
    size: usize,
    origin: &'a str,
}

impl Msg {
    pub fn h(&self, name: &str) -> &str {
        self.headers.iter().find(|x| x.0 == name).map_or("", |x| x.1.as_str())
    }

    pub fn hall(&self, name: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (k, v) in &self.headers {
            if k == name {
                if matches!(k.as_str(), "via" | "record-route" | "route" | "contact") {
                    out.extend(split_commas(v));
                } else {
                    out.push(v.clone());
                }
            }
        }
        out
    }

    pub fn call_id(&self) -> &str {
        self.h("call-id").trim()
    }

    pub fn cseq(&self) -> (u64, String) {
        let mut p = self.h("cseq").split_whitespace();
        let num = p.next().and_then(|n| n.parse().ok()).unwrap_or(0);
        (num, p.next().unwrap_or("").to_uppercase())
    }

    pub fn label(&self) -> String {
        if self.is_request {
            self.method.clone()
        } else {
            format!("{} {}", self.status, self.reason).trim().to_string()
        }
    }

    pub fn out(&self) -> MsgOut<'_> {
        let cs = self.cseq();
        MsgOut {
            idx: self.idx, ts: self.ts, src: &self.src, sport: self.sport, dst: &self.dst, dport: self.dport,
            transport: self.transport, req: self.is_request, method: &self.method, status: self.status,
            reason: &self.reason, label: self.label(), cseq: format!("{} {}", cs.0, cs.1), cseq_method: cs.1,
            call_id: self.call_id(), raw: &self.raw, has_sdp: self.sdp.is_some(), sdp_summary: sdp_summary(self.sdp.as_ref()),
            retrans: self.retrans, frame: self.frame, size: self.size, origin: &self.origin,
        }
    }
}

fn split_commas(v: &str) -> Vec<String> {
    let (mut out, mut depth, mut cur, mut q) = (Vec::new(), 0i32, String::new(), false);
    for ch in v.chars() {
        if ch == '"' {
            q = !q;
        }
        if !q && ch == '<' {
            depth += 1;
        } else if !q && ch == '>' {
            depth -= 1;
        }
        if ch == ',' && depth == 0 && !q {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn sdp_summary(sdp: Option<&Sdp>) -> String {
    let Some(sdp) = sdp else { return String::new() };
    sdp.media.iter().map(|m| {
        let codecs: Vec<&str> = m.codecs.iter().take(4).map(|c| short_codec(c)).collect();
        let d = if m.direction == "sendrecv" { String::new() } else { format!(" {}", m.direction) };
        format!("{} {}:{} {}{}", m.kind, m.c, m.port, codecs.join(","), d)
    }).collect::<Vec<_>>().join(" | ")
}

/// Parse one SIP message. The caller fills in addresses, time and transport.
pub fn parse_message(text: &str) -> Option<Msg> {
    let text = text.trim_start_matches(['\r', '\n']);
    let (head, body) = match re!(r"\r?\n\r?\n").find(text) {
        Some(m) => (&text[..m.start()], &text[m.end()..]),
        None => (text, ""),
    };
    let head = head.replace('\r', "");
    let mut lines = head.split('\n');
    let start = re!(r"^(?:(?P<method>[A-Z]{3,10}) (?P<ruri>(?:sips?|tel|urn):\S+) SIP/2\.0|SIP/2\.0 (?P<status>\d{3})(?: (?P<reason>.*))?)\s*$");
    let c = start.captures(lines.next()?.trim())?;
    let group = |n: &str| c.name(n).map_or("", |m| m.as_str());
    let mut msg = Msg {
        is_request: c.name("method").is_some(),
        method: group("method").to_string(),
        ruri: group("ruri").to_string(),
        status: group("status").parse().unwrap_or(0),
        reason: group("reason").trim().to_string(),
        body: body.to_string(),
        raw: text.trim_end().to_string(),
        size: text.len(),
        ..Msg::default()
    };
    for line in lines {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = msg.headers.last_mut() {
                last.1 = format!("{} {}", last.1, line.trim());
                continue;
            }
        }
        let Some((name, value)) = line.split_once(':') else { continue };
        let name = name.trim().to_lowercase();
        msg.headers.push((compact(&name).to_string(), value.trim().to_string()));
    }
    if !msg.is_request {
        msg.method = msg.cseq().1;
    }
    if !body.trim().is_empty() {
        msg.sdp = parse_sdp(&extract_sdp(&msg));
    }
    Some(msg)
}

fn extract_sdp(msg: &Msg) -> String {
    let ctype = msg.h("content-type").to_lowercase();
    let body = &msg.body;
    if ctype.contains("multipart") {
        if let Some(b) = param(msg.h("content-type"), "boundary") {
            for part in body.split(&format!("--{b}")) {
                if part.to_lowercase().contains("application/sdp") {
                    return match re!(r"\r?\n\r?\n").find(part) {
                        Some(m) => part[m.end()..].to_string(),
                        None => part.to_string(),
                    };
                }
            }
        }
        return if body.contains("m=") { body.clone() } else { String::new() };
    }
    if !ctype.is_empty() && !ctype.contains("sdp") {
        return String::new();
    }
    body.clone()
}

/// Split a TCP byte stream into consecutive SIP messages using Content-Length: (start, end) ranges.
pub fn split_stream(data: &[u8]) -> Vec<(usize, usize)> {
    static CL: std::sync::OnceLock<regex::bytes::Regex> = std::sync::OnceLock::new();
    let cl = CL.get_or_init(|| regex::bytes::Regex::new(r"(?im)^(?:content-length|l)\s*:\s*(\d+)").expect("regex"));
    static SEP: std::sync::OnceLock<regex::bytes::Regex> = std::sync::OnceLock::new();
    let sep = SEP.get_or_init(|| regex::bytes::Regex::new(r"\r?\n\r?\n").expect("regex"));
    let (mut out, mut pos, n) = (Vec::new(), 0, data.len());
    while pos < n {
        while pos < n && (data[pos] == b'\r' || data[pos] == b'\n') {
            pos += 1;
        }
        if pos >= n {
            break;
        }
        let Some(s) = sep.find_at(data, pos) else {
            out.push((pos, n));
            break;
        };
        let len: usize = cl.captures(&data[pos..s.start()])
            .and_then(|c| std::str::from_utf8(&c[1]).ok()?.parse().ok()).unwrap_or(0);
        let end = s.end().saturating_add(len);
        out.push((pos, end.min(n)));
        pos = end;
    }
    out
}
