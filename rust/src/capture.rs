//! pcap / pcapng reader: Ethernet/VLAN/SLL/SLL2/raw/null link types, IPv4 (+fragment reassembly),
//! IPv6, UDP and TCP (SIP stream reassembly).
use crate::re;
use crate::sipmsg::{is_sip_start, parse_message, split_stream, Msg};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};

const SKIP_UDP_PORTS: [u16; 12] = [53, 67, 68, 123, 137, 138, 161, 162, 514, 1900, 5353, 5355];
const SKIP_UDP_PORTS2: [u16; 2] = [3702, 443];

pub struct Udp {
    pub ts: f64,
    pub src: String,
    pub sport: u16,
    pub dst: String,
    pub dport: u16,
    pub data: Vec<u8>,
}

type Flow = (String, u16, String, u16);

#[derive(Default)]
struct Tcp {
    segs: BTreeMap<u32, (Vec<u8>, f64, u64)>,
    order: Vec<u32>,
    isn: Option<u32>,
}

#[derive(Default)]
struct Frags {
    parts: BTreeMap<usize, Vec<u8>>,
    total: Option<usize>,
}

#[derive(Default)]
pub struct Capture {
    pub sip: Vec<Msg>,
    pub udp: Vec<Udp>,
    pub frames: u64,
    pub tls_flows: BTreeSet<String>,
    pub ws_flows: u64,
    frags: HashMap<(String, String, u16, u8), Frags>,
    tcp: HashMap<Flow, Tcp>,
    flows: Vec<Flow>,
}

fn be16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map_or(0, |s| u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd32(b: &[u8], o: usize, le: bool) -> u32 {
    if le { be32(b, o).swap_bytes() } else { be32(b, o) }
}

fn rd16(b: &[u8], o: usize, le: bool) -> u16 {
    if le { be16(b, o).swap_bytes() } else { be16(b, o) }
}

fn slice(b: &[u8], from: usize, to: usize) -> &[u8] {
    let from = from.min(b.len());
    &b[from..to.clamp(from, b.len())]
}

pub fn is_capture(head: &[u8]) -> bool {
    matches!(head.get(..4), Some([0x0a, 0x0d, 0x0d, 0x0a] | [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d]))
}

pub fn read_capture(data: &[u8]) -> Result<Capture, String> {
    if data.len() < 24 {
        return Err("File too small to be a capture".into());
    }
    let mut cap = Capture::default();
    let mut last_ts = 0.0;
    let mut emit = |cap: &mut Capture, ts: Option<f64>, lt: u32, fr: &[u8]| {
        cap.frames += 1;
        let ts = ts.unwrap_or(last_ts);
        last_ts = ts;
        match l3(lt, fr) {
            Some((0x0800, b)) => ipv4(cap, ts, b),
            Some((0x86DD, b)) => ipv6(cap, ts, b),
            _ => {}
        }
    };
    if data.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        pcapng(data, &mut cap, &mut emit);
    } else {
        let (le, res) = match &data[..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] => (true, 1e-6),
            [0x4d, 0x3c, 0xb2, 0xa1] => (true, 1e-9),
            [0xa1, 0xb2, 0xc3, 0xd4] => (false, 1e-6),
            [0xa1, 0xb2, 0x3c, 0x4d] => (false, 1e-9),
            _ => return Err("Not a pcap/pcapng file".into()),
        };
        let linktype = rd32(data, 20, le) & 0x0FFF_FFFF;
        let mut pos = 24;
        while pos + 16 <= data.len() {
            let (sec, frac, incl) = (rd32(data, pos, le), rd32(data, pos + 4, le), rd32(data, pos + 8, le) as usize);
            pos += 16;
            if incl > 0x400_0000 || pos + incl > data.len() {
                break;
            }
            emit(&mut cap, Some(sec as f64 + frac as f64 * res), linktype, &data[pos..pos + incl]);
            pos += incl;
        }
    }
    finish_tcp(&mut cap);
    Ok(cap)
}

fn pcapng(data: &[u8], cap: &mut Capture, emit: &mut impl FnMut(&mut Capture, Option<f64>, u32, &[u8])) {
    let (mut pos, mut le) = (0usize, true);
    let mut ifaces: Vec<(u32, f64)> = Vec::new();
    while pos + 12 <= data.len() {
        let btype = rd32(data, pos, le);
        if btype == 0x0A0D_0D0A {
            le = data[pos + 8..pos + 12] == [0x4d, 0x3c, 0x2b, 0x1a];
            ifaces.clear();
        }
        let blen = rd32(data, pos + 4, le) as usize;
        if blen < 12 || pos + blen > data.len() {
            break;
        }
        let body = &data[pos + 8..pos + blen - 4];
        let iface = |ifaces: &[(u32, f64)], i: usize| ifaces.get(i).copied().unwrap_or((1, 1e-6));
        match btype {
            1 => {
                let linktype = rd16(body, 0, le) as u32;
                let mut tsres = 1e-6;
                let mut o = 8;
                while o + 4 <= body.len() {
                    let (code, olen) = (rd16(body, o, le), rd16(body, o + 2, le) as usize);
                    if code == 0 {
                        break;
                    }
                    if code == 9 && olen >= 1 && o + 4 < body.len() {
                        let v = body[o + 4];
                        tsres = if v & 0x80 != 0 { 2f64.powi(-((v & 0x7F) as i32)) } else { 10f64.powi(-(v as i32)) };
                    }
                    o += 4 + ((olen + 3) & !3);
                }
                ifaces.push((linktype, tsres));
            }
            6 | 2 => {
                let id = if btype == 6 { rd32(body, 0, le) as usize } else { rd16(body, 0, le) as usize };
                let (lt, res) = iface(&ifaces, id);
                let ts = (((rd32(body, 4, le) as u64) << 32) | rd32(body, 8, le) as u64) as f64 * res;
                let n = rd32(body, 12, le) as usize;
                emit(cap, Some(ts), lt, slice(body, 20, 20usize.saturating_add(n)));
            }
            3 => emit(cap, None, iface(&ifaces, 0).0, slice(body, 4, body.len())),
            _ => {}
        }
        pos += blen;
    }
}

fn l3(linktype: u32, fr: &[u8]) -> Option<(u16, &[u8])> {
    Some(match linktype {
        1 => {
            if fr.len() < 14 {
                return None;
            }
            let mut et = be16(fr, 12);
            let mut off = 14;
            while matches!(et, 0x8100 | 0x88A8 | 0x9100) && fr.len() >= off + 4 {
                et = be16(fr, off + 2);
                off += 4;
            }
            (et, slice(fr, off, fr.len()))
        }
        113 => (be16(fr, 14), slice(fr, 16, fr.len())),
        276 => (be16(fr, 0), slice(fr, 20, fr.len())),
        101 | 12 | 14 | 228 | 229 => (if *fr.first()? >> 4 == 4 { 0x0800 } else { 0x86DD }, fr),
        0 | 108 => {
            let mut fam = be32(fr, 0).swap_bytes();
            if fam > 0xFFFF {
                fam = be32(fr, 0);
            }
            (if fam == 2 { 0x0800 } else { 0x86DD }, slice(fr, 4, fr.len()))
        }
        _ => return None,
    })
}

fn ipv4(cap: &mut Capture, ts: f64, b: &[u8]) {
    if b.len() < 20 {
        return;
    }
    let ihl = (b[0] & 0x0F) as usize * 4;
    let total = match be16(b, 2) as usize { 0 => b.len(), n => n };
    let (ident, ff, proto) = (be16(b, 4), be16(b, 6), b[9]);
    let (more, off) = (ff & 0x2000 != 0, (ff & 0x1FFF) as usize * 8);
    let src = Ipv4Addr::new(b[12], b[13], b[14], b[15]).to_string();
    let dst = Ipv4Addr::new(b[16], b[17], b[18], b[19]).to_string();
    let payload = slice(b, ihl, total);
    let frame = cap.frames;
    if !more && off == 0 {
        return l4(cap, ts, proto, &src, &dst, payload, frame);
    }
    let key = (src.clone(), dst.clone(), ident, proto);
    let st = cap.frags.entry(key.clone()).or_default();
    st.parts.insert(off, payload.to_vec());
    if !more {
        st.total = Some(off + payload.len());
    }
    let Some(want) = st.total else { return };
    let mut buf = Vec::new();
    for (&o, part) in &st.parts {
        if o > buf.len() {
            return; // hole - wait for more
        }
        buf.truncate(o);
        buf.extend_from_slice(part);
    }
    if buf.len() < want {
        return;
    }
    cap.frags.remove(&key);
    l4(cap, ts, proto, &src, &dst, &buf, frame);
}

fn ipv6(cap: &mut Capture, ts: f64, b: &[u8]) {
    if b.len() < 40 {
        return;
    }
    let addr = |o: usize| {
        let mut a = [0u8; 16];
        a.copy_from_slice(&b[o..o + 16]);
        Ipv6Addr::from(a).to_string()
    };
    let (mut nh, src, dst) = (b[6], addr(8), addr(24));
    let mut pos = 40;
    while matches!(nh, 0 | 43 | 60 | 44) && pos + 8 <= b.len() {
        if nh == 44 {
            return; // IPv6 fragments are rare for SIP; skipped
        }
        let hl = (b[pos + 1] as usize + 1) * 8;
        nh = b[pos];
        pos += hl;
    }
    let frame = cap.frames;
    l4(cap, ts, nh, &src, &dst, slice(b, pos, b.len()), frame);
}

fn l4(cap: &mut Capture, ts: f64, proto: u8, src: &str, dst: &str, p: &[u8], frame: u64) {
    if proto == 17 && p.len() >= 8 {
        let (sport, dport) = (be16(p, 0), be16(p, 2));
        let data = &p[8..];
        if data.is_empty() || data == b"\r\n" || data == b"\r\n\r\n" || data == [0, 0, 0, 0] {
            return;
        }
        if is_sip_start(data) {
            for (a, z) in split_stream(data) {
                add_sip(cap, &data[a..z], ts, (src, sport), (dst, dport), "UDP", frame);
            }
        } else if [sport, dport].iter().any(|x| SKIP_UDP_PORTS.contains(x) || SKIP_UDP_PORTS2.contains(x)) {
        } else if data.len() >= 8 && data[0] >> 6 == 2 {
            cap.udp.push(Udp { ts, src: src.into(), sport, dst: dst.into(), dport, data: data.to_vec() });
        }
    } else if proto == 6 && p.len() >= 20 {
        let (sport, dport, seq) = (be16(p, 0), be16(p, 2), be32(p, 4));
        let data = slice(p, (p[12] >> 4) as usize * 4, p.len());
        let flags = p[13];
        let key = (src.to_string(), sport, dst.to_string(), dport);
        let syn = flags & 0x02 != 0;
        if !syn {
            if data.is_empty() {
                return;
            }
            if (sport == 5061 || dport == 5061) && matches!(data[0], 0x14..=0x17) {
                cap.tls_flows.insert(format!("{src}:{sport} -> {dst}:{dport}"));
                return;
            }
        }
        if !cap.tcp.contains_key(&key) {
            cap.flows.push(key.clone());
        }
        let st = cap.tcp.entry(key).or_default();
        if syn {
            st.isn = Some(seq.wrapping_add(1));
            return;
        }
        if st.segs.get(&seq).is_none_or(|s| s.0.len() < data.len()) {
            if !st.segs.contains_key(&seq) {
                st.order.push(seq);
            }
            st.segs.insert(seq, (data.to_vec(), ts, frame));
        }
    }
}

fn finish_tcp(cap: &mut Capture) {
    let flows = std::mem::take(&mut cap.flows);
    for key in flows {
        let Some(st) = cap.tcp.remove(&key) else { continue };
        if st.segs.is_empty() {
            continue;
        }
        let base = st.isn.unwrap_or_else(|| st.segs.keys().next().copied().unwrap_or(0));
        let mut order = st.order.clone();
        order.sort_by_key(|s| s.wrapping_sub(base)); // handles 32-bit wrap
        let first = &st.segs[&order[0]].0;
        if (first.starts_with(b"GET") || first.starts_with(b"HTT"))
            && first.to_ascii_lowercase().windows(9).any(|w| w == b"websocket")
        {
            cap.ws_flows += 1;
            continue;
        }
        if !order.iter().take(50).any(|s| st.segs[s].0.windows(7).any(|w| w == b"SIP/2.0")) {
            continue;
        }
        let mut buf: Vec<u8> = Vec::new();
        let mut marks: Vec<(usize, f64, u64)> = Vec::new();
        let mut expected: Option<u64> = None;
        for s in &order {
            let (data, ts, frame) = &st.segs[s];
            let rel = s.wrapping_sub(base) as u64;
            let exp = *expected.get_or_insert(rel);
            if rel + data.len() as u64 <= exp {
                continue; // retransmitted segment fully covered
            }
            let data = if rel < exp { &data[(exp - rel) as usize..] } else { &data[..] };
            marks.push((buf.len(), *ts, *frame));
            buf.extend_from_slice(data);
            expected = Some(exp.max(rel) + data.len() as u64);
        }
        // skip leading garbage (capture started mid-message) until the first SIP start line
        let text: String = buf.iter().map(|&b| b as char).collect();
        let Some(m) = re!(r"(?m)^(?:[A-Z]{3,10} (?:sips?|tel):\S+ SIP/2\.0|SIP/2\.0 \d{3})").find(&text) else { continue };
        let pos = text[..m.start()].chars().count();
        for (a, z) in split_stream(&buf[pos..]) {
            let start = pos + a;
            let mark = marks.iter().take_while(|m| m.0 <= start).last().unwrap_or(&marks[0]);
            let (ts, frame) = (mark.1, mark.2);
            add_sip(cap, &buf[start..pos + z], ts, (&key.0, key.1), (&key.2, key.3), "TCP", frame);
        }
    }
}

fn add_sip(cap: &mut Capture, data: &[u8], ts: f64, src: (&str, u16), dst: (&str, u16), transport: &'static str, frame: u64) {
    if let Some(mut msg) = parse_message(&String::from_utf8_lossy(data)) {
        msg.ts = ts;
        msg.src = src.0.into();
        msg.sport = src.1 as u32;
        msg.dst = dst.0.into();
        msg.dport = dst.1 as u32;
        msg.transport = transport;
        msg.frame = Some(frame);
        cap.sip.push(msg);
    }
}
