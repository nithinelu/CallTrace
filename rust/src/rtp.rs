//! RTP / RTCP stream detection and audio-quality analysis.
use crate::capture::Udp;
use crate::util::round;
use base64::Engine;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

struct Pkt {
    ts: f64,
    seq: u16,
    rts: u32,
    pt: u32,
    payload: Vec<u8>,
}

pub struct Stream {
    pub id: usize,
    pub src: String,
    pub sport: u32,
    pub dst: String,
    pub dport: u32,
    pub ssrc: u32,
    pkts: Vec<Pkt>,
    pub call: Option<usize>,
    pub nat: bool,
    pub negotiated: HashSet<u32>,
    pub stats: Stats,
}

#[derive(Serialize, Default, Clone)]
pub struct Bucket {
    pub t: i64,
    pub pkts: u64,
    pub lost: i64,
    pub jit: f64,
    pub delta: f64,
}

#[derive(Serialize, Clone)]
pub struct Digit {
    pub ts: f64,
    pub digit: String,
    pub dur_ms: f64,
}

#[derive(Serialize)]
pub struct Level {
    pub dbov: Vec<f64>,
    pub win_ms: u32,
    pub silent_pct: f64,
    pub peak: f64,
    pub mean: f64,
}

#[derive(Serialize)]
pub struct Gap {
    pub ts: f64,
    pub lost: i64,
}

#[derive(Serialize, Default)]
pub struct Stats {
    pub packets: usize,
    pub expected: i64,
    pub lost: i64,
    pub loss_pct: f64,
    pub dups: i64,
    pub out_of_order: usize,
    pub jitter_mean: f64,
    pub jitter_max: f64,
    pub delta_mean: f64,
    pub delta_max: f64,
    pub delta_max_ts: Option<f64>,
    pub duration: f64,
    pub start: f64,
    pub end: f64,
    pub codec: String,
    pub pt: u32,
    pub pts: serde_json::Map<String, serde_json::Value>,
    pub pt_names: serde_json::Map<String, serde_json::Value>,
    pub mos: f64,
    pub r: f64,
    pub ptime: Option<i64>,
    pub digits: Vec<Digit>,
    pub level: Option<Level>,
    pub playable: bool,
    pub gaps: Vec<Gap>,
    pub series: Vec<Bucket>,
}

pub struct Rtcp<'a> {
    packets: Vec<&'a Udp>,
}

fn is_rtcp(d: &[u8]) -> bool {
    d.len() >= 8 && d[0] >> 6 == 2 && (200..=207).contains(&d[1])
}

fn be32(d: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}

pub fn collect<'a>(udp: &'a [Udp], sdp_ports: &HashSet<(String, u32)>) -> (Vec<Stream>, Rtcp<'a>) {
    let mut index: HashMap<(&str, u16, &str, u16, u32), usize> = HashMap::new();
    let mut streams: Vec<Stream> = Vec::new();
    let mut rtcp = Vec::new();
    for u in udp {
        let d = &u.data[..];
        if is_rtcp(d) {
            rtcp.push(u);
            continue;
        }
        if d.len() < 12 {
            continue;
        }
        let (b0, b1) = (d[0], d[1]);
        let pt = (b1 & 0x7F) as u32;
        if (72..=76).contains(&pt) {
            continue;
        }
        let seq = u16::from_be_bytes([d[2], d[3]]);
        let (rts, ssrc) = (be32(d, 4), be32(d, 8));
        let mut off = 12 + (b0 & 0x0F) as usize * 4;
        if b0 & 0x10 != 0 && d.len() >= off + 4 {
            off += 4 + u16::from_be_bytes([d[off + 2], d[off + 3]]) as usize * 4; // header extension
        }
        let mut payload = d.get(off..).unwrap_or(&[]);
        if b0 & 0x20 != 0 {
            if let Some(&pad) = payload.last() {
                if pad > 0 && pad as usize <= payload.len() {
                    payload = &payload[..payload.len() - pad as usize];
                }
            }
        }
        let i = *index.entry((&u.src, u.sport, &u.dst, u.dport, ssrc)).or_insert_with(|| {
            streams.push(Stream {
                id: streams.len(), src: u.src.clone(), sport: u.sport as u32, dst: u.dst.clone(), dport: u.dport as u32,
                ssrc, pkts: Vec::new(), call: None, nat: false, negotiated: HashSet::new(), stats: Stats::default(),
            });
            streams.len() - 1
        });
        streams[i].pkts.push(Pkt { ts: u.ts, seq, rts, pt, payload: payload.to_vec() });
    }
    streams.retain(|st| {
        let known = sdp_ports.contains(&(st.dst.clone(), st.dport)) || sdp_ports.contains(&(st.src.clone(), st.sport));
        if st.pkts.len() < if known { 3 } else { 20 } {
            return false;
        }
        // sanity: sequence numbers should mostly increase by 1
        let good = st.pkts.windows(2).filter(|w| matches!(w[1].seq.wrapping_sub(w[0].seq), 1..=3)).count();
        known || good as f64 >= 0.8 * (st.pkts.len() - 1) as f64
    });
    streams.sort_by(|a, b| a.pkts[0].ts.total_cmp(&b.pkts[0].ts));
    for (i, st) in streams.iter_mut().enumerate() {
        st.id = i;
    }
    (streams, Rtcp { packets: rtcp })
}

fn clock_of(codec: &str) -> u32 {
    match codec {
        "OPUS" => 48000,
        "AMR-WB" => 16000,
        "H264" | "H263" | "VP8" => 90000,
        _ => 8000,
    }
}

fn static_name(pt: u32) -> Option<&'static str> {
    Some(match pt {
        0 => "PCMU", 3 => "GSM", 4 => "G723", 8 => "PCMA", 9 => "G722", 13 => "CN", 18 => "G729", 34 => "H263",
        _ => return None,
    })
}

/// E-model equipment impairment Ie / packet-loss robustness Bpl (ITU-T G.113)
fn impairment(codec: &str) -> (f64, f64) {
    match codec {
        "PCMU" | "PCMA" | "G722" => (0.0, 25.1),
        "G729" => (11.0, 19.0),
        "G723" => (15.0, 16.1),
        "OPUS" => (0.0, 30.0),
        "ILBC" => (11.0, 32.0),
        "GSM" => (20.0, 10.0),
        _ => (5.0, 20.0),
    }
}

fn downsample<T: Clone>(seq: Vec<T>, n: usize) -> Vec<T> {
    if seq.len() <= n {
        return seq;
    }
    let step = seq.len() as f64 / n as f64;
    (0..n).map(|i| seq[(i as f64 * step) as usize].clone()).collect()
}

pub fn analyse_stream(st: &mut Stream, pt_map: &[(u32, String)]) {
    let pkts = &st.pkts;
    let mut pts: Vec<(u32, u64)> = Vec::new();
    for p in pkts {
        match pts.iter_mut().find(|x| x.0 == p.pt) {
            Some(x) => x.1 += 1,
            None => pts.push((p.pt, 1)),
        }
    }
    let mapped = |pt: u32| pt_map.iter().find(|x| x.0 == pt).map(|x| x.1.as_str()).filter(|e| !e.is_empty());
    let mut names: Vec<(u32, String)> = pts.iter().map(|&(pt, _)| {
        let n = match mapped(pt) {
            Some(enc) => enc.split('/').next().unwrap_or("").to_uppercase(),
            None => static_name(pt).map_or(format!("PT{pt}"), str::to_string),
        };
        (pt, n)
    }).collect();
    let mut dtmf: HashSet<u32> = names.iter().filter(|x| x.1 == "TELEPHONE-EVENT").map(|x| x.0).collect();
    if dtmf.is_empty() && pts.iter().any(|x| x.0 == 101) && !pt_map.iter().any(|x| x.0 == 101) && pts.len() > 1 {
        dtmf.insert(101);
    }
    for n in &mut names {
        if dtmf.contains(&n.0) {
            n.1 = "TELEPHONE-EVENT".into();
        }
    }
    let name_of = |pt: u32| names.iter().find(|x| x.0 == pt).map_or("", |x| x.1.as_str());
    let first_max = |it: &mut dyn Iterator<Item = &(u32, u64)>| it.fold(None, |best: Option<(u32, u64)>, &x| {
        match best { Some(b) if b.1 >= x.1 => Some(b), _ => Some(x) }
    });
    let main_pt = first_max(&mut pts.iter().filter(|x| !dtmf.contains(&x.0) && name_of(x.0) != "CN"))
        .or_else(|| first_max(&mut pts.iter())).map_or(0, |x| x.0);
    let codec = name_of(main_pt).to_string();
    let mut clock = mapped(main_pt).and_then(|e| e.split('/').nth(1)).and_then(|c| c.parse::<u32>().ok())
        .unwrap_or_else(|| clock_of(&codec)).max(1);
    if codec == "G722" {
        clock = 8000; // RFC 3551 quirk
    }
    let clock = clock as f64;

    // sequence analysis (extended sequence numbers)
    let mut ext: Vec<i64> = Vec::with_capacity(pkts.len());
    let (mut cycles, mut last) = (0i64, None::<u16>);
    for p in pkts {
        let s = p.seq;
        if let Some(l) = last {
            if s < 0x1000 && l > 0xF000 {
                cycles += 0x10000;
            } else if s > 0xF000 && l < 0x1000 && cycles > 0 {
                ext.push(cycles - 0x10000 + s as i64);
                continue;
            }
        }
        ext.push(cycles + s as i64);
        last = Some(s);
    }
    let uniq: HashSet<i64> = ext.iter().copied().collect();
    let dups = (ext.len() - uniq.len()) as i64;
    let expected = ext.iter().max().zip(ext.iter().min()).map_or(0, |(a, b)| a - b + 1);
    let lost = (expected - uniq.len() as i64).max(0);
    let ooo = ext.windows(2).filter(|w| w[1] < w[0]).count();
    let jumps: Vec<(f64, i64)> = (1..ext.len()).filter(|&i| ext[i] - ext[i - 1] > 1)
        .map(|i| (pkts[i].ts, ext[i] - ext[i - 1] - 1)).collect();

    // jitter (RFC 3550) + deltas, voice packets only
    let (mut jitter, mut max_delta, mut max_delta_ts) = (0.0f64, 0.0f64, None);
    let (mut deltas, mut jits, mut stamps) = (Vec::new(), Vec::new(), Vec::new());
    let mut prev: Option<&Pkt> = None;
    for p in pkts.iter().filter(|p| p.pt == main_pt) {
        if let Some(q) = prev {
            let delta = (p.ts - q.ts) * 1000.0;
            let drts = p.rts.wrapping_sub(q.rts) as i32 as f64;
            jitter += ((delta - drts * 1000.0 / clock).abs() - jitter) / 16.0;
            deltas.push(delta);
            jits.push(jitter);
            stamps.push(p.ts);
            if delta > max_delta {
                max_delta = delta;
                max_delta_ts = Some(p.ts);
            }
        }
        prev = Some(p);
    }
    let (t0, t1) = (pkts[0].ts, pkts[pkts.len() - 1].ts);
    let duration = (t1 - t0).max(0.0);
    let loss_pct = if expected > 0 { 100.0 * lost as f64 / expected as f64 } else { 0.0 };
    let avg = |v: &[f64]| if v.is_empty() { 0.0 } else { v.iter().sum::<f64>() / v.len() as f64 };
    let mean_jit = avg(&jits);
    let max_jit = jits.iter().copied().fold(0.0, f64::max);
    let mean_delta = avg(&deltas);

    // per-second buckets for charts
    let mut buckets = std::collections::BTreeMap::<i64, Bucket>::new();
    for p in pkts {
        let b = (p.ts - t0) as i64;
        buckets.entry(b).or_insert_with(|| Bucket { t: b, ..Bucket::default() }).pkts += 1;
    }
    for &(ts, gap) in &jumps {
        if let Some(b) = buckets.get_mut(&((ts - t0) as i64)) {
            b.lost += gap;
        }
    }
    for i in 0..stamps.len() {
        if let Some(b) = buckets.get_mut(&((stamps[i] - t0) as i64)) {
            b.jit = b.jit.max(jits[i]);
            b.delta = b.delta.max(deltas[i]);
        }
    }

    // DTMF digits (RFC 4733): report each event once (end bit)
    let mut digits = Vec::new();
    let mut seen = HashSet::new();
    for p in pkts {
        if dtmf.contains(&p.pt) && p.payload.len() >= 4 {
            let (ev, flags) = (p.payload[0], p.payload[1]);
            if flags & 0x80 != 0 && seen.insert((p.rts, ev)) {
                let digit = "0123456789*#ABCD".chars().nth(ev as usize).map_or(format!("ev{ev}"), |c| c.to_string());
                let dur = u16::from_be_bytes([p.payload[2], p.payload[3]]) as f64 * 1000.0 / clock;
                digits.push(Digit { ts: p.ts, digit, dur_ms: dur });
            }
        }
    }

    // E-model MOS estimate
    let (ie, bpl) = impairment(&codec);
    let ppl = loss_pct.min(100.0);
    let ie_eff = ie + (95.0 - ie) * ppl / (ppl + bpl);
    let delay = 40.0 + 2.0 * mean_jit + 20.0; // assumed network + jitter buffer + packetisation
    let idd = 0.024 * delay + if delay > 177.3 { 0.11 * (delay - 177.3) } else { 0.0 };
    let r = (93.2 - idd - ie_eff).max(0.0);
    let mos = if r > 0.0 { 1.0 + 0.035 * r + 7e-6 * r * (r - 60.0) * (100.0 - r) } else { 1.0 };
    let mos = mos.clamp(1.0, 4.5);
    let playable = codec == "PCMU" || codec == "PCMA";
    let level = if playable { levels(pkts, main_pt, &codec) } else { None };

    let map = |v: Vec<(String, serde_json::Value)>| v.into_iter().collect::<serde_json::Map<_, _>>();
    st.stats = Stats {
        packets: pkts.len(), expected, lost, loss_pct: round(loss_pct, 2), dups, out_of_order: ooo,
        jitter_mean: round(mean_jit, 2), jitter_max: round(max_jit, 2), delta_mean: round(mean_delta, 2),
        delta_max: round(max_delta, 1), delta_max_ts: max_delta_ts, duration: round(duration, 2), start: t0, end: t1,
        pt: main_pt,
        pts: map(pts.iter().map(|x| (x.0.to_string(), x.1.into())).collect()),
        pt_names: map(names.iter().map(|x| (x.0.to_string(), x.1.clone().into())).collect()),
        codec,
        mos: round(mos, 2), r: round(r, 1),
        ptime: (mean_delta != 0.0).then(|| mean_delta.round_ties_even() as i64),
        digits, level, playable,
        gaps: jumps.iter().take(200).map(|&(ts, lost)| Gap { ts, lost }).collect(),
        series: downsample(buckets.into_values().collect(), 600),
    };
}

/// Decode G.711 payloads in timestamp order; lost packets become silence.
fn decode(pkts: &[Pkt], pt: u32, codec: &str) -> Vec<i16> {
    let table: Vec<i16> = (0..256u32).map(|i| {
        if codec == "PCMU" {
            let u = !i & 0xFF;
            let s = ((((u & 0x0F) << 3) + 0x84) << ((u >> 4) & 7)) as i32 - 0x84;
            (if u & 0x80 != 0 { -s } else { s }) as i16
        } else {
            let a = i ^ 0x55;
            let (exp, man) = ((a >> 4) & 7, a & 0x0F);
            let s = if exp == 0 { (man << 4) + 8 } else { ((man << 4) + 0x108) << (exp - 1) } as i32;
            (if a & 0x80 != 0 { s } else { -s }) as i16
        }
    }).collect();
    let mut voice: Vec<&Pkt> = pkts.iter().filter(|p| p.pt == pt).collect();
    let Some(base) = voice.first().map(|p| p.rts) else { return Vec::new() };
    voice.sort_by_key(|p| p.rts.wrapping_sub(base));
    let mut out: Vec<i16> = Vec::new();
    for p in voice {
        let mut pos = p.rts.wrapping_sub(base) as usize;
        if pos > out.len() + 8000 * 30 {
            pos = out.len(); // absurd jump: do not allocate minutes of silence
        }
        if pos > out.len() {
            out.resize(pos, 0);
        } else if pos < out.len() {
            continue; // duplicate / overlap
        }
        out.extend(p.payload.iter().map(|&b| table[b as usize]));
    }
    out
}

fn levels(pkts: &[Pkt], pt: u32, codec: &str) -> Option<Level> {
    let pcm = decode(pkts, pt, codec);
    if pcm.is_empty() {
        return None;
    }
    let vals: Vec<f64> = pcm.chunks(800).map(|chunk| {
        let n = chunk.iter().step_by(4).count().max(1);
        let sum: f64 = chunk.iter().step_by(4).map(|&s| s as f64 * s as f64).sum();
        let rms = (sum / n as f64).sqrt();
        if rms > 0.0 { round(20.0 * (rms / 32768.0).log10(), 1) } else { -96.0 }
    }).collect();
    let silent = vals.iter().filter(|&&v| v < -55.0).count();
    let n = vals.len() as f64;
    Some(Level {
        win_ms: 100,
        silent_pct: round(100.0 * silent as f64 / n, 1),
        peak: vals.iter().copied().fold(f64::MIN, f64::max),
        mean: round(vals.iter().sum::<f64>() / n, 1),
        dbov: downsample(vals, 800),
    })
}

pub fn wav_bytes(st: &Stream) -> Vec<u8> {
    let pcm = decode(&st.pkts, st.stats.pt, &st.stats.codec);
    let len = pcm.len() as u32 * 2;
    let mut w = Vec::with_capacity(44 + len as usize);
    w.extend_from_slice(b"RIFF");
    w.extend_from_slice(&(36 + len).to_le_bytes());
    w.extend_from_slice(b"WAVEfmt ");
    for part in [&16u32.to_le_bytes()[..], &1u16.to_le_bytes(), &1u16.to_le_bytes(), &8000u32.to_le_bytes(),
        &16000u32.to_le_bytes(), &2u16.to_le_bytes(), &16u16.to_le_bytes(), b"data", &len.to_le_bytes()]
    {
        w.extend_from_slice(part);
    }
    for s in pcm {
        w.extend_from_slice(&s.to_le_bytes());
    }
    w
}

pub fn wav_base64(st: &Stream) -> String {
    base64::engine::general_purpose::STANDARD.encode(wav_bytes(st))
}

#[derive(Serialize, Clone)]
pub struct Report {
    pub ts: f64,
    pub from: String,
    pub to: String,
    pub ssrc: u32,
    pub fraction_lost_pct: f64,
    pub cum_lost: i64,
    pub jitter_units: u32,
}

/// Receiver-report blocks: who reported what about which SSRC.
pub fn parse_rtcp(rtcp: &Rtcp) -> Vec<Report> {
    let mut out = Vec::new();
    for u in &rtcp.packets {
        let d = &u.data[..];
        let mut pos = 0;
        while pos + 8 <= d.len() {
            let (b0, pt) = (d[pos], d[pos + 1]);
            let ln = (u16::from_be_bytes([d[pos + 2], d[pos + 3]]) as usize + 1) * 4;
            let blocks = match pt { 200 => Some(pos + 28), 201 => Some(pos + 8), _ => None };
            if let Some(at) = blocks {
                for i in 0..(b0 & 0x1F) as usize {
                    let o = at + i * 24;
                    if o + 24 > d.len() {
                        break;
                    }
                    let mut cum = (be32(d, o + 4) & 0x00FF_FFFF) as i64;
                    if cum & 0x80_0000 != 0 {
                        cum -= 0x100_0000;
                    }
                    out.push(Report {
                        ts: u.ts, from: format!("{}:{}", u.src, u.sport), to: format!("{}:{}", u.dst, u.dport),
                        ssrc: be32(d, o), fraction_lost_pct: round(d[o + 4] as f64 * 100.0 / 256.0, 1), cum_lost: cum,
                        jitter_units: be32(d, o + 12),
                    });
                }
            }
            pos += ln;
        }
    }
    out
}

impl Stream {
    pub fn first_ts(&self) -> f64 {
        self.pkts.first().map_or(0.0, |p| p.ts)
    }
}
