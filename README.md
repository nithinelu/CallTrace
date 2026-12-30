# CallTrace

By Nithin Eluvathingal.

SIP ladder diagrams, automatic issue detection with recommendations, and RTP audio analysis.
Stdlib-only engine (no Wireshark/tshark needed) + pywebview desktop UI.

## Run
- **Single exe (Windows), nothing to install**: download `CallTrace.exe` from [Releases](https://github.com/nithinelu/CallTrace/releases/latest) and double-click it. It is not code-signed, so Windows or antivirus may warn or block it. Built from [`rust/`](rust/) (`rust/build.ps1`).
- Or run the Python app:
- `setup.bat` once (installs pywebview, adds Start Menu / Desktop shortcuts)
- `run_app.bat` (drop a capture/log on it to open it directly), or `py calltrace.py file.pcap`
- Headless: `py calltrace.py --report out.html capture.pcap` / `--json out.json`

## Inputs
- **pcap / pcapng** (Ethernet, VLAN, Linux SLL/SLL2, raw IP, loopback; IPv4 with fragment reassembly, IPv6; SIP over UDP and TCP).
  SIP over TLS (5061) and WebSocket are detected and reported, not decoded.
- **Text logs**: CUBE/IOS `debug ccsip messages`, `debug voip ccapi inout`, `debug voip dialpeer inout`, CUCM SDL traces (SIPTcp/SIPUdp), Asterisk / FreeSWITCH / Kamailio,
  ngrep / sngrep exports, or plain SIP messages (Paste log button). Text logs have no media, so no audio analysis.

## What it shows
- **Ladder**: one column per IP (User-Agent/Server underneath), arrows coloured by type, SDP summary, retransmissions (↻n),
  RTP streams as thick teal arrows, missing media as red dotted "no RTP captured" arrows, time gaps, problem rows highlighted.
  Ctrl-click to combine dialogs; "include related legs" groups B2BUA legs (same called number or Session-ID).
- **Issues & recommendations**: failures by response code + Q.850 cause, no response / Timer B, INVITE and 200 OK
  retransmissions, missing ACK (32 s drop), 100rel without PRACK, session-timer drops, re-INVITE rejections, transfer
  failures, codec / DTMF / SRTP / ptime mismatches, port-0 rejects, SDP version not incremented, NAT (Via/Contact/SDP
  private addresses, responses from other IPs), large UDP messages, OPTIONS keepalive failures, REGISTER auth failures.
- **Dial-peer / CCAPI**: per call the incoming dial-peer and match rule, outgoing match list, dial-peers tried, call
  progress and disconnect cause; flags dial-peer 0, no outbound match, hunting and failure causes with fixes.
- **Audio / RTP**: one-way and no audio, loss, jitter (RFC 3550), max gap, out-of-order, unexpected payload types,
  E-model MOS estimate, silent streams (G.711 level), media stopping before BYE, RTCP-reported loss, RFC 2833 DTMF digits,
  G.711 playback and WAV export (lost packets as silence). Charts per stream.
- **Export report**: a single self-contained HTML file with the same UI (no playback), to send to a customer or carrier.
  Deep links: `report.html#tab=audio&call=3`.

## Development
- `tools/make_samples.py` builds `samples/` (demo pcap with planted problems, CUBE and CUCM text logs)
- `py tests/test_engine.py`
- Engine: `engine/capture.py` (pcap), `textlog.py`, `sipmsg.py`, `rtp.py`, `analyzer.py` (rules), `kb.py` (code/cause knowledge base)

## License
GPL-3.0 License - Copyright (c) 2026 Nithin Eluvathingal. See [LICENSE](LICENSE).
