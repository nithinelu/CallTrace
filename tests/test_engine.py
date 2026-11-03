"""Run: py -m pytest tests  (or py tests/test_engine.py). Needs samples from tools/make_samples.py."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from engine.analyzer import analyse  # noqa: E402

S = ROOT / "samples"


def titles(res):
    return [i["title"] for i in res["issues"]]


def test_demo_pcap_detects_planted_problems():
    _, r = analyse([str(S / "demo_issues.pcap")])
    t = " | ".join(titles(r))
    for expect in ("One-way audio", "488 Not Acceptable", "ACK for 200 OK not seen", "INVITE got no response",
                   "RTP sent to private address", "Packet loss", "carries silence", "OPTIONS ping",
                   "Registration authentication failed", "503 Service Unavailable", "Call dropped ~32 s"):
        assert expect in t, expect
    good = [c for c in r["calls"] if c["call_id"].startswith(("a1b2c3d4-good", "f00d1234-good"))]
    assert len(good) == 2 and all(c["worst"] == "ok" for c in good)
    assert good[0]["related"] == [good[0]["id"], good[1]["id"]]
    dtmf = [d["digit"] for s in r["streams"] for d in s["digits"]]
    assert dtmf == ["1", "2", "3"]


def test_cube_debug_log():
    _, r = analyse([str(S / "cube_debug_ccsip.txt")])
    assert r["summary"]["calls"] == 2
    assert all(c["status"] == 404 for c in r["calls"])
    m0 = r["messages"][0]
    assert m0["src"] == "10.10.1.10" and m0["dst"] == "CUBE"


def test_cucm_sdl_trace():
    _, r = analyse([str(S / "cucm_sdl_trace.txt")])
    c = r["calls"][0]
    assert c["state"].startswith("Completed") and r["summary"]["time_only"]
    assert any("100rel" in t for t in titles(r))


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
