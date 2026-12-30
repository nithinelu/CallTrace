"""CallTrace - SIP ladder diagrams, issue detection with recommendations, and RTP audio analysis.

Desktop app:  py calltrace.py [capture.pcap | log.txt ...]
Headless:     py calltrace.py --report out.html capture.pcap [more files]
              py calltrace.py --json out.json capture.pcap

Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
"""
import argparse
import base64
import json
import os
import sys
import traceback
from pathlib import Path

HERE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
sys.path.insert(0, str(HERE))

from engine.analyzer import analyse  # noqa: E402
from engine.report import write_report  # noqa: E402
from engine import rtp  # noqa: E402

APP_NAME = "CallTrace"
FILE_TYPES = ("Captures and logs (*.pcap;*.pcapng;*.cap;*.txt;*.log;*.out)", "Packet captures (*.pcap;*.pcapng;*.cap)",
              "Text logs (*.txt;*.log;*.out)", "All files (*.*)")


def _paths(result):
    if not result:
        return []
    return [result] if isinstance(result, str) else list(result)


class Api:
    def __init__(self, initial=None):
        self._window = None
        self._analysis = None
        self._result = None
        self._initial = initial or []
        self._last_dir = str(Path.home() / "Downloads")

    # ---- analysis -------------------------------------------------------
    def _run(self, sources):
        try:
            self._analysis, self._result = analyse(sources)
            names = ", ".join(s["name"] for s in self._result["sources"])
            if self._window:
                self._window.title = f"{APP_NAME} - {names}"
            return {"data": self._result}
        except Exception as e:  # report to the UI instead of dying silently
            traceback.print_exc()
            return {"error": f"Could not analyse: {e}"}

    def initial(self):
        return self._run(self._initial) if self._initial else None

    def open_files(self):
        import webview
        paths = _paths(self._window.create_file_dialog(webview.FileDialog.OPEN, directory=self._last_dir,
                                                       allow_multiple=True, file_types=FILE_TYPES))
        if not paths:
            return None
        self._last_dir = str(Path(paths[0]).parent)
        return self._run(paths)

    def open_demo(self):
        demo = HERE / "samples" / "demo_issues.pcap"
        if not demo.exists():
            return {"error": "Demo capture missing - run tools\\make_samples.py"}
        return self._run([str(demo)])

    def analyse_text(self, text):
        return self._run([{"name": "pasted text", "text": text}])

    # ---- audio ----------------------------------------------------------
    def _stream(self, sid):
        if not self._analysis:
            return None
        return next((s for s in self._analysis.streams if s.id == sid), None)

    def get_wav(self, sid):
        st = self._stream(sid)
        if not st or not st.stats.get("playable"):
            return {"error": "Stream cannot be decoded (only G.711 is supported)"}
        return {"wav": rtp.wav_base64(st)}

    def save_wav(self, sid):
        import webview
        st = self._stream(sid)
        if not st or not st.stats.get("playable"):
            return {"error": "Stream cannot be decoded"}
        name = f"rtp_{st.src}_{st.sport}_to_{st.dst}_{st.dport}.wav".replace(":", "-")
        path = _paths(self._window.create_file_dialog(webview.FileDialog.SAVE, directory=self._last_dir,
                                                      save_filename=name, file_types=("WAV audio (*.wav)",)))
        if not path:
            return None
        Path(path[0]).write_bytes(base64.b64decode(rtp.wav_base64(st)))
        return {"ok": path[0]}

    # ---- export ---------------------------------------------------------
    def export_report(self):
        import webview
        if not self._result:
            return {"error": "Nothing analysed yet"}
        base = Path(self._result["sources"][0]["name"]).stem if self._result["sources"] else "sip"
        path = _paths(self._window.create_file_dialog(webview.FileDialog.SAVE, directory=self._last_dir,
                                                      save_filename=f"{base}_CallTrace.html", file_types=("HTML report (*.html)",)))
        if not path:
            return None
        write_report(self._result, path[0])
        os.startfile(path[0]) if hasattr(os, "startfile") else None
        return {"ok": path[0]}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", help="pcap/pcapng captures or text logs")
    ap.add_argument("--report", help="write a standalone HTML report and exit")
    ap.add_argument("--json", help="write the analysis as JSON and exit")
    args = ap.parse_args()

    if args.report or args.json:
        if not args.files:
            ap.error("give at least one capture/log file")
        _, res = analyse(args.files)
        if args.report:
            write_report(res, args.report)
            print("report:", args.report)
        if args.json:
            Path(args.json).write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
            print("json:", args.json)
        s = res["summary"]
        print(f"{s['calls']} calls, {s['dialogs']} dialogs, {s['streams']} RTP streams, issues: {s['issues']}")
        return

    import webview
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("MHD.CallTrace")
        except Exception:
            pass
    api = Api([os.path.abspath(f) for f in args.files])
    win = webview.create_window(APP_NAME, str(HERE / "web" / "index.html"), js_api=api,
                                width=1500, height=920, min_size=(1000, 640))
    api._window = win
    icon = HERE / "app.ico"
    webview.start(private_mode=True, icon=str(icon) if icon.exists() else None)


if __name__ == "__main__":
    main()
