"""Self-contained HTML report: the app's own UI with the analysis embedded (no app needed to view it).

Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
"""
import json
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "web"


def build_report(result):
    html = (WEB / "index.html").read_text(encoding="utf-8")
    css = (WEB / "styles.css").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")
    data = json.dumps(result, separators=(",", ":"), default=str).replace("</", "<\\/")
    html = html.replace('<link rel="stylesheet" href="styles.css">', f"<style>\n{css}\n</style>")
    html = html.replace('<script src="app.js"></script>',
                        f"<script>window.CALLTRACE_DATA={data};</script>\n<script>\n{js.replace('</script', '<\\/script')}\n</script>")
    names = ", ".join(s["name"] for s in result.get("sources", []))
    return html.replace("<title>CallTrace</title>", f"<title>CallTrace report - {names}</title>")


def write_report(result, path):
    Path(path).write_text(build_report(result), encoding="utf-8")
    return str(path)
