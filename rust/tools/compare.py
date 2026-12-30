"""Run the Python and Rust engines on the same files and list every difference.

    py tools/compare.py .. target\\release\\calltrace.exe file [file ...]
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

py_dir, exe, files = Path(sys.argv[1]), Path(sys.argv[2]).resolve(), sys.argv[3:]


def diff(a, b, path, out):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append(f"{path}.{k}: only in {'python' if k in a else 'rust'}")
            else:
                diff(a[k], b[k], f"{path}.{k}", out)
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append(f"{path}: length {len(a)} != {len(b)}")
        for i, (x, y) in enumerate(zip(a, b)):
            diff(x, y, f"{path}[{i}]", out)
    elif isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool):
        if abs(a - b) > 1e-6:
            out.append(f"{path}: {a!r} != {b!r}")
    elif a != b:
        out.append(f"{path}: {str(a)[:150]!r} != {str(b)[:150]!r}")


bad = 0
with tempfile.TemporaryDirectory() as tmp:
    sets = [[f] for f in files] + ([files] if len(files) > 1 else [])
    for group in sets:
        a, b = Path(tmp) / "py.json", Path(tmp) / "rs.json"
        subprocess.run([sys.executable, str(py_dir / "calltrace.py"), "--json", str(a), *group], check=True, capture_output=True)
        subprocess.run([str(exe), "--json", str(b), *group], check=True, capture_output=True)
        ja, jb = (json.loads(p.read_text(encoding="utf-8")) for p in (a, b))
        ja.pop("generated"), jb.pop("generated")
        out = []
        diff(ja, jb, "", out)
        bad += len(out)
        names = " + ".join(Path(f).name for f in group)
        s = ja["summary"]
        print(f"{'SAME' if not out else 'DIFF'}  {names}  ({s['messages']} msgs, {s['streams']} streams, "
              f"{sum(s['issues'].values())} issues, {s['gateway']} gateway)")
        for line in out[:25]:
            print("     ", line)
        if len(out) > 25:
            print(f"      ... {len(out) - 25} more")
sys.exit(1 if bad else 0)
