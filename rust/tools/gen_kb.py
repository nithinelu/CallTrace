"""Regenerate src/kb.rs from the Python knowledge base:  py tools/gen_kb.py .."""
import json
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from engine import kb  # noqa: E402


def s(x):
    return json.dumps(x, ensure_ascii=False)


def recs(r):
    return "&[" + ", ".join(map(s, r)) + "]"


out = ["//! Generated from engine/kb.py by tools/gen_kb.py - do not edit by hand.",
       "pub type Resp = (&'static str, &'static str, &'static str, &'static [&'static str]);", ""]
for name, table in (("response", kb.RESPONSES), ("generic", kb.GENERIC)):
    out += [f"pub fn {name}(code: u32) -> Option<Resp> {{", "    Some(match code {"]
    out += [f"        {k} => ({s(v[0])}, {s(v[1])}, {s(v[2])}, {recs(v[3])})," for k, v in table.items()]
    out += ["        _ => return None,", "    })", "}", ""]
out += ["pub fn q850(cause: u32) -> Option<(&'static str, &'static str, &'static str)> {", "    Some(match cause {"]
out += [f"        {k} => ({s(v[0])}, {s(v[1])}, {s(v[2])})," for k, v in kb.Q850.items()]
out += ["        _ => return None,", "    })", "}", ""]
(Path(__file__).resolve().parent.parent / "src" / "kb.rs").write_text("\n".join(out), encoding="utf-8", newline="\n")
