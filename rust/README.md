# CallTrace single exe (Rust)

The CallTrace engine rewritten in Rust, with the same screens as the Python app (`../web`), in one exe.
Download it from the [releases page](https://github.com/nithinelu/CallTrace/releases/latest) (not code-signed) or build it with `build.ps1`.

    CallTrace.exe [capture.pcap | log.txt ...]
    CallTrace.exe --report out.html capture.pcap
    CallTrace.exe --json out.json capture.pcap

Needs the Microsoft Edge WebView2 runtime (part of Windows 11 and current Windows 10). Nothing else to install.

* Build: `.\build.ps1`
* Knowledge base: `py tools/gen_kb.py ..` regenerates `src/kb.rs` from the Python one
* Check against the Python engine:
  `py tools/compare.py .. target\release\calltrace.exe ..\samples\demo_issues.pcap`

A change to the Python engine has to be repeated here; `compare.py` shows where the two differ.

GPL-3.0 License - Copyright (c) 2026 Nithin Eluvathingal.
