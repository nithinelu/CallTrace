//! CallTrace - SIP ladder diagrams, issue detection with recommendations, and RTP audio analysis.
//!
//! Desktop app:  calltrace.exe [capture.pcap | log.txt ...]
//! Headless:     calltrace.exe --report out.html capture.pcap [more files]
//!               calltrace.exe --json out.json capture.pcap
//!
//! Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

use calltrace::analyzer::{analyse, Source};
use calltrace::report;
use std::path::PathBuf;

#[cfg(windows)]
fn attach_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(pid: u32) -> i32;
    }
    // print to the command prompt that started us (no effect when started from Explorer)
    unsafe { AttachConsole(u32::MAX) };
}

#[cfg(not(windows))]
fn attach_console() {}

fn headless(files: Vec<PathBuf>, report_to: Option<PathBuf>, json_to: Option<PathBuf>) -> Result<(), String> {
    if files.is_empty() {
        return Err("give at least one capture/log file".into());
    }
    let sources: Vec<Source> = files.into_iter().map(Source::File).collect();
    let out = analyse(&sources)?;
    if let Some(p) = report_to {
        std::fs::write(&p, report::build(&out.data)).map_err(|e| e.to_string())?;
        println!("report: {}", p.display());
    }
    if let Some(p) = json_to {
        let text = serde_json::to_string_pretty(&out.data).map_err(|e| e.to_string())?;
        std::fs::write(&p, text).map_err(|e| e.to_string())?;
        println!("json: {}", p.display());
    }
    let s = &out.data["summary"];
    println!("{} calls, {} dialogs, {} RTP streams, issues: {}", s["calls"], s["dialogs"], s["streams"], s["issues"]);
    Ok(())
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let (mut files, mut report_to, mut json_to, mut help) = (Vec::new(), None, None, false);
    while let Some(a) = args.next() {
        match a.to_str() {
            Some("--report") => report_to = args.next().map(PathBuf::from),
            Some("--json") => json_to = args.next().map(PathBuf::from),
            Some("-h" | "--help") => help = true,
            _ => files.push(PathBuf::from(a)),
        }
    }
    if help || report_to.is_some() || json_to.is_some() {
        attach_console();
        if help {
            println!("CallTrace [files...]\n  --report out.html   write a standalone HTML report and exit\n  --json out.json     write the analysis as JSON and exit");
        } else if let Err(e) = headless(files, report_to, json_to) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }
    app::run(files);
}
