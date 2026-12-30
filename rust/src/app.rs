//! Desktop window: the web screens from `web/`, served from inside the exe, talking to the engine.
//! `window.pywebview.api` is provided here so the screens run unchanged.
use calltrace::analyzer::{analyse, Outcome, Source};
use calltrace::{report, rtp};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::path::PathBuf;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::WindowBuilder;
use wry::http::{header::CONTENT_TYPE, Response};
use wry::{WebContext, WebViewBuilder};

const APP_NAME: &str = "CallTrace";
const DEMO: &[u8] = include_bytes!("../../samples/demo_issues.pcap");
#[cfg(windows)]
const HOME: &str = "http://app.localhost/";
#[cfg(not(windows))]
const HOME: &str = "app://localhost/";

const BRIDGE: &str = r#"
(() => {
  const waiting = new Map();
  let next = 0;
  const call = (method) => (...args) => new Promise((resolve) => {
    waiting.set(++next, resolve);
    window.ipc.postMessage(JSON.stringify({ id: next, method, args }));
  });
  window.__ctReply = (id, value) => { const f = waiting.get(id); waiting.delete(id); if (f) f(value); };
  window.pywebview = { api: Object.fromEntries(["initial", "open_files", "open_demo", "analyse_text",
    "get_wav", "save_wav", "export_report"].map((m) => [m, call(m)])) };
  window.addEventListener("DOMContentLoaded", () => window.dispatchEvent(new Event("pywebviewready")));
})();
"#;

enum Msg {
    Call(String),
    Done(u64, Result<Outcome, String>),
}

struct State {
    initial: Vec<PathBuf>,
    last_dir: PathBuf,
    current: Option<Outcome>,
}

fn start(proxy: &EventLoopProxy<Msg>, id: u64, sources: Vec<Source>) {
    let proxy = proxy.clone();
    std::thread::spawn(move || {
        let out = std::panic::catch_unwind(|| analyse(&sources))
            .unwrap_or_else(|_| Err("the file could not be decoded".into()));
        let _ = proxy.send_event(Msg::Done(id, out));
    });
}

impl State {
    fn stream(&self, sid: &Value) -> Option<&rtp::Stream> {
        let sid = sid.as_u64()? as usize;
        self.current.as_ref()?.streams.iter().find(|s| s.id == sid && s.stats.playable)
    }

    fn save_dialog(&self, window: &tao::window::Window, name: &str, kind: &str, ext: &str) -> Option<PathBuf> {
        rfd::FileDialog::new().set_parent(window).set_directory(&self.last_dir).set_file_name(name)
            .add_filter(kind, &[ext]).save_file()
    }

    /// Answer a call from the page; `None` means the reply comes later from a worker thread.
    fn handle(&mut self, window: &tao::window::Window, proxy: &EventLoopProxy<Msg>, id: u64, method: &str, args: &Value) -> Option<Value> {
        match method {
            "initial" => {
                if self.initial.is_empty() {
                    return Some(Value::Null);
                }
                start(proxy, id, self.initial.drain(..).map(Source::File).collect());
                None
            }
            "open_files" => {
                let paths = rfd::FileDialog::new().set_parent(window).set_directory(&self.last_dir)
                    .add_filter("Captures and logs", &["pcap", "pcapng", "cap", "txt", "log", "out"])
                    .add_filter("Packet captures", &["pcap", "pcapng", "cap"])
                    .add_filter("Text logs", &["txt", "log", "out"])
                    .add_filter("All files", &["*"])
                    .pick_files();
                let Some(paths) = paths.filter(|p| !p.is_empty()) else { return Some(Value::Null) };
                if let Some(dir) = paths[0].parent() {
                    self.last_dir = dir.to_path_buf();
                }
                start(proxy, id, paths.into_iter().map(Source::File).collect());
                None
            }
            "open_demo" => {
                start(proxy, id, vec![Source::Bytes { name: "demo_issues.pcap".into(), data: DEMO.to_vec() }]);
                None
            }
            "analyse_text" => {
                let text = args[0].as_str().unwrap_or("").to_string();
                start(proxy, id, vec![Source::Text { name: "pasted text".into(), text }]);
                None
            }
            "get_wav" => Some(match self.stream(&args[0]) {
                Some(s) => json!({"wav": rtp::wav_base64(s)}),
                None => json!({"error": "Stream cannot be decoded (only G.711 is supported)"}),
            }),
            "save_wav" => Some(match self.stream(&args[0]) {
                None => json!({"error": "Stream cannot be decoded"}),
                Some(s) => {
                    let name = format!("rtp_{}_{}_to_{}_{}.wav", s.src, s.sport, s.dst, s.dport).replace(':', "-");
                    match self.save_dialog(window, &name, "WAV audio", "wav") {
                        None => Value::Null,
                        Some(p) => written(std::fs::write(&p, rtp::wav_bytes(s)), &p),
                    }
                }
            }),
            "export_report" => Some(match &self.current {
                None => json!({"error": "Nothing analysed yet"}),
                Some(out) => {
                    let base = out.data["sources"][0]["name"].as_str()
                        .and_then(|n| std::path::Path::new(n).file_stem()?.to_str()).unwrap_or("sip");
                    match self.save_dialog(window, &format!("{base}_CallTrace.html"), "HTML report", "html") {
                        None => Value::Null,
                        Some(p) => {
                            let done = written(std::fs::write(&p, report::build(&out.data)), &p);
                            if done.get("ok").is_some() {
                                open_file(&p);
                            }
                            done
                        }
                    }
                }
            }),
            _ => Some(json!({"error": "unknown request"})),
        }
    }
}

fn written(result: std::io::Result<()>, path: &std::path::Path) -> Value {
    match result {
        Ok(()) => json!({"ok": path.display().to_string()}),
        Err(e) => json!({"error": format!("Could not save: {e}")}),
    }
}

/// Open the saved report with the default browser.
fn open_file(path: &std::path::Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(path).spawn();
    #[cfg(not(windows))]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}

fn asset(path: &str) -> Response<Cow<'static, [u8]>> {
    let (status, kind, body) = match path {
        "/" | "/index.html" => (200, "text/html", report::INDEX),
        "/styles.css" => (200, "text/css", report::CSS),
        "/app.js" => (200, "text/javascript", report::JS),
        _ => (404, "text/plain", ""),
    };
    let mut r = Response::new(Cow::Borrowed(body.as_bytes()));
    *r.status_mut() = wry::http::StatusCode::from_u16(status).unwrap_or_default();
    if let Ok(v) = format!("{kind}; charset=utf-8").parse() {
        r.headers_mut().insert(CONTENT_TYPE, v);
    }
    r
}

fn fail(message: &str) -> ! {
    rfd::MessageDialog::new().set_title(APP_NAME).set_level(rfd::MessageLevel::Error).set_description(message).show();
    std::process::exit(1);
}

#[cfg(windows)]
fn set_app_id() {
    #[link(name = "shell32")]
    extern "system" {
        fn SetCurrentProcessExplicitAppUserModelID(id: *const u16) -> i32;
    }
    let id: Vec<u16> = "MHD.CallTrace\0".encode_utf16().collect();
    unsafe { SetCurrentProcessExplicitAppUserModelID(id.as_ptr()) };
}

pub fn run(files: Vec<PathBuf>) {
    #[cfg(windows)]
    set_app_id();
    let event_loop = EventLoopBuilder::<Msg>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let builder = WindowBuilder::new()
        .with_title(APP_NAME)
        .with_inner_size(LogicalSize::new(1500.0, 920.0))
        .with_min_inner_size(LogicalSize::new(1000.0, 640.0));
    #[cfg(windows)]
    let builder = {
        use tao::platform::windows::{IconExtWindows, WindowBuilderExtWindows};
        let icon = tao::window::Icon::from_resource(1, None).ok();
        builder.with_window_icon(icon.clone()).with_taskbar_icon(icon)
    };
    let window = builder.build(&event_loop).unwrap_or_else(|e| fail(&format!("Could not open the window: {e}")));

    // the web view keeps its cache under the user's profile, so the exe can sit in a read-only folder
    let data = std::env::var_os("LOCALAPPDATA").map_or_else(std::env::temp_dir, PathBuf::from).join(APP_NAME).join("WebView2");
    let mut context = WebContext::new(Some(data));
    let ipc = event_loop.create_proxy();
    let webview = WebViewBuilder::new(&window)
        .with_web_context(&mut context)
        .with_custom_protocol("app".into(), |request| asset(request.uri().path()))
        .with_initialization_script(BRIDGE)
        .with_ipc_handler(move |request| {
            if request.uri().to_string().starts_with(HOME) {
                let _ = ipc.send_event(Msg::Call(request.into_body()));
            }
        })
        .with_navigation_handler(|url| url.starts_with(HOME) || url.starts_with("app://"))
        .with_new_window_req_handler(|_| false)
        .with_incognito(true)
        .with_url("app://localhost/")
        .build()
        .unwrap_or_else(|e| fail(&format!("Could not start the Microsoft Edge WebView2 runtime:\n{e}")));

    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_default();
    let mut state = State {
        initial: files.into_iter().map(|f| std::path::absolute(&f).unwrap_or(f)).collect(),
        last_dir: home.join("Downloads"),
        current: None,
    };
    let reply = |webview: &wry::WebView, id: u64, value: &Value| {
        let _ = webview.evaluate_script(&format!("window.__ctReply({id},{value})"));
    };

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => *flow = ControlFlow::Exit,
            Event::UserEvent(Msg::Call(body)) => {
                let request: Value = serde_json::from_str(&body).unwrap_or_default();
                let id = request["id"].as_u64().unwrap_or(0);
                let method = request["method"].as_str().unwrap_or("").to_string();
                if let Some(value) = state.handle(&window, &proxy, id, &method, &request["args"]) {
                    reply(&webview, id, &value);
                }
            }
            Event::UserEvent(Msg::Done(id, result)) => {
                let value = match result {
                    Ok(out) => {
                        let names: Vec<&str> = out.data["sources"].as_array().into_iter().flatten().filter_map(|s| s["name"].as_str()).collect();
                        window.set_title(&format!("{APP_NAME} - {}", names.join(", ")));
                        let value = json!({"data": out.data});
                        state.current = Some(out);
                        value
                    }
                    Err(e) => json!({"error": format!("Could not analyse: {e}")}),
                };
                reply(&webview, id, &value);
            }
            _ => {}
        }
    });
}
