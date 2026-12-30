fn main() {
    println!("cargo:rerun-if-changed=../app.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../app.ico");
        res.set("ProductName", "CallTrace");
        res.set("FileDescription", "CallTrace - SIP ladder and call troubleshooting");
        res.set("LegalCopyright", "Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License.");
        if let Err(e) = res.compile() {
            println!("cargo:warning=icon/version resource not added: {e}");
        }
    }
}
