//! Self-contained HTML report: the app's own screens with the analysis embedded.
pub const INDEX: &str = include_str!("../../web/index.html");
pub const CSS: &str = include_str!("../../web/styles.css");
pub const JS: &str = include_str!("../../web/app.js");

pub fn build(result: &serde_json::Value) -> String {
    let data = result.to_string().replace("</", "<\\/");
    let names: Vec<&str> = result["sources"].as_array().into_iter().flatten().filter_map(|s| s["name"].as_str()).collect();
    INDEX
        .replace("<link rel=\"stylesheet\" href=\"styles.css\">", &format!("<style>\n{CSS}\n</style>"))
        .replace("<title>CallTrace</title>", &format!("<title>CallTrace report - {}</title>", names.join(", ")))
        .replace("<script src=\"app.js\"></script>",
            &format!("<script>window.CALLTRACE_DATA={data};</script>\n<script>\n{}\n</script>", JS.replace("</script", "<\\/script")))
}
