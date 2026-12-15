//! Embeds the browser UI into the executable.
//!
//! `web/public` is the hand-written shell (the HTML document and the
//! stylesheet) and `web/dist` the compiled TypeScript. Both are scanned here and
//! written out as the table `web::assets` serves from memory, so the program
//! needs no files beside the executable at run time.

use std::path::{Path, PathBuf};

/// URL of a file below `web/public`; `index.html` is the document the tray
/// hands to the browser, so it answers the bare `/`.
fn public_url(name: &str) -> String {
    if name == "index.html" {
        "/".to_string()
    } else {
        format!("/assets/{name}")
    }
}

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn collect(
    dir: &Path,
    url_of: &dyn Fn(&str) -> String,
    out: &mut Vec<(String, &'static str, PathBuf)>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();
    for path in paths {
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let url = url_of(name);
        if path.is_dir() {
            let nested = url.clone();
            collect(&path, &move |name| format!("{nested}/{name}"), out);
        } else {
            out.push((url, content_type(&path), path));
        }
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let web = manifest.join("../../web");
    let public = web.join("public");
    let dist = web.join("dist");

    println!("cargo:rerun-if-changed=build.rs");
    // The directories themselves, so a file that was added or removed is noticed
    // as well; every file below them is listed further down.
    println!("cargo:rerun-if-changed={}", public.display());
    println!("cargo:rerun-if-changed={}", dist.display());
    if !dist.join("main.js").is_file() {
        panic!(
            "{} has no compiled frontend: run `npm install && npm run build` in web/ first",
            dist.display()
        );
    }

    let mut entries: Vec<(String, &'static str, PathBuf)> = Vec::new();
    collect(&public, &public_url, &mut entries);
    collect(&dist, &|name| format!("/assets/{name}"), &mut entries);

    let mut table = String::from("pub static ASSETS: &[(&str, &str, &[u8])] = &[\n");
    for (url, mime, path) in &entries {
        println!("cargo:rerun-if-changed={}", path.display());
        // `include_bytes!` takes a string literal, and a Windows path's
        // backslashes would be read as escapes.
        let literal = path.to_string_lossy().replace('\\', "/");
        table.push_str(&format!(
            "    ({url:?}, {mime:?}, include_bytes!({literal:?})),\n"
        ));
    }
    table.push_str("];\n");

    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("assets.rs");
    std::fs::write(&out, table).expect("write the asset table");
}
