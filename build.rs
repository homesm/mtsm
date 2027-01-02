//! Embeds the web UI (`ui/dist`, built by `npm run build` in `ui/`) into the program. A file
//! with a `.gz` beside it is embedded in both forms, so that a client that does not take gzip
//! still gets it. Without `ui/dist` the program has no UI.
//!
//! It also sets the number of the build. A release's job gives it (`MODULE_VERSION`, such as
//! `0.1.0-dev.1`); a build without it has the version in `Cargo.toml`. The program reads one
//! name for both, `CARGO_PKG_VERSION`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk(&p, out);
        } else if p.extension().is_none_or(|e| e != "gz" && e != "br") {
            out.push(p);
        }
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=MODULE_VERSION");
    if let Some(version) = std::env::var("MODULE_VERSION").ok().filter(|v| !v.is_empty()) {
        println!("cargo:rustc-env=CARGO_PKG_VERSION={version}");
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let dist = manifest.join("ui").join("dist");
    println!("cargo:rerun-if-changed=ui/dist");
    let mut files = Vec::new();
    if std::env::var("CARGO_FEATURE_UI").is_ok() {
        walk(&dist, &mut files);
    }
    // (path, the file, its gzip form when the build made one)
    let mut code = String::from("pub static FILES: &[super::UiFile] = &[\n");
    for f in files {
        let rel = f
            .strip_prefix(&dist)
            .unwrap_or(&f)
            .to_string_lossy()
            .replace('\\', "/");
        let gz = PathBuf::from(format!("{}.gz", f.display()));
        let gz = if gz.exists() {
            format!("Some(include_bytes!({:?}))", gz.display().to_string())
        } else {
            "None".to_owned()
        };
        let _ = writeln!(
            code,
            "    ({rel:?}, include_bytes!({:?}), {gz}),",
            f.display().to_string()
        );
    }
    code.push_str("];\n");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default()).join("ui_files.rs");
    let _ = std::fs::write(out, code);
}
