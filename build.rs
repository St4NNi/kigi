//! Makes sure `frontend/dist/index.html` exists so `rust-embed` always
//! compiles, even before the web UI has been built.

use std::fs;
use std::path::Path;

const PLACEHOLDER: &str = "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>Kigi</title></head>\n<body><p>The Kigi web UI has not been built. Run <code>bun run build</code> in <code>frontend/</code> and rebuild Kigi.</p></body>\n</html>\n";

fn main() {
    let dist = Path::new("frontend/dist");
    let index = dist.join("index.html");
    if !index.exists()
        && let Err(err) = fs::create_dir_all(dist).and_then(|()| fs::write(&index, PLACEHOLDER))
    {
        println!("cargo::warning=could not create {}: {err}", index.display());
    }
    println!("cargo::rerun-if-changed=frontend/dist/index.html");
    println!("cargo::rerun-if-changed=migrations");
}
