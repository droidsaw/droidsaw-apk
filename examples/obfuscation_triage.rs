//! Obfuscator-bucket triage. Walks a directory tree looking for
//! `*.apk` files (one level deep, matching the `~/code/re/<name>/`
//! corpus layout where each app's APK lives at
//! `~/code/re/<name>/apk-raw/base.apk` or similar). Prints
//! `<apk-relative-path>\t<bucket>\t<vendor-hint>\t<signals>` per
//! line for downstream consumption.
//!
//! Usage:
//! ```text
//! cargo run --release -p droidsaw-apk --example obfuscation_triage -- ~/code/re
//! ```

use std::path::{Path, PathBuf};

use droidsaw_apk::Apk;
use droidsaw_apk::obfuscation::{ObfuscatorBucket, analyze_obfuscation};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./corpus"));

    let mut apks: Vec<PathBuf> = Vec::new();
    walk_apks(&root, &mut apks, 0);
    apks.sort();

    println!("# obfuscation_triage on {}", root.display());
    println!("# count\t{} apks", apks.len());
    println!("path\tbucket\tvendor_hint\tsignals");

    for path in apks {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .display()
            .to_string();
        match Apk::parse(&path) {
            Ok(apk) => {
                let m = analyze_obfuscation(&apk);
                let (bucket, hint, signals) = describe(&m.bucket);
                println!("{rel}\t{bucket}\t{hint}\t{signals}");
            }
            Err(e) => {
                eprintln!("# {rel}\tparse-error\t{e}");
            }
        }
    }
}

fn walk_apks(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk_apks(&p, out, depth + 1);
        } else if p.extension().and_then(|x| x.to_str()) == Some("apk") {
            out.push(p);
        }
    }
}

fn describe(b: &ObfuscatorBucket) -> (&'static str, String, String) {
    match b {
        ObfuscatorBucket::Unobserved => ("Unobserved", String::new(), String::new()),
        ObfuscatorBucket::MinifierLike { confidence } => (
            "MinifierLike",
            format!("conf={confidence:.2}"),
            String::new(),
        ),
        ObfuscatorBucket::CommercialLike {
            vendor_hint,
            signals,
        } => {
            let hint = match vendor_hint {
                Some(v) => format!("{v:?}"),
                None => "None".to_string(),
            };
            let mut s = Vec::new();
            if !signals.native_lib_hits.is_empty() {
                s.push(format!("native_libs={}", signals.native_lib_hits.len()));
            }
            if !signals.dex_runtime_prefix_hits.is_empty() {
                s.push(format!(
                    "dex_runtime_prefix={}",
                    signals.dex_runtime_prefix_hits.len()
                ));
            }
            if signals.dex_header_anomalies {
                s.push("header_anomalies".to_string());
            }
            if signals.high_entropy_strings {
                s.push("high_entropy_strings".to_string());
            }
            if signals.bimodal_string_entropy {
                s.push("bimodal_strings".to_string());
            }
            ("CommercialLike", hint, s.join(","))
        }
    }
}
