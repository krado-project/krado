//! Quality gate (GOAL §2 item 11, spec 05 §5.1): no floating point in the consensus crates.
//!
//! Scans the library sources (`src/**/*.rs` and `build.rs`) of every consensus crate and fails
//! on any `f32` / `f64` token or floating-point literal (`1.5`, `1.`, `1e3`, `2f64`) outside
//! comments, string literals and character literals. Examples and benchmarks (measurement
//! tools that print timings) are not consensus code and are not scanned. Complements the
//! `clippy::float_arithmetic` lint (workspace) and the float lints denied in each crate root.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

/// The consensus crates (GOAL §2 item 11).
const CONSENSUS_CRATES: &[&str] = &[
    "kd-crypto",
    "kd-core",
    "kd-consensus",
    "kd-circuit",
    "kd-pow",
    "kd-storage",
];

/// Exact source lines (path relative to `crates/`, trimmed line) where a float *type name* is
/// allowed: the serde `Serializer` methods of the proof codec (D199) must spell the trait's
/// signature, and both refuse the call without forming a value. Each entry must match exactly
/// one scanned line, so a stale or widened exemption fails the gate.
const SIGNATURE_EXEMPTIONS: &[(&str, &str)] = &[
    (
        "kd-circuit/src/codec/wire.rs",
        "fn serialize_f32(self, _: f32) -> Result<()> {",
    ),
    (
        "kd-circuit/src/codec/wire.rs",
        "fn serialize_f64(self, _: f64) -> Result<()> {",
    ),
];

/// A floating-point token found in code: `(line, token)`.
type Hit = (usize, String);

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Floating-point tokens in Rust source `src`, ignoring comments, strings and characters.
#[allow(clippy::too_many_lines)]
fn float_tokens(src: &str) -> Vec<Hit> {
    let b = src.as_bytes();
    let n = b.len();
    let mut hits = Vec::new();
    let mut line = 1usize;
    let mut i = 0usize;
    // Last significant byte before the current token (for tuple-field access `x.0.1`).
    let mut prev: u8 = b' ';
    let at = |k: usize| -> u8 { b.get(k).copied().unwrap_or(0) };
    while i < n {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment (also doc comments).
        if c == b'/' && at(i + 1) == b'/' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment (nested).
        if c == b'/' && at(i + 1) == b'*' {
            let mut depth = 0usize;
            while i < n {
                if b[i] == b'/' && at(i + 1) == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && at(i + 1) == b'/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    if b[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
            prev = b' ';
            continue;
        }
        // Raw strings: r"..", r#".."#, br"..", cr#".."#.
        let raw_start = match (c, at(i + 1)) {
            (b'r', b'"' | b'#') => Some(i + 1),
            (b'b' | b'c', b'r') if matches!(at(i + 2), b'"' | b'#') => Some(i + 2),
            _ => None,
        };
        if let Some(mut j) = raw_start
            && (i == 0 || !is_ident(b[i - 1]))
        {
            let mut hashes = 0usize;
            while at(j) == b'#' {
                hashes += 1;
                j += 1;
            }
            if at(j) == b'"' {
                j += 1;
                'raw: while j < n {
                    if b[j] == b'\n' {
                        line += 1;
                    }
                    if b[j] == b'"' && (1..=hashes).all(|k| at(j + k) == b'#') {
                        j += 1 + hashes;
                        break 'raw;
                    }
                    j += 1;
                }
                i = j;
                prev = b'"';
                continue;
            }
        }
        // Strings (with escapes): "..", b"..", c"..".
        if c == b'"'
            || (matches!(c, b'b' | b'c') && at(i + 1) == b'"' && (i == 0 || !is_ident(b[i - 1])))
        {
            let mut j = if c == b'"' { i + 1 } else { i + 2 };
            while j < n && b[j] != b'"' {
                if b[j] == b'\\' {
                    j += 1;
                }
                if at(j) == b'\n' {
                    line += 1;
                }
                j += 1;
            }
            i = j + 1;
            prev = b'"';
            continue;
        }
        // Character literals ('a', '\n', b'x'); lifetimes ('a) are skipped as identifiers.
        if c == b'\'' || (c == b'b' && at(i + 1) == b'\'') {
            let j = if c == b'\'' { i + 1 } else { i + 2 };
            let end = if at(j) == b'\\' {
                // Escape (`'\''`, `'\u{..}'`): the closing quote after the escaped byte.
                let mut k = j + 2;
                while k < n && b[k] != b'\'' && b[k] != b'\n' {
                    k += 1;
                }
                (at(k) == b'\'').then_some(k)
            } else {
                // One (possibly multi-byte) character followed by a quote.
                let ch_len = src[j..].chars().next().map_or(1, char::len_utf8);
                (at(j + ch_len) == b'\'').then_some(j + ch_len)
            };
            if let Some(e) = end {
                i = e + 1;
                prev = b'\'';
                continue;
            }
            // A lifetime or label: skip the quote, the identifier follows.
            i += 1;
            prev = b'\'';
            continue;
        }
        if is_ident_start(c) {
            let s = i;
            while i < n && is_ident(b[i]) {
                i += 1;
            }
            let word = &src[s..i];
            // Raw identifiers (`r#f64`) arrive here as `r`, `#`, `f64`.
            if word == "f32" || word == "f64" {
                hits.push((line, word.to_owned()));
            }
            prev = b'a';
            continue;
        }
        if c.is_ascii_digit() {
            let s = i;
            let tuple_index = prev == b'.';
            if c == b'0' && matches!(at(i + 1), b'x' | b'o' | b'b') {
                // Hex / octal / binary integer (with an optional integer suffix).
                i += 2;
                while i < n && is_ident(b[i]) {
                    i += 1;
                }
                prev = b'0';
                continue;
            }
            while i < n && (b[i].is_ascii_digit() || b[i] == b'_') {
                i += 1;
            }
            let mut float = false;
            if !tuple_index {
                // `1.5`, `1.` — but not `1..2`, `1.max(2)` or `1._x`.
                if at(i) == b'.' && at(i + 1) != b'.' && !is_ident_start(at(i + 1)) {
                    float = true;
                    i += 1;
                    while i < n && (b[i].is_ascii_digit() || b[i] == b'_') {
                        i += 1;
                    }
                }
                // Exponent: `1e3`, `1.5E-3`.
                if matches!(at(i), b'e' | b'E')
                    && (at(i + 1).is_ascii_digit()
                        || (matches!(at(i + 1), b'+' | b'-') && at(i + 2).is_ascii_digit()))
                {
                    float = true;
                    i += 2;
                    while i < n && (b[i].is_ascii_digit() || b[i] == b'_') {
                        i += 1;
                    }
                }
            }
            // Suffix: `u64` (integer) or `f32` / `f64` (float).
            let suffix_start = i;
            while i < n && is_ident(b[i]) {
                i += 1;
            }
            let suffix = &src[suffix_start..i];
            if suffix.starts_with('f') {
                float = true;
            }
            if float {
                hits.push((line, src[s..i].to_owned()));
            }
            prev = b'0';
            continue;
        }
        prev = c;
        i += 1;
    }
    hits
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.map(|e| e.unwrap().path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn consensus_crates_contain_no_floating_point() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for c in CONSENSUS_CRATES {
        let root = crates.join(c);
        assert!(root.join("Cargo.toml").is_file(), "missing crate {c}");
        rust_files(&root.join("src"), &mut files);
        let build = root.join("build.rs");
        if build.is_file() {
            files.push(build);
        }
    }
    assert!(files.len() > 20, "scanned only {} files", files.len());
    let mut found = Vec::new();
    let mut used = vec![0usize; SIGNATURE_EXEMPTIONS.len()];
    for f in &files {
        let src = std::fs::read_to_string(f).unwrap();
        let rel = f
            .strip_prefix(&crates)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let lines: Vec<&str> = src.lines().collect();
        let mut exempt_lines = Vec::new();
        for (i, (path, text)) in SIGNATURE_EXEMPTIONS.iter().enumerate() {
            if rel == *path {
                for (n, l) in lines.iter().enumerate() {
                    if l.trim() == *text {
                        used[i] += 1;
                        exempt_lines.push(n + 1);
                    }
                }
            }
        }
        for (line, tok) in float_tokens(&src) {
            let type_name = tok == "f32" || tok == "f64";
            if !(type_name && exempt_lines.contains(&line)) {
                found.push(format!("{}:{line}: {tok}", f.display()));
            }
        }
    }
    for (i, n) in used.iter().enumerate() {
        assert_eq!(
            *n, 1,
            "signature exemption {:?} must match exactly one line, matched {n}",
            SIGNATURE_EXEMPTIONS[i]
        );
    }
    assert!(
        found.is_empty(),
        "floating point in consensus crates:\n{}",
        found.join("\n")
    );
}

#[test]
fn scanner_finds_floats_in_code_only() {
    let toks = |s: &str| -> Vec<String> { float_tokens(s).into_iter().map(|(_, t)| t).collect() };
    // Found.
    assert_eq!(toks("let x: f64 = 0;"), ["f64"]);
    assert_eq!(toks("fn g(v: Vec<f32>) {}"), ["f32"]);
    assert_eq!(toks("let x = 1.5;"), ["1.5"]);
    assert_eq!(toks("let x = 1.;"), ["1."]);
    assert_eq!(toks("let x = 3e8;"), ["3e8"]);
    assert_eq!(toks("let x = 1_0.2_5E-3;"), ["1_0.2_5E-3"]);
    assert_eq!(toks("let x = 2f64;"), ["2f64"]);
    assert_eq!(toks("let x = y as f64;"), ["f64"]);
    assert_eq!(toks("let s = \"\"; let x = 0.5;"), ["0.5"]);
    assert_eq!(toks("/* a /* nested */ b */ let x = 0.5;"), ["0.5"]);
    assert_eq!(toks("let c = '\\''; let x = 0.5;"), ["0.5"]);
    assert_eq!(toks("let s = r#\"a \" b\"#; let x = 0.5;"), ["0.5"]);
    // Not found.
    for ok in [
        "// a comment with f64 and 1.5",
        "/// doc: 2.5 f32",
        "/* 1.5 f64 */",
        "let s = \"1.5 f64\";",
        "let s = b\"f32 1.0\";",
        "let s = r#\"f64 \"quoted\" 2.0\"#;",
        "let c = 'f'; let d = b'.';",
        "fn f<'a>(x: &'a u8) {}",
        "for i in 0..10 {}",
        "let r = 1..=2;",
        "let x = t.0.1;",
        "let x = 1.max(2);",
        "let x = 0x1e5f + 0b101 + 0o17;",
        "let x = 1u64 + 2_usize + 1e;",
        "let f64x = 1; let xf32 = 2; let my_f64 = 3;",
    ] {
        assert!(toks(ok).is_empty(), "{ok}: {:?}", toks(ok));
    }
}
