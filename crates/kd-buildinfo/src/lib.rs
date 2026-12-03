//! Build-script helper of the shipped krado programs (a build-dependency only).
//!
//! The `build.rs` of each package with a shipped executable (`kradod`, `kd-wallet-cli`,
//! `kd-wallet-rpc`, `kd-stratum`, `krado-aggregator`, `krado-p2pool`, `krado-lite`) calls
//! [`program`] with a short description of the program, which
//!
//! * sets the environment variable `KRADO_VERSION` for the package's code to
//!   `<package version> (<commit>)`, e.g. `0.1.0 (3f2a9c41d0)`: the programs print it after
//!   their name for `--version` (as `monerod --version` prints its version and commit). The
//!   commit is `KRADO_GIT_COMMIT` from the build environment if set (`scripts/release.sh` sets
//!   it, marked `-dirty` for a dirty tree), else the abbreviated commit of the git checkout the
//!   package is built from (10 hex digits), else `unknown` (no `git`, no `.git`: e.g. a source
//!   tarball);
//! * for a Windows target, compiles a resource script with the krado icon
//!   (`assets/logo/krado.ico`) and a version resource with `windres` (llvm-mingw's
//!   `x86_64-w64-mingw32-windres`, or the program named by `KRADO_WINDRES`) and links the
//!   object into the package's executables, so that Explorer and the taskbar show the krado
//!   mark and the file's properties show the version.

use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The commit shown when it cannot be determined.
pub const UNKNOWN_COMMIT: &str = "unknown";

/// Everything a program's `build.rs` needs: the version string and, for Windows targets, the
/// icon and version resource with `description` (Windows shows it, e.g. in the Task Manager).
/// Panics (failing the build, as build scripts do) only when a Windows resource cannot be
/// built.
pub fn program(description: &str) {
    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    let commit = commit();
    println!(
        "cargo:rustc-env=KRADO_VERSION={}",
        version_string(&version, &commit)
    );
    match (
        env::var("CARGO_CFG_TARGET_OS").as_deref(),
        env::var("CARGO_CFG_TARGET_ENV").as_deref(),
    ) {
        (Ok("windows"), Ok("msvc")) => {
            println!("cargo:warning=no icon resource for MSVC targets (llvm-mingw builds only)");
        }
        (Ok("windows"), _) => windows_resource(&version, &commit, description),
        _ => {}
    }
}

/// `<version> (<commit>)`.
pub fn version_string(version: &str, commit: &str) -> String {
    format!("{version} ({commit})")
}

/// Whether `s` may stand for a commit in the version string: 1 to 64 ASCII letters, digits,
/// `-` or `.` (a hash, possibly with a `-dirty` mark).
pub fn valid_commit(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// The commit for the version string (see the crate documentation), with the
/// `rerun-if-changed` lines that make Cargo run the build script again after a commit or a
/// checkout.
fn commit() -> String {
    println!("cargo:rerun-if-env-changed=KRADO_GIT_COMMIT");
    if let Ok(c) = env::var("KRADO_GIT_COMMIT") {
        if valid_commit(&c) {
            return c;
        }
        println!("cargo:warning=KRADO_GIT_COMMIT {c:?} ignored (letters, digits, '-', '.')");
    }
    let Some(dir) = env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from) else {
        return UNKNOWN_COMMIT.into();
    };
    let Some(c) = git(&dir, ["rev-parse", "--short=10", "HEAD"])
        .filter(|c| c.len() >= 7 && c.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return UNKNOWN_COMMIT.into();
    };
    // HEAD moves on a checkout; the branch's ref (loose under refs/heads, or packed) on a
    // commit. Only existing paths: Cargo reruns a script on every build for a missing one.
    if let Some(paths) = git(
        &dir,
        [
            "rev-parse",
            "--git-path",
            "HEAD",
            "--git-path",
            "refs/heads",
            "--git-path",
            "packed-refs",
        ],
    ) {
        for p in paths.lines() {
            let p = dir.join(p);
            if p.exists() {
                println!("cargo:rerun-if-changed={}", p.display());
            }
        }
    }
    c
}

/// Runs `git` in `dir`; its trimmed standard output if it succeeds.
fn git<I, S>(dir: &Path, args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// The icon of every krado executable (16 to 256 px, `assets/logo/README.md`).
fn icon_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/logo/krado.ico")
}

/// The numeric `major,minor,patch,0` of a `VERSIONINFO` (pre-release suffixes dropped,
/// components above 65535 clamped).
pub fn version_numbers(version: &str) -> [u16; 4] {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let mut n = [0u16; 4];
    for (slot, part) in n.iter_mut().zip(core.split('.').take(3)) {
        *slot = part
            .parse::<u64>()
            .map_or(0, |v| u16::try_from(v).unwrap_or(u16::MAX));
    }
    n
}

/// A string for a resource script: quotes doubled, as `rc` and `windres` read them.
fn rc_string(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// The resource script: icon 1 (Explorer shows the first icon group) and the version
/// resource. `icon` must not contain a double quote.
pub fn resource_script(icon: &str, version: &str, commit: &str, description: &str) -> String {
    let [a, b, c, d] = version_numbers(version);
    let full = version_string(version, commit);
    let description = if description.is_empty() {
        "krado"
    } else {
        description
    };
    let mut s = String::new();
    s.push_str("#pragma code_page(65001)\n");
    s.push_str(&format!("1 ICON {}\n", rc_string(icon)));
    s.push_str("1 VERSIONINFO\n");
    s.push_str(&format!("FILEVERSION {a},{b},{c},{d}\n"));
    s.push_str(&format!("PRODUCTVERSION {a},{b},{c},{d}\n"));
    // VOS_NT_WINDOWS32, VFT_APP.
    s.push_str("FILEOS 0x40004\nFILETYPE 0x1\nBEGIN\n");
    s.push_str("  BLOCK \"StringFileInfo\"\n  BEGIN\n    BLOCK \"040904B0\"\n    BEGIN\n");
    for (k, v) in [
        ("FileDescription", description),
        ("FileVersion", &full),
        (
            "LegalCopyright",
            "Copyright (c) The krado developers; BSD-3-Clause",
        ),
        ("ProductName", "krado"),
        ("ProductVersion", &full),
    ] {
        s.push_str(&format!("      VALUE {}, {}\n", rc_string(k), rc_string(v)));
    }
    s.push_str("    END\n  END\n");
    s.push_str("  BLOCK \"VarFileInfo\"\n  BEGIN\n    VALUE \"Translation\", 0x409, 1200\n  END\n");
    s.push_str("END\n");
    s
}

/// The `windres` to use for the target: `KRADO_WINDRES`, else the llvm-mingw / mingw-w64 one
/// of the target's architecture, else `llvm-windres`, else `windres`.
fn find_windres() -> Option<PathBuf> {
    println!("cargo:rerun-if-env-changed=KRADO_WINDRES");
    if let Some(w) = env::var_os("KRADO_WINDRES") {
        return Some(PathBuf::from(w));
    }
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let prefixed = match arch.as_str() {
        "x86_64" => Some("x86_64-w64-mingw32-windres"),
        "aarch64" => Some("aarch64-w64-mingw32-windres"),
        "x86" => Some("i686-w64-mingw32-windres"),
        _ => None,
    };
    let path = env::var_os("PATH")?;
    prefixed
        .into_iter()
        .chain(["llvm-windres", "windres"])
        .find_map(|name| {
            env::split_paths(&path)
                .map(|d| d.join(name))
                .find(|p| p.is_file())
        })
}

/// Compiles the resource script with `windres` and links the object into the executables.
fn windows_resource(version: &str, commit: &str, description: &str) {
    let icon = icon_path();
    println!("cargo:rerun-if-changed={}", icon.display());
    let icon_str = icon
        .to_str()
        .filter(|s| !s.contains('"'))
        .unwrap_or_else(|| {
            panic!(
                "kd-buildinfo: the icon path {} cannot go into a resource script",
                icon.display()
            )
        });
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap_or_else(|| panic!("OUT_DIR not set")));
    let rc = out.join("krado.rc");
    let obj = out.join("krado-resource.o");
    std::fs::write(&rc, resource_script(icon_str, version, commit, description))
        .unwrap_or_else(|e| panic!("kd-buildinfo: writing {}: {e}", rc.display()));
    let windres = find_windres().unwrap_or_else(|| {
        panic!(
            "kd-buildinfo: no windres for the Windows icon resource: put llvm-mingw's bin \
             directory in PATH (x86_64-w64-mingw32-windres) or set KRADO_WINDRES"
        )
    });
    let status = Command::new(&windres)
        .arg("--input-format=rc")
        .arg("--output-format=coff")
        .arg("-i")
        .arg(&rc)
        .arg("-o")
        .arg(&obj)
        .status()
        .unwrap_or_else(|e| panic!("kd-buildinfo: running {}: {e}", windres.display()));
    assert!(
        status.success(),
        "kd-buildinfo: {} failed on {} ({status})",
        windres.display(),
        rc.display()
    );
    println!("cargo:rustc-link-arg-bins={}", obj.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_string_has_the_commit_in_parentheses() {
        assert_eq!(version_string("0.1.0", "3f2a9c41d0"), "0.1.0 (3f2a9c41d0)");
        assert_eq!(version_string("0.1.0", UNKNOWN_COMMIT), "0.1.0 (unknown)");
    }

    #[test]
    fn commit_overrides_are_checked() {
        for ok in ["3f2a9c41d0", "3f2a9c41d0-dirty", "v0.1.0", "a"] {
            assert!(valid_commit(ok), "{ok}");
        }
        let long = "a".repeat(65);
        for bad in ["", "a b", "a)\n", "ä", &long[..]] {
            assert!(!valid_commit(bad), "{bad:?}");
        }
    }

    #[test]
    fn version_numbers_of_semver() {
        assert_eq!(version_numbers("0.1.0"), [0, 1, 0, 0]);
        assert_eq!(version_numbers("1.22.333-rc.1+b"), [1, 22, 333, 0]);
        assert_eq!(version_numbers("70000.x"), [u16::MAX, 0, 0, 0]);
        assert_eq!(version_numbers(""), [0, 0, 0, 0]);
    }

    #[test]
    fn resource_script_names_icon_and_version() {
        let s = resource_script("/k/assets/logo/krado.ico", "0.1.0", "abc", "krado \"node\"");
        assert!(s.contains("1 ICON \"/k/assets/logo/krado.ico\"\n"));
        assert!(s.contains("FILEVERSION 0,1,0,0\n"));
        assert!(s.contains("VALUE \"FileVersion\", \"0.1.0 (abc)\"\n"));
        assert!(s.contains("VALUE \"FileDescription\", \"krado \"\"node\"\"\"\n"));
        assert!(
            resource_script("i", "0.1.0", "abc", "").contains("\"FileDescription\", \"krado\"")
        );
    }

    /// The icon exists and is an ICO file with the six sizes of `assets/logo/README.md`.
    #[test]
    fn icon_has_the_six_sizes() {
        let b = std::fs::read(icon_path()).expect("assets/logo/krado.ico");
        assert_eq!(&b[..4], &[0, 0, 1, 0], "ICO header");
        let n = usize::from(u16::from_le_bytes([b[4], b[5]]));
        assert_eq!(n, 6);
        let mut sizes: Vec<u16> = (0..n)
            .map(|i| match b[6 + 16 * i] {
                0 => 256,
                w => u16::from(w),
            })
            .collect();
        sizes.sort_unstable();
        assert_eq!(sizes, [16, 32, 48, 64, 128, 256]);
    }
}
