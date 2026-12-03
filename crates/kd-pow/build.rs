//! Builds the vendored RandomX library (`randomx/`) with CMake and links it
//! statically.
//!
//! * The library is always built in `Release` mode with `ARCH=default`
//!   (portable binary: hardware AES and the AVX2/SSSE3 Argon2 variants are
//!   compiled in and selected at run time, no `-march=native`).
//! * Upstream's CMakeLists adds the JIT compiler on x86-64, aarch64 and riscv64;
//!   it is selected at run time through `randomx_get_flags()`.
//! * The library contains RandomX v1 and v2; `src/rx.rs` selects v2 for every VM
//!   (`RANDOMX_FLAG_V2`, checked to exist in the vendored `randomx.h`).
//! * Windows (llvm-mingw, `*-windows-gnullvm`): the same CMake build with the GNU-style
//!   assembler sources; libc++ is linked statically (no `libc++.dll` to ship) and `advapi32`
//!   for the large-page privilege code in `virtual_memory.c` (unused: no large pages).
//! * Linux musl (`*-linux-musl`, the static release binaries, D188): libstdc++ is linked
//!   statically from the musl cross toolchain, so that the executables need no shared library
//!   at all (on aarch64 also the toolchain's libgcc, for `__clear_cache`).
//!   `KRADO_STATIC_LIBSTDCXX=1` does the same for a glibc target (the release build of
//!   krado-lite, which stays dynamic towards glibc and the system's graphics libraries).
//! * With the test-only feature `upstream-salt`, the sources are copied into
//!   `OUT_DIR` and the project salt in `configuration.h` is replaced by the
//!   upstream salt before building.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const PROJECT_SALT_LINE: &str = r#"#define RANDOMX_ARGON_SALT         "kradoRX\x01""#;
const UPSTREAM_SALT_LINE: &str = r#"#define RANDOMX_ARGON_SALT         "RandomX\x03""#;
const V2_FLAG_LINE: &str = "RANDOMX_FLAG_V2 = 128,";

fn main() {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let vendored = manifest_dir.join("randomx");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=randomx");

    let config = vendored.join("src").join("configuration.h");
    let config_text = fs::read_to_string(&config).expect("read randomx/src/configuration.h");
    assert_eq!(
        config_text.matches(PROJECT_SALT_LINE).count(),
        1,
        "vendored configuration.h must contain the project salt exactly once (see randomx-config.patch)"
    );
    // krado runs RandomX v2 (spec 05 §5.5, D133): the vendored API must have the flag with the
    // value declared in src/ffi.rs.
    let api = fs::read_to_string(vendored.join("src").join("randomx.h"))
        .expect("read randomx/src/randomx.h");
    assert!(
        api.contains(V2_FLAG_LINE),
        "vendored randomx.h must define RANDOMX_FLAG_V2 = 128 (RandomX v2, see randomx/VERSION)"
    );

    let source = if env::var_os("CARGO_FEATURE_UPSTREAM_SALT").is_some() {
        let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
        let copy = out_dir.join("randomx-upstream-salt");
        if copy.exists() {
            fs::remove_dir_all(&copy).expect("remove old upstream-salt copy");
        }
        copy_dir(&vendored, &copy).expect("copy RandomX sources");
        let upstream = config_text.replacen(PROJECT_SALT_LINE, UPSTREAM_SALT_LINE, 1);
        fs::write(copy.join("src").join("configuration.h"), upstream)
            .expect("write upstream configuration.h");
        copy
    } else {
        vendored
    };

    let dst = cmake::Config::new(&source)
        .profile("Release")
        .define("ARCH", "default")
        .build_target("randomx")
        .build();

    let build_dir = dst.join("build");
    println!("cargo:rustc-link-search=native={}", build_dir.display());
    // Multi-config generators (MSVC, Xcode) put the archive in a subdirectory.
    println!(
        "cargo:rustc-link-search=native={}",
        build_dir.join("Release").display()
    );
    println!("cargo:rustc-link-lib=static=randomx");

    println!("cargo:rerun-if-env-changed=KRADO_STATIC_LIBSTDCXX");
    if let Some((kind, stdlib)) = cxx_stdlib() {
        println!("cargo:rustc-link-lib={kind}={stdlib}");
    }
    // Static musl executables are linked without the C compiler's default libraries, and Rust's
    // compiler_builtins has no `__clear_cache` for aarch64, which the RandomX ARM64 JIT calls to
    // flush the instruction cache: take it from the musl toolchain's libgcc.
    if env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|e| e == "musl")
        && env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a| a == "aarch64")
    {
        println!("cargo:rustc-link-lib=static:-bundle=gcc");
    }
    // Windows: `virtual_memory.c` acquires the large-page privilege through the token API.
    if env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows") {
        println!("cargo:rustc-link-lib=dylib=advapi32");
    }
}

/// The C++ standard library to link against for the target, if any, with its link kind.
///
/// llvm-mingw (`*-windows-gnullvm`) links libc++ statically, so that the executables need no
/// `libc++.dll` next to them (`-bundle`: passed to the final link instead of being copied into
/// this crate's rlib); musl targets (and glibc targets with `KRADO_STATIC_LIBSTDCXX=1`) link
/// libstdc++ statically; everywhere else the system's shared C++ library.
fn cxx_stdlib() -> Option<(&'static str, &'static str)> {
    let target = env::var("TARGET").unwrap_or_default();
    let static_stdcxx = env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|e| e == "musl")
        || env::var_os("KRADO_STATIC_LIBSTDCXX").is_some_and(|v| v == "1");
    if target.contains("msvc") {
        None
    } else if target.contains("gnullvm") {
        Some(("static:-bundle", "c++"))
    } else if static_stdcxx && target.contains("linux") {
        Some(("static:-bundle", "stdc++"))
    } else if target.contains("apple")
        || target.contains("freebsd")
        || target.contains("openbsd")
        || target.contains("android")
    {
        Some(("dylib", "c++"))
    } else {
        Some(("dylib", "stdc++"))
    }
}

fn copy_dir(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}
