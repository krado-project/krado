//! JIT policy, the JIT self-test helper and seed-length checks.
//!
//! Process-wide switches (`KRADO_RANDOMX_JIT`, `force_jit_off`) are
//! tested in child processes: the test binary re-runs itself with one
//! `#[ignore]`d child test selected.

#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use kd_pow::{Cache, Error, JIT_ENV, JitPolicy, MAX_SEED_LEN, SelfTest, Vm};

const SEED: [u8; 32] = [7u8; 32];
const INPUT: &[u8] = b"krado jit policy";

/// Marker telling a child test that it was started by its parent test.
const CHILD_ENV: &str = "KD_POW_JIT_TEST_CHILD";

/// Runs the ignored test `name` of this binary in a child process with
/// `env` set; returns whether it passed.
fn run_child(name: &str, env: &[(&str, &str)]) -> bool {
    let exe = std::env::current_exe().expect("test binary path");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", name, "--ignored", "--test-threads=1"])
        .env(CHILD_ENV, name)
        .env_remove(JIT_ENV);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run child test");
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The child must actually have run the test (not filtered it out).
    out.status.success() && stdout.contains("1 passed")
}

fn is_child(name: &str) -> bool {
    std::env::var(CHILD_ENV).is_ok_and(|v| v == name)
}

fn light(policy: JitPolicy) -> Vm {
    let cache = Arc::new(Cache::new_with(&SEED, policy).expect("cache"));
    Vm::light_with(cache, policy).expect("vm")
}

#[test]
fn jit_off_uses_the_interpreter_with_identical_hashes() {
    let off = light(JitPolicy::Off);
    assert!(!off.uses_jit());
    let auto = light(JitPolicy::Auto);
    assert_eq!(off.hash(INPUT), auto.hash(INPUT));

    let cache = Cache::new_with(&SEED, JitPolicy::Off).unwrap();
    assert!(!cache.uses_jit());
    // A JIT-less VM may also read a JIT cache, and vice versa.
    let vm = Vm::light_with(Arc::new(Cache::new(&SEED).unwrap()), JitPolicy::Off).unwrap();
    assert!(!vm.uses_jit());
    assert_eq!(vm.hash(INPUT), auto.hash(INPUT));
    let vm = Vm::light_with(Arc::new(cache), JitPolicy::Auto).unwrap();
    assert_eq!(vm.hash(INPUT), auto.hash(INPUT));
}

#[test]
fn self_test_passes_in_process_and_via_helper() {
    let r = kd_pow::jit_self_test().unwrap();
    assert!(matches!(r, SelfTest::JitOk | SelfTest::NoJit));
    let helper = Path::new(env!("CARGO_BIN_EXE_rx-selftest"));
    let status = Command::new(helper).status().unwrap();
    assert!(status.success());
    assert_eq!(kd_pow::probe_jit(helper), JitPolicy::Auto);
    // The helper ignores the environment override: it tests the JIT itself.
    let status = Command::new(helper).env(JIT_ENV, "off").status().unwrap();
    assert!(status.success());
}

#[test]
fn probe_reports_off_when_the_helper_fails() {
    assert_eq!(
        kd_pow::probe_jit(Path::new("/nonexistent/rx-selftest")),
        JitPolicy::Off
    );
    #[cfg(unix)]
    {
        // Exits 1, like a wrong hash.
        assert_eq!(kd_pow::probe_jit(Path::new("false")), JitPolicy::Off);
        // Killed by a signal, like a JIT crash on a W^X host.
        let dir = std::env::temp_dir().join(format!("kd-pow-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("crash.sh");
        std::fs::write(&script, "#!/bin/sh\nkill -SEGV $$\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(kd_pow::probe_jit(&script), JitPolicy::Off);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn seeds_longer_than_64_bytes_are_rejected() {
    assert_eq!(MAX_SEED_LEN, 64);
    let long = [1u8; MAX_SEED_LEN + 1];
    assert_eq!(Cache::new(&long).unwrap_err(), Error::SeedTooLong);
    assert_eq!(
        Cache::new_with(&[0u8; 1000], JitPolicy::Off).unwrap_err(),
        Error::SeedTooLong
    );
    let max = [1u8; MAX_SEED_LEN];
    let vm = Vm::light_with(Arc::new(Cache::new(&max).unwrap()), JitPolicy::Off).unwrap();
    // Keys of 61–64 bytes differ in the bytes SuperscalarHash ignores, but
    // Argon2 still separates them.
    let mut other = max;
    other[63] ^= 1;
    let vm2 = Vm::light_with(Arc::new(Cache::new(&other).unwrap()), JitPolicy::Off).unwrap();
    assert_ne!(vm.hash(INPUT), vm2.hash(INPUT));
}

#[test]
fn env_override_disables_jit() {
    assert!(run_child("env_override_child", &[(JIT_ENV, "off")]));
    assert!(run_child("env_override_child", &[(JIT_ENV, "OFF")]));
}

#[test]
#[ignore = "child process of env_override_disables_jit"]
fn env_override_child() {
    if !is_child("env_override_child") {
        return;
    }
    assert_eq!(JitPolicy::Auto.effective(), JitPolicy::Off);
    let cache = Arc::new(Cache::new(&SEED).unwrap());
    assert!(!cache.uses_jit());
    assert!(!Vm::light(cache).unwrap().uses_jit());
}

#[test]
fn force_jit_off_disables_auto() {
    assert!(run_child("force_off_child", &[]));
}

#[test]
#[ignore = "child process of force_jit_off_disables_auto"]
fn force_off_child() {
    if !is_child("force_off_child") {
        return;
    }
    let before = light(JitPolicy::Auto);
    kd_pow::force_jit_off();
    assert_eq!(JitPolicy::Auto.effective(), JitPolicy::Off);
    let after = light(JitPolicy::Auto);
    assert!(!after.uses_jit());
    assert_eq!(before.hash(INPUT), after.hash(INPUT));
}
