//! Safe wrapper around the vendored RandomX library.
//!
//! # Algorithm and proof-of-work value
//!
//! Every VM runs **RandomX v2** (`RANDOMX_FLAG_V2`; spec 05 §5.5, D133);
//! there is no v1 code path. [`Vm::hash`] returns the RandomX v2 hash `H`,
//! [`Vm::pow`] the proof-of-work value of the chain, the v2 commitment
//! `Blake2b-256(input ‖ H)` ([`commitment`]), which is compared with the
//! target.
//!
//! # Thread safety
//!
//! * [`Cache`] and [`Dataset`] are `Send + Sync`: after construction they are
//!   only ever read by RandomX, so one instance (behind an [`Arc`]) can back any
//!   number of VMs on any number of threads.
//! * [`Vm`] is `Send` but **not** `Sync`: a VM owns a mutable scratchpad and
//!   register file, so use one VM per thread. It keeps its cache or dataset
//!   alive through an [`Arc`].
//!
//! # Modes
//!
//! * Light mode ([`Vm::light`], ~256 MiB shared cache): for verification.
//! * Fast mode ([`Vm::fast`], ~2 GiB shared dataset): for mining; roughly an
//!   order of magnitude faster per hash. Both modes produce identical hashes.
//!
//! The JIT compiler and hardware AES are used whenever the CPU and platform
//! support them (`randomx_get_flags`); otherwise RandomX falls back to the
//! interpreter / software AES, with identical results.
//!
//! # JIT on W^X hosts
//!
//! On hosts that forbid switching pages between writable and executable
//! (systemd `MemoryDenyWriteExecute=yes`, SELinux `execmem` denials, PaX
//! MPROTECT) the JIT cannot work. Since upstream #359 RandomX reports a
//! refused `mprotect` as a C++ exception, so cache and VM creation fail and
//! fall back to the interpreter (below); a refusal later, while a
//! secure-mode VM hashes, aborts the process (see "C++ exceptions"). Older
//! releases ignored the error and crashed with `SIGSEGV`. The probe stays as
//! a defence against hosts where the JIT misbehaves in other ways:
//!
//! * [`JitPolicy::Off`] (accepted by [`Cache::new_with`], [`Vm::light_with`]
//!   and [`Vm::fast_with`]) never uses the JIT;
//! * the environment variable [`JIT_ENV`]` = off` (read once per process)
//!   and [`force_jit_off`] turn [`JitPolicy::Auto`] into `Off` process-wide;
//! * [`jit_self_test`] hashes a known vector with the JIT. A broken JIT
//!   may crash instead of failing, so it must run **in a child process**.
//!   [`selftest_cli`] wraps it as a command-line self-test (exit status 0
//!   if it passes); a daemon embeds it by calling
//!   [`run_selftest_if_requested`] first thing in `main`, so that
//!   `<daemon> --rx-selftest` ([`SELFTEST_ARG`]) runs only the self-test.
//!   At startup the daemon then calls [`probe_jit_self`], which runs its own
//!   executable that way in a child process, and, if it returns `Off`,
//!   calls [`force_jit_off`] before it creates any cache or VM. The
//!   stand-alone `rx-selftest` binary (`src/bin/rx-selftest.rs`) runs the
//!   same self-test; [`probe_jit`] probes with any such helper.
//!
//! # C++ exceptions
//!
//! Of the RandomX functions used here only `randomx_init_cache`
//! (`std::bad_alloc` for a few small buffers) and `randomx_calculate_hash`
//! (`std::runtime_error` if a secure-mode JIT VM cannot change its page
//! protection) can throw; the others catch internally or do not allocate.
//! Both are declared `extern "C-unwind"` (an exception through an
//! `extern "C"` declaration would be undefined behaviour) and guarded so
//! that an exception aborts the process at the boundary: Rust cannot catch
//! foreign exceptions (`catch_unwind` would abort as well), and aborting on
//! allocation failure matches Rust's own behaviour.

use std::ffi::{OsStr, c_ulong, c_void};
use std::fmt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;

use crate::ffi;

/// Size of a RandomX hash in bytes.
pub const HASH_SIZE: usize = ffi::RANDOMX_HASH_SIZE;

/// Longest accepted seed (cache key) in bytes. Seeds are 32-byte block ids.
/// (RandomX feeds at most 60 key bytes into its SuperscalarHash generator, so
/// longer keys would be distinguished by Argon2 alone.)
pub const MAX_SEED_LEN: usize = 64;

/// Environment variable that disables the JIT process-wide when set to `off`
/// (also `0`, `false`, `no`; ASCII case-insensitive). Read once, on the first
/// use of a [`JitPolicy::Auto`] constructor.
pub const JIT_ENV: &str = "KRADO_RANDOMX_JIT";

/// Errors from RandomX allocation and initialisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The seed is longer than [`MAX_SEED_LEN`] bytes.
    #[error("RandomX seed longer than {MAX_SEED_LEN} bytes")]
    SeedTooLong,
    /// Allocating the ~256 MiB cache failed.
    #[error("failed to allocate the RandomX cache")]
    AllocCache,
    /// Allocating the ~2 GiB dataset failed.
    #[error("failed to allocate the RandomX dataset")]
    AllocDataset,
    /// Creating a virtual machine failed (memory or JIT allocation).
    #[error("failed to create a RandomX virtual machine")]
    CreateVm,
    /// Spawning a dataset initialisation thread failed.
    #[error("failed to spawn a RandomX dataset initialisation thread: {0:?}")]
    ThreadSpawn(std::io::ErrorKind),
    /// [`jit_self_test`] computed a wrong hash.
    #[error("RandomX self-test produced a wrong hash")]
    SelfTestMismatch,
}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, Error>;

/// Flags recommended for this machine, without `SECURE`/`FULL_MEM`
/// (added per VM where needed).
fn base_flags() -> ffi::randomx_flags {
    ffi::randomx_get_flags()
}

/// Whether RandomX may use its JIT compiler.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum JitPolicy {
    /// Use the JIT if the platform supports it, unless it was disabled
    /// process-wide ([`JIT_ENV`], [`force_jit_off`]).
    #[default]
    Auto,
    /// Never use the JIT (interpreter only: identical hashes, several times
    /// slower).
    Off,
}

static JIT_FORCED_OFF: AtomicBool = AtomicBool::new(false);

/// Parses a value of [`JIT_ENV`]: `Some(Off)` for `off`/`0`/`false`/`no`,
/// `Some(Auto)` for `auto`/`on`/`1`/`true`/`yes`, `None` for anything else
/// (ignored).
fn parse_jit_env(value: Option<&OsStr>) -> Option<JitPolicy> {
    let v = value?.to_str()?.trim().to_ascii_lowercase();
    match v.as_str() {
        "off" | "0" | "false" | "no" => Some(JitPolicy::Off),
        "auto" | "on" | "1" | "true" | "yes" => Some(JitPolicy::Auto),
        _ => None,
    }
}

/// `true` if [`JIT_ENV`] disables the JIT (read on first use).
fn jit_disabled_by_env() -> bool {
    static OFF: OnceLock<bool> = OnceLock::new();
    *OFF.get_or_init(|| parse_jit_env(std::env::var_os(JIT_ENV).as_deref()) == Some(JitPolicy::Off))
}

/// Disables the JIT for every cache and VM created afterwards in this
/// process, including those requested with [`JitPolicy::Auto`]. Existing
/// ones are not affected. Irreversible.
pub fn force_jit_off() {
    JIT_FORCED_OFF.store(true, Ordering::SeqCst);
}

impl JitPolicy {
    /// The policy actually applied: `Off` if `self` is `Off` or the JIT was
    /// disabled process-wide ([`JIT_ENV`], [`force_jit_off`]).
    pub fn effective(self) -> Self {
        if self == Self::Off || JIT_FORCED_OFF.load(Ordering::SeqCst) || jit_disabled_by_env() {
            Self::Off
        } else {
            Self::Auto
        }
    }

    /// RandomX flags for this policy.
    fn flags(self) -> ffi::randomx_flags {
        match self.effective() {
            Self::Auto => base_flags(),
            Self::Off => without_jit(base_flags()),
        }
    }
}

fn without_jit(flags: ffi::randomx_flags) -> ffi::randomx_flags {
    flags & !(ffi::RANDOMX_FLAG_JIT | ffi::RANDOMX_FLAG_SECURE)
}

/// The RandomX v2 commitment `Blake2b-256(input ‖ hash)`
/// (`randomx_calculate_commitment`): the proof-of-work value of a header
/// blob `input` whose RandomX v2 hash is `hash` (spec 05 §5.5). [`Vm::pow`]
/// computes both steps.
pub fn commitment(input: &[u8], hash: &[u8; HASH_SIZE]) -> [u8; HASH_SIZE] {
    let mut out = [0u8; HASH_SIZE];
    // SAFETY: `input` is readable for `input.len()` bytes (a non-null,
    // possibly dangling pointer for an empty slice, which Blake2b does not
    // read), `hash` for HASH_SIZE bytes and `out` writable for HASH_SIZE
    // bytes; the function only hashes them, keeps no pointer, does not
    // allocate and cannot throw.
    unsafe {
        ffi::randomx_calculate_commitment(
            input.as_ptr().cast::<c_void>(),
            input.len(),
            hash.as_ptr().cast::<c_void>(),
            out.as_mut_ptr().cast::<c_void>(),
        );
    }
    out
}

/// Outcome of a successful [`jit_self_test`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelfTest {
    /// The JIT was used and produced the correct hash.
    JitOk,
    /// The platform has no RandomX JIT; the interpreter produced the
    /// correct hash.
    NoJit,
}

/// Seed, input, expected light-mode RandomX v2 hash and expected commitment
/// (proof-of-work value) of the self-test vector: the first vector of
/// `tests/vectors.json`, or upstream test 1a (v2) and the upstream
/// commitment test with the test-only `upstream-salt` feature.
#[cfg(not(feature = "upstream-salt"))]
const KAT: (&[u8], &[u8], &str, &str) = (
    &[0u8; 32],
    b"",
    "df46ac7fe62530a1976d44426d1c083db3d81bf475f4a7d4ce9b4fd7d8b5f35c",
    "cd18dce2c45d6548b87f42f4345d43d262dc642ef2480b0c9a44706a4c85cbaf",
);
#[cfg(feature = "upstream-salt")]
const KAT: (&[u8], &[u8], &str, &str) = (
    b"test key 000",
    b"This is a test",
    "22ec6b861b3eb23686b2efbad69513c967ecfce80983df66c9c5b4fbfb4cdb6f",
    "133be717399046b03ae82ce8ddd9d1ee4d3ea7fca03a50dec09b6848cbb98e18",
);

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Known-answer test of the JIT: builds a light-mode cache and VM with the
/// platform's default flags (JIT where available), **ignoring** [`JIT_ENV`]
/// and [`force_jit_off`], and hashes one known vector. Takes about a second
/// and ~256 MiB. Checks both the RandomX v2 hash and the commitment.
///
/// A broken JIT may **crash the process** instead of returning (older
/// RandomX releases did so with `SIGSEGV` on hosts that forbid W^X
/// transitions), so call it only in a child process, e.g. via
/// [`probe_jit_self`] or [`probe_jit`].
pub fn jit_self_test() -> Result<SelfTest> {
    let (seed, input, expected_hash, expected_pow) = KAT;
    let cache = Arc::new(Cache::with_flags(seed, base_flags())?);
    let vm = Vm::light_flags(cache, base_flags())?;
    let hash = vm.hash(input);
    if to_hex(&hash) != expected_hash || to_hex(&commitment(input, &hash)) != expected_pow {
        return Err(Error::SelfTestMismatch);
    }
    Ok(if vm.uses_jit() {
        SelfTest::JitOk
    } else {
        SelfTest::NoJit
    })
}

/// Command-line self-test of the RandomX JIT, shared by the `rx-selftest`
/// binary and `<daemon> --rx-selftest` ([`run_selftest_if_requested`]):
/// runs [`jit_self_test`] in this process, prints the result (stdout on
/// success, stderr on failure) and returns the exit status, 0 if the JIT is
/// correct (or the platform has no usable JIT and the interpreter is
/// correct), 1 if a hash is wrong. A broken JIT may kill the process
/// instead. [`JIT_ENV`] is ignored: the point is to test the JIT itself.
pub fn selftest_cli() -> i32 {
    match jit_self_test() {
        Ok(SelfTest::JitOk) => {
            println!("rx-selftest: RandomX JIT ok");
            0
        }
        Ok(SelfTest::NoJit) => {
            println!("rx-selftest: no RandomX JIT on this platform (interpreter ok)");
            0
        }
        Err(e) => {
            eprintln!("rx-selftest: {e}");
            1
        }
    }
}

/// The single command-line argument that makes a daemon run only the JIT
/// self-test ([`run_selftest_if_requested`]); [`probe_jit_self`] passes it.
pub const SELFTEST_ARG: &str = "--rx-selftest";

/// If the process's only argument is [`SELFTEST_ARG`], runs
/// [`selftest_cli`] and exits with its status; otherwise returns. Call it
/// as the very first statement of `main` (before argument parsing and
/// logging) in every executable that uses [`probe_jit_self`].
pub fn run_selftest_if_requested() {
    if is_selftest_request(std::env::args_os().skip(1)) {
        std::process::exit(selftest_cli());
    }
}

/// `true` iff `args` (without the program name) is exactly [`SELFTEST_ARG`].
fn is_selftest_request(mut args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    matches!((args.next(), args.next()), (Some(a), None) if a == SELFTEST_ARG)
}

/// How long [`probe_jit`] and [`probe_jit_self`] wait for the self-test
/// before giving up.
pub const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Runs the `rx-selftest` helper binary at `helper` (stdio discarded) and
/// returns the JIT policy to use: [`JitPolicy::Auto`] if it exited
/// successfully, [`JitPolicy::Off`] if it failed, crashed, could not be
/// started or did not finish within [`PROBE_TIMEOUT`] (it is then killed).
/// Apply an `Off` result with [`force_jit_off`].
pub fn probe_jit(helper: &Path) -> JitPolicy {
    probe_jit_with_timeout(helper, PROBE_TIMEOUT)
}

/// [`probe_jit`] with an explicit timeout.
pub fn probe_jit_with_timeout(helper: &Path, timeout: std::time::Duration) -> JitPolicy {
    probe_command(Command::new(helper), timeout)
}

/// Runs the current executable with the single argument [`SELFTEST_ARG`]
/// (stdio discarded) and returns the JIT policy to use, like [`probe_jit`]:
/// `Auto` if it exited successfully within [`PROBE_TIMEOUT`], `Off` if it
/// failed, crashed, timed out (it is then killed) or the executable's path
/// is unknown. The executable must call [`run_selftest_if_requested`] at
/// the start of `main`. Apply an `Off` result with [`force_jit_off`].
pub fn probe_jit_self() -> JitPolicy {
    let Ok(exe) = std::env::current_exe() else {
        return JitPolicy::Off;
    };
    let mut cmd = Command::new(exe);
    cmd.arg(SELFTEST_ARG);
    probe_command(cmd, PROBE_TIMEOUT)
}

/// Runs `cmd` (stdio discarded) for at most `timeout`: `Auto` if it exits
/// successfully in time, `Off` otherwise (a command still running at the
/// deadline is killed).
fn probe_command(mut cmd: Command, timeout: std::time::Duration) -> JitPolicy {
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return JitPolicy::Off;
    };
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => return JitPolicy::Auto,
            Ok(Some(_)) | Err(_) => return JitPolicy::Off,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return JitPolicy::Off;
            }
            Ok(None) => thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
}

/// Aborts the process if dropped, i.e. if an FFI call it brackets unwinds
/// (a C++ exception). Disarmed with `mem::forget` after the call returns.
struct AbortOnUnwind;

impl Drop for AbortOnUnwind {
    fn drop(&mut self) {
        std::process::abort();
    }
}

/// An initialised RandomX cache (light-mode memory, ~256 MiB) for one seed.
pub struct Cache {
    ptr: NonNull<ffi::randomx_cache>,
    flags: ffi::randomx_flags,
}

// SAFETY: the cache is fully initialised in `Cache::new` and afterwards only
// read by RandomX (`randomx_create_vm` light mode and `randomx_init_dataset`,
// both documented by upstream as usable concurrently on one cache). No
// `&self` method mutates it, and freeing happens only in `Drop` with exclusive
// ownership.
unsafe impl Send for Cache {}
// SAFETY: see `Send` above: shared access is read-only.
unsafe impl Sync for Cache {}

impl Cache {
    /// [`Cache::new_with`] with [`JitPolicy::Auto`].
    pub fn new(seed: &[u8]) -> Result<Self> {
        Self::new_with(seed, JitPolicy::Auto)
    }

    /// Allocates a cache and initialises it with `seed` (at most
    /// [`MAX_SEED_LEN`] bytes): Argon2d with the project salt, then the
    /// SuperscalarHash programs. Takes ~0.3–1 s. With the JIT, the programs
    /// are also compiled for dataset initialisation ([`Dataset::new`] uses
    /// the JIT iff its cache does).
    ///
    /// Failure to allocate the cache memory is an error. An allocation
    /// failure *inside* RandomX's initialisation (C++ `std::bad_alloc` for a
    /// few small buffers) aborts the process, like one in Rust itself.
    pub fn new_with(seed: &[u8], jit: JitPolicy) -> Result<Self> {
        Self::with_flags(seed, jit.flags())
    }

    fn with_flags(seed: &[u8], flags: ffi::randomx_flags) -> Result<Self> {
        if seed.len() > MAX_SEED_LEN {
            return Err(Error::SeedTooLong);
        }
        let mut flags = flags;
        // SAFETY: `randomx_alloc_cache` has no preconditions; it returns NULL on
        // failure, which `NonNull::new` checks.
        let mut raw = unsafe { ffi::randomx_alloc_cache(flags) };
        if raw.is_null() && flags & ffi::RANDOMX_FLAG_JIT != 0 {
            // JIT memory may be refused; the interpreter path computes the
            // same hashes.
            flags = without_jit(flags);
            // SAFETY: as above.
            raw = unsafe { ffi::randomx_alloc_cache(flags) };
        }
        let ptr = NonNull::new(raw).ok_or(Error::AllocCache)?;
        // Owned from here on, so it is released on every early return.
        let cache = Self { ptr, flags };
        let guard = AbortOnUnwind;
        // SAFETY: `ptr` is a valid, exclusively owned cache; `seed` is a valid
        // readable buffer of `seed.len()` bytes (≤ MAX_SEED_LEN, checked
        // above), and RandomX does not retain the pointer after returning.
        // The function is declared "C-unwind", so a C++ exception unwinds in a
        // defined way and is turned into an abort by `guard` before it leaves
        // this frame.
        unsafe {
            ffi::randomx_init_cache(ptr.as_ptr(), seed.as_ptr().cast::<c_void>(), seed.len());
        }
        std::mem::forget(guard);
        Ok(cache)
    }

    /// Whether the cache was allocated with the JIT (SuperscalarHash compiled
    /// for dataset initialisation).
    pub fn uses_jit(&self) -> bool {
        self.flags & ffi::RANDOMX_FLAG_JIT != 0
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from `randomx_alloc_cache` and is released exactly
        // once. Every VM using it holds an `Arc<Cache>`, so none is alive here.
        unsafe { ffi::randomx_release_cache(self.ptr.as_ptr()) };
    }
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache")
            .field("jit", &self.uses_jit())
            .finish_non_exhaustive()
    }
}

/// An initialised RandomX dataset (fast-mode memory, ~2 GiB) for one seed.
pub struct Dataset {
    ptr: NonNull<ffi::randomx_dataset>,
}

// SAFETY: the dataset is fully initialised in `Dataset::new` and afterwards
// only read by fast-mode VMs. It does not reference the cache it was built
// from. Freeing happens only in `Drop` with exclusive ownership.
unsafe impl Send for Dataset {}
// SAFETY: see `Send` above: shared access is read-only.
unsafe impl Sync for Dataset {}

/// Raw dataset pointer handed to initialisation threads.
#[derive(Clone, Copy)]
struct DatasetPtr(*mut ffi::randomx_dataset);

// SAFETY: each initialisation thread writes a disjoint item range of the
// dataset (upstream's documented way to parallelise `randomx_init_dataset`),
// and the owning `Dataset::new` call outlives all threads (scoped threads).
unsafe impl Send for DatasetPtr {}

impl Dataset {
    /// Allocates a dataset and fills it from `cache` using `threads` threads
    /// (`0` is treated as `1`). Takes a few seconds with all cores, and tens of
    /// seconds single-threaded. Uses the JIT iff `cache` does
    /// ([`Cache::uses_jit`]).
    pub fn new(cache: &Cache, threads: usize) -> Result<Self> {
        let flags = base_flags();
        // SAFETY: `randomx_alloc_dataset` has no preconditions; NULL on failure.
        let raw = unsafe { ffi::randomx_alloc_dataset(flags) };
        let ptr = NonNull::new(raw).ok_or(Error::AllocDataset)?;
        // Owned from here on, so it is released on every early return.
        let dataset = Self { ptr };

        let total = ffi::randomx_dataset_item_count();
        let threads = c_ulong::try_from(threads.max(1))
            .unwrap_or(c_ulong::MAX)
            .min(total);
        let per_thread = total / threads;
        let remainder = total % threads;
        let target = DatasetPtr(dataset.ptr.as_ptr());

        let spawn_result = thread::scope(|scope| {
            let mut start: c_ulong = 0;
            for i in 0..threads {
                let count = per_thread + c_ulong::from(i < remainder);
                let begin = start;
                start += count;
                thread::Builder::new()
                    .name("randomx-dataset".into())
                    .spawn_scoped(scope, move || {
                        let target = target;
                        // SAFETY: `target.0` is a live dataset (owned by the
                        // enclosing call, which outlives this scoped thread);
                        // `cache` is an initialised cache borrowed for the same
                        // duration and only read; `[begin, begin + count)` lies
                        // within `0..total` and is disjoint from every other
                        // thread's range.
                        unsafe {
                            ffi::randomx_init_dataset(target.0, cache.ptr.as_ptr(), begin, count);
                        }
                    })
                    .map_err(|e| Error::ThreadSpawn(e.kind()))?;
            }
            Ok(())
        });
        spawn_result?;
        Ok(dataset)
    }
}

impl Drop for Dataset {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from `randomx_alloc_dataset` and is released
        // exactly once. Every VM using it holds an `Arc<Dataset>`, and all
        // initialisation threads were joined in `new`.
        unsafe { ffi::randomx_release_dataset(self.ptr.as_ptr()) };
    }
}

impl fmt::Debug for Dataset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dataset").finish_non_exhaustive()
    }
}

/// Keeps the memory a VM reads from alive for the VM's lifetime.
#[derive(Debug)]
enum Backing {
    Light(#[allow(dead_code)] Arc<Cache>),
    Fast(#[allow(dead_code)] Arc<Dataset>),
}

/// A RandomX virtual machine. `Send`, not `Sync`: use one VM per thread.
pub struct Vm {
    ptr: NonNull<ffi::randomx_vm>,
    flags: ffi::randomx_flags,
    backing: Backing,
}

// SAFETY: the VM's state is owned by this value and not tied to the creating
// thread (RandomX saves/restores the floating-point environment per hash). The
// `Arc` backing is `Send` because `Cache`/`Dataset` are `Send + Sync`. `Vm` is
// deliberately not `Sync` (`NonNull` is `!Sync`), because `hash(&self)` mutates
// the VM through the raw pointer.
unsafe impl Send for Vm {}

impl Vm {
    /// [`Vm::light_with`] with [`JitPolicy::Auto`].
    pub fn light(cache: Arc<Cache>) -> Result<Self> {
        Self::light_with(cache, JitPolicy::Auto)
    }

    /// Creates a light-mode VM (verification) reading from `cache`.
    pub fn light_with(cache: Arc<Cache>, jit: JitPolicy) -> Result<Self> {
        Self::light_flags(cache, jit.flags())
    }

    fn light_flags(cache: Arc<Cache>, flags: ffi::randomx_flags) -> Result<Self> {
        let cache_ptr = cache.ptr.as_ptr();
        Self::create(flags, Backing::Light(cache), |flags| {
            // SAFETY: `cache_ptr` is an initialised cache kept alive by the
            // `Arc` stored in the VM; light mode takes no dataset.
            unsafe { ffi::randomx_create_vm(flags, cache_ptr, ptr::null_mut()) }
        })
    }

    /// [`Vm::fast_with`] with [`JitPolicy::Auto`].
    pub fn fast(dataset: Arc<Dataset>) -> Result<Self> {
        Self::fast_with(dataset, JitPolicy::Auto)
    }

    /// Creates a fast-mode VM (mining) reading from `dataset`.
    pub fn fast_with(dataset: Arc<Dataset>, jit: JitPolicy) -> Result<Self> {
        let dataset_ptr = dataset.ptr.as_ptr();
        Self::create(
            jit.flags() | ffi::RANDOMX_FLAG_FULL_MEM,
            Backing::Fast(dataset),
            |flags| {
                // SAFETY: `dataset_ptr` is an initialised dataset kept alive by
                // the `Arc` stored in the VM; fast mode needs no cache.
                unsafe { ffi::randomx_create_vm(flags, ptr::null_mut(), dataset_ptr) }
            },
        )
    }

    /// Tries `flags`, then (with the JIT) JIT in W^X ("secure") mode, then the
    /// interpreter, always with `RANDOMX_FLAG_V2`. The fallbacks cover
    /// allocation failures and (since upstream #359) refused page-protection
    /// changes at creation time (see the module documentation).
    fn create(
        flags: ffi::randomx_flags,
        backing: Backing,
        create: impl Fn(ffi::randomx_flags) -> *mut ffi::randomx_vm,
    ) -> Result<Self> {
        let flags = flags | ffi::RANDOMX_FLAG_V2;
        let mut candidates = vec![flags];
        if flags & ffi::RANDOMX_FLAG_JIT != 0 {
            candidates.push(flags | ffi::RANDOMX_FLAG_SECURE);
            candidates.push(without_jit(flags));
        }
        for flags in candidates {
            if let Some(ptr) = NonNull::new(create(flags)) {
                return Ok(Self {
                    ptr,
                    flags,
                    backing,
                });
            }
        }
        Err(Error::CreateVm)
    }

    /// Computes the RandomX v2 hash of `input`. This is **not** the
    /// proof-of-work value; see [`Vm::pow`].
    pub fn hash(&self, input: &[u8]) -> [u8; HASH_SIZE] {
        let mut out = [0u8; HASH_SIZE];
        let guard = AbortOnUnwind;
        // SAFETY: `ptr` is a live VM whose cache/dataset is kept alive by
        // `backing`. `Vm` is `!Sync` and RandomX does not call back into Rust,
        // so this is the only access to the VM during the call. `input` is
        // readable for `input.len()` bytes and `out` writable for HASH_SIZE
        // bytes; RandomX keeps neither pointer. The function is declared
        // "C-unwind", so a C++ exception (a refused page-protection change of
        // a secure-mode JIT VM) unwinds in a defined way and is turned into
        // an abort by `guard` before it leaves this frame.
        unsafe {
            ffi::randomx_calculate_hash(
                self.ptr.as_ptr(),
                input.as_ptr().cast::<c_void>(),
                input.len(),
                out.as_mut_ptr().cast::<c_void>(),
            );
        }
        std::mem::forget(guard);
        out
    }

    /// The proof-of-work value of `input` (spec 05 §5.5): the RandomX v2
    /// commitment `Blake2b-256(input ‖ RandomX_v2(seed, input))`, i.e.
    /// [`commitment`] of [`Vm::hash`]. Compare this, not the hash, with the
    /// target.
    pub fn pow(&self, input: &[u8]) -> [u8; HASH_SIZE] {
        commitment(input, &self.hash(input))
    }

    /// Whether this VM runs RandomX v2 (always `true`; a checkable
    /// invariant).
    pub fn is_v2(&self) -> bool {
        self.flags & ffi::RANDOMX_FLAG_V2 != 0
    }

    /// Whether this VM runs in fast mode (dataset).
    pub fn is_fast(&self) -> bool {
        matches!(self.backing, Backing::Fast(_))
    }

    /// Whether this VM uses the JIT compiler (otherwise the interpreter).
    pub fn uses_jit(&self) -> bool {
        self.flags & ffi::RANDOMX_FLAG_JIT != 0
    }

    /// Whether this VM uses hardware AES (otherwise software AES).
    pub fn uses_hard_aes(&self) -> bool {
        self.flags & ffi::RANDOMX_FLAG_HARD_AES != 0
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from `randomx_create_vm` and is destroyed exactly
        // once, before `backing` (fields drop after `drop` runs) releases the
        // cache/dataset it reads from.
        unsafe { ffi::randomx_destroy_vm(self.ptr.as_ptr()) };
    }
}

impl fmt::Debug for Vm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vm")
            .field("v2", &self.is_v2())
            .field("fast", &self.is_fast())
            .field("jit", &self.uses_jit())
            .field("hard_aes", &self.uses_hard_aes())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send<T: Send>() {}

    #[test]
    fn auto_traits() {
        assert_send_sync::<Cache>();
        assert_send_sync::<Dataset>();
        assert_send::<Vm>();
    }

    #[test]
    fn jit_env_values() {
        let p = |s: &str| parse_jit_env(Some(OsStr::new(s)));
        for off in ["off", "OFF", " Off ", "0", "false", "no"] {
            assert_eq!(p(off), Some(JitPolicy::Off), "{off:?}");
        }
        for auto in ["auto", "on", "1", "true", "YES"] {
            assert_eq!(p(auto), Some(JitPolicy::Auto), "{auto:?}");
        }
        for other in ["", "of", "disable", "offf"] {
            assert_eq!(p(other), None, "{other:?}");
        }
        assert_eq!(parse_jit_env(None), None);
    }

    #[cfg(unix)]
    #[test]
    fn probe_times_out_and_kills_a_hanging_helper() {
        let t0 = std::time::Instant::now();
        let mut hang = Command::new("sleep");
        hang.arg("30");
        assert_eq!(
            probe_command(hang, std::time::Duration::from_millis(200)),
            JitPolicy::Off
        );
        assert!(t0.elapsed() < std::time::Duration::from_secs(10));
        assert_eq!(
            probe_command(Command::new("true"), std::time::Duration::from_secs(30)),
            JitPolicy::Auto
        );
        assert_eq!(
            probe_command(Command::new("false"), std::time::Duration::from_secs(30)),
            JitPolicy::Off
        );
        assert_eq!(
            probe_jit_with_timeout(
                Path::new("/nonexistent/rx-selftest"),
                std::time::Duration::from_secs(1)
            ),
            JitPolicy::Off
        );
    }

    #[test]
    fn selftest_request_is_exactly_the_one_argument() {
        let req = |args: &[&str]| is_selftest_request(args.iter().map(std::ffi::OsString::from));
        assert!(req(&["--rx-selftest"]));
        assert!(!req(&[]));
        assert!(!req(&["--rx-selftest", "--network", "devnet"]));
        assert!(!req(&["--network", "--rx-selftest"]));
        assert!(!req(&["--rx-selftest="]));
        assert!(!req(&["rx-selftest"]));
    }

    #[test]
    fn off_strips_jit_flags() {
        let f = without_jit(
            ffi::RANDOMX_FLAG_JIT | ffi::RANDOMX_FLAG_SECURE | ffi::RANDOMX_FLAG_HARD_AES,
        );
        assert_eq!(f, ffi::RANDOMX_FLAG_HARD_AES);
        assert_eq!(JitPolicy::Off.flags() & ffi::RANDOMX_FLAG_JIT, 0);
        assert_eq!(JitPolicy::Off.effective(), JitPolicy::Off);
    }
}
