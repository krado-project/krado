//! The default data directory (07 §7.15, D180): one per user, as Monero's `~/.bitmonero`
//! (`C:\ProgramData\bitmonero` on Windows): `~/.krado` on Linux and macOS,
//! `%LOCALAPPDATA%\krado` on Windows, with one subdirectory per network (`mainnet`,
//! `testnet`, `devnet`). `kradod` keeps its database and keys in the network's subdirectory,
//! `kd-wallet-cli` and `kd-wallet-rpc` their default wallet file, and krado-lite runs its
//! node there. An explicit data directory (`--datadir`) replaces the root; the network
//! subdirectory is always appended.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Directory name of the root under the home directory (Linux, macOS).
pub const UNIX_ROOT: &str = ".krado";
/// Directory name of the root under `%LOCALAPPDATA%` (Windows).
pub const WINDOWS_ROOT: &str = "krado";
/// The default wallet file name of `kd-wallet-cli` and `kd-wallet-rpc` in the network's
/// directory.
pub const DEFAULT_WALLET: &str = "wallet.db";

/// The default root of the data directory of this user, `None` if the home directory (on
/// Windows `%LOCALAPPDATA%`) is unknown.
pub fn default_root() -> Option<PathBuf> {
    root_from(&|k| std::env::var_os(k), std::env::home_dir())
}

/// [`default_root`] from the environment `env` and the home directory `home`.
fn root_from(env: &dyn Fn(&str) -> Option<OsString>, home: Option<PathBuf>) -> Option<PathBuf> {
    let set = |v: OsString| (!v.is_empty()).then(|| PathBuf::from(v));
    if cfg!(windows) {
        env("LOCALAPPDATA")
            .and_then(set)
            .or_else(|| home.map(|h| h.join("AppData").join("Local")))
            .map(|d| d.join(WINDOWS_ROOT))
    } else {
        home.filter(|h| !h.as_os_str().is_empty())
            .map(|h| h.join(UNIX_ROOT))
    }
}

/// The directory of network `network` (`mainnet`, `testnet`, `devnet`) under the root
/// `root`.
pub fn network_dir(root: &Path, network: &str) -> PathBuf {
    root.join(network)
}

/// The directory of network `network` under `root`, or under the default root if `root` is
/// `None`; an error names the missing home directory.
pub fn resolve(root: Option<&Path>, network: &str) -> Result<PathBuf, String> {
    match root {
        Some(r) => Ok(network_dir(r, network)),
        None => default_root()
            .map(|r| network_dir(&r, network))
            .ok_or_else(|| {
                "the home directory is unknown: give a data directory (--datadir)".to_string()
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_root_is_per_user() {
        let none = |_: &str| None;
        let home = Some(PathBuf::from("/home/u"));
        if cfg!(windows) {
            let local = |k: &str| (k == "LOCALAPPDATA").then(|| OsString::from("C:\\L"));
            assert_eq!(
                root_from(&local, home.clone()),
                Some(PathBuf::from("C:\\L").join("krado"))
            );
            assert_eq!(
                root_from(&none, home),
                Some(
                    PathBuf::from("/home/u")
                        .join("AppData")
                        .join("Local")
                        .join("krado")
                )
            );
        } else {
            assert_eq!(
                root_from(&none, home),
                Some(PathBuf::from("/home/u/.krado"))
            );
            assert_eq!(root_from(&none, Some(PathBuf::new())), None);
        }
        assert_eq!(root_from(&none, None), None);
        assert_eq!(
            network_dir(Path::new("/r"), "testnet"),
            PathBuf::from("/r/testnet")
        );
        assert_eq!(
            resolve(Some(Path::new("/r")), "devnet"),
            Ok(PathBuf::from("/r/devnet"))
        );
    }
}
