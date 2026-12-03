//! `KRADO_VERSION` for `--version` and, on Windows, the icon and version resource
//! (`kd-buildinfo`).

fn main() {
    kd_buildinfo::program("krado command-line wallet");
}
