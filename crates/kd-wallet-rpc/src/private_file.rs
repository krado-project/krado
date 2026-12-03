//! Files readable by their owner only (the bearer token next to the wallet file), as Monero's
//! `tools::private_file::create` (`src/common/util.cpp`): on Unix a new file of mode `0600`;
//! on Windows a new file whose security descriptor carries an explicit, protected DACL with one
//! ACE that grants the process token's **owner** SID full access, as Monero's (which takes
//! `TokenOwner`), so that nothing is inherited from the directory (owner decisions 2026-11-15:
//! `kd-wallet-rpc.exe` ships for Windows, and 2026-11-16: the owner SID, as Monero). The
//! token's owner is normally the user; in an elevated process (run as administrator) Windows
//! makes it the Administrators group, as for Monero's file.
//!
//! An existing file at the path is removed first: the new file is always created with these
//! permissions, never opened with whatever an older file had.

use std::fs::File;
use std::io;
use std::path::Path;

/// Create a new file at `path` (an existing one is replaced), readable and writable by the
/// current user only (on Windows: the process token's owner, as Monero's).
pub fn create(path: &Path) -> io::Result<File> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    imp::create_new(path)
}

#[cfg(unix)]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    pub fn create_new(path: &Path) -> io::Result<File> {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        // The umask may only remove bits; make the mode exact anyway.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(f)
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::path::Path;

    pub fn create_new(path: &Path) -> io::Result<File> {
        OpenOptions::new().write(true).create_new(true).open(path)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;

    use windows_sys::Win32::Foundation::{
        GENERIC_ALL, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, GetLengthSid,
        GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, PSID, SE_DACL_PROTECTED,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl, TOKEN_OWNER, TOKEN_QUERY, TokenOwner,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
    };
    use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn check(ok: windows_sys::core::BOOL) -> io::Result<()> {
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// The `TOKEN_OWNER` of the current process (its owner SID follows it in the same buffer),
    /// in a `u64` buffer for the alignment of the structure. As Monero's `private_file`
    /// (`GetTokenInformation(TokenOwner)`): the SID that new objects of the process are owned
    /// by — the user, or the Administrators group in an elevated process.
    fn token_owner() -> io::Result<Vec<u64>> {
        let mut raw: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns the process's pseudo handle (never closed);
        // `raw` is a valid place for the token handle.
        check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw) })?;
        // SAFETY: `raw` is the token handle just opened and owned by nobody else; the
        // `OwnedHandle` closes it.
        let token = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut len = 0u32;
        // SAFETY: a size query (no buffer, length 0); `len` is a valid place for the size. It
        // fails with ERROR_INSUFFICIENT_BUFFER by design: only `len` is used.
        let _ = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenOwner,
                std::ptr::null_mut(),
                0,
                &raw mut len,
            )
        };
        if (len as usize) < size_of::<TOKEN_OWNER>() {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` holds at least `len` bytes, 8-byte aligned (enough for `TOKEN_OWNER`);
        // `len` is a valid place for the size written.
        check(unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenOwner,
                buf.as_mut_ptr().cast(),
                len,
                &raw mut len,
            )
        })?;
        Ok(buf)
    }

    /// An owner-only security descriptor: a protected DACL with one ACE that allows the
    /// token's owner `GENERIC_ALL`. The ACL and the SID it points to live in the buffers kept
    /// here.
    pub(super) struct Descriptor {
        sd: Box<SECURITY_DESCRIPTOR>,
        acl: Vec<u64>,
        owner: Vec<u64>,
    }

    impl Descriptor {
        pub(super) fn owner_only() -> io::Result<Self> {
            let mut d = Self {
                sd: Box::default(),
                acl: Vec::new(),
                owner: token_owner()?,
            };
            let sid = d.owner_sid();
            // SAFETY: `sid` is the valid SID of the token's owner.
            let sid_len = unsafe { GetLengthSid(sid) } as usize;
            // One ACCESS_ALLOWED_ACE whose SID replaces its `SidStart` member (as documented
            // for `InitializeAcl`).
            let acl_len =
                size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + sid_len;
            let acl_len_u32 = u32::try_from(acl_len).map_err(io::Error::other)?;
            d.acl = vec![0u64; acl_len.div_ceil(8)];
            let acl = d.acl.as_mut_ptr().cast::<ACL>();
            // SAFETY: `acl` points to `acl_len` writable bytes, 8-byte aligned.
            check(unsafe { InitializeAcl(acl, acl_len_u32, ACL_REVISION) })?;
            // SAFETY: `acl` was initialised with room for this ACE; `sid` is valid.
            check(unsafe { AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, sid) })?;
            let psd = d.as_ptr();
            // SAFETY: `psd` points to the boxed `SECURITY_DESCRIPTOR`.
            check(unsafe { InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION) })?;
            // SAFETY: `psd` is initialised; `acl` points into `d.acl`, whose heap buffer lives
            // (never resized) as long as the descriptor. Present, not defaulted.
            check(unsafe { SetSecurityDescriptorDacl(psd, 1, acl, 0) })?;
            // Protected: the system merges the folder's inheritable ACEs into a creator's DACL
            // unless SE_DACL_PROTECTED is set ("DACL for a New Object").
            // SAFETY: `psd` is an initialised descriptor.
            check(unsafe {
                SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
            })?;
            Ok(d)
        }

        /// The owner SID (valid while `self` lives).
        pub(super) fn owner_sid(&self) -> PSID {
            // SAFETY: `owner` was filled by `GetTokenInformation(TokenOwner)`: it starts with a
            // `TOKEN_OWNER` whose SID pointer points into the same buffer.
            unsafe { (*self.owner.as_ptr().cast::<TOKEN_OWNER>()).Owner }
        }

        /// The descriptor (valid while `self` lives).
        pub(super) fn as_ptr(&mut self) -> *mut core::ffi::c_void {
            (&raw mut *self.sd).cast()
        }
    }

    pub fn create_new(path: &Path) -> io::Result<File> {
        let mut d = Descriptor::owner_only()?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
            lpSecurityDescriptor: d.as_ptr(),
            bInheritHandle: 0,
        };
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 path; `sa` and the descriptor, ACL and SID
        // it refers to (in `d`) are alive for the call; no template file.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ,
                &raw const sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `h` is a valid file handle that nothing else owns.
        Ok(unsafe { File::from_raw_handle(h) })
    }

    /// Tests: `Ok` if the descriptor is owner-only — the DACL present, not defaulted and
    /// protected, exactly one ACE, "allowed", not inherited, `GENERIC_ALL`, for the token's
    /// owner — else what differs. Wine, where the Windows build is tested, does not keep the
    /// access lists of files, so the descriptor is checked as it is handed to `CreateFileW`.
    #[cfg(test)]
    pub(super) fn check_owner_only(d: &mut Descriptor) -> Result<(), String> {
        use windows_sys::Win32::Security::{
            EqualSid, GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
        };
        use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
        let psd = d.as_ptr();
        let (mut control, mut rev) = (0u16, 0u32);
        // SAFETY: `psd` is a valid descriptor; the out pointers are valid places.
        check(unsafe { GetSecurityDescriptorControl(psd, &raw mut control, &raw mut rev) })
            .map_err(|e| e.to_string())?;
        if control & SE_DACL_PROTECTED == 0 {
            return Err(format!("DACL not protected (control {control:#x})"));
        }
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: as above.
        check(unsafe {
            GetSecurityDescriptorDacl(psd, &raw mut present, &raw mut dacl, &raw mut defaulted)
        })
        .map_err(|e| e.to_string())?;
        if present == 0 || defaulted != 0 || dacl.is_null() {
            return Err("no explicit DACL".into());
        }
        // SAFETY: `dacl` points to the ACL kept in `d`.
        let count = unsafe { (*dacl).AceCount };
        if count != 1 {
            return Err(format!("{count} ACEs"));
        }
        let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: index 0 exists; `ace` is a valid place.
        check(unsafe { GetAce(dacl, 0, &raw mut ace) }).map_err(|e| e.to_string())?;
        let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
        // SAFETY: `ace` points to the ACE added above, an ACCESS_ALLOWED_ACE.
        let (header, mask) = unsafe { ((*ace).Header, (*ace).Mask) };
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || header.AceFlags != 0
            || mask != GENERIC_ALL
        {
            return Err(format!(
                "ACE type {} flags {:#x} mask {mask:#x}",
                header.AceType, header.AceFlags
            ));
        }
        // SAFETY: an ACCESS_ALLOWED_ACE stores its SID at `SidStart`.
        let ace_sid = unsafe { (&raw mut (*ace).SidStart).cast::<core::ffi::c_void>() };
        // The process token's owner, queried again here (not the descriptor's own copy).
        let owner = token_owner().map_err(|e| e.to_string())?;
        // SAFETY: `owner` was filled by `GetTokenInformation(TokenOwner)` (see `owner_sid`).
        let owner_sid = unsafe { (*owner.as_ptr().cast::<TOKEN_OWNER>()).Owner };
        // SAFETY: both are valid SIDs.
        if unsafe { EqualSid(ace_sid, owner_sid) } == 0 {
            return Err("the ACE is not for the token's owner SID".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    /// A private file is the owner's alone, also when it replaces a file that was not.
    #[test]
    fn private_files_are_the_owners_alone() {
        let dir = std::env::temp_dir().join(format!("kd-private-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let p = dir.join("token");
        std::fs::write(&p, b"old").expect("old file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        }
        for round in 0..2 {
            let mut f = super::create(&p).expect("create");
            f.write_all(b"secret").expect("write");
            drop(f);
            assert_eq!(std::fs::read(&p).expect("read"), b"secret", "round {round}");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&p).expect("meta").permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// Windows: the descriptor the file is created with is owner-only (as Monero's
    /// `private_file`): one "allowed" ACE for the token's owner SID (as Monero's, owner
    /// decision 2026-11-16), the DACL protected from the folder's inheritable ACEs.
    #[cfg(windows)]
    #[test]
    fn the_windows_descriptor_is_owner_only() {
        let mut d = super::imp::Descriptor::owner_only().expect("descriptor");
        assert_eq!(super::imp::check_owner_only(&mut d), Ok(()));
    }
}
