//! Safe adapters for POSIX operations that are not exposed by the standard library.

use std::ffi::CStr;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

pub(crate) fn open_readonly_at_nofollow(
    parent: BorrowedFd<'_>,
    name: &CStr,
    directory: bool,
) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW
        | if directory { libc::O_DIRECTORY } else { libc::O_NONBLOCK };
    // SAFETY: The directory fd and NUL-terminated name are live; these flags need no mode.
    owned_fd(unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) })
}

pub(crate) fn duplicate_fd(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    // SAFETY: The borrowed descriptor remains open throughout the call.
    owned_fd(unsafe { libc::dup(fd.as_raw_fd()) })
}

fn owned_fd(fd: libc::c_int) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The only callers pass a fresh descriptor returned by openat or dup.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn peer_credentials(fd: BorrowedFd<'_>) -> io::Result<libc::ucred> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    // SAFETY: The descriptor is live and both output pointers have the indicated sizes.
    status(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    })?;
    Ok(cred)
}

pub(crate) fn chown(path: &CStr, uid: libc::uid_t, gid: libc::gid_t) -> io::Result<()> {
    // SAFETY: The path is NUL-terminated and live throughout the call.
    status(unsafe { libc::chown(path.as_ptr(), uid, gid) })
}

pub(crate) fn chmod(path: &CStr, mode: libc::mode_t) -> io::Result<()> {
    // SAFETY: The path is NUL-terminated and live throughout the call.
    status(unsafe { libc::chmod(path.as_ptr(), mode) })
}

pub(crate) fn effective_uid() -> libc::uid_t {
    // SAFETY: No arguments or side effects.
    unsafe { libc::geteuid() }
}

pub(crate) fn effective_gid() -> libc::gid_t {
    // SAFETY: No arguments or side effects.
    unsafe { libc::getegid() }
}

fn status(result: libc::c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) enum NssError {
    BufferExhausted,
    Lookup(io::Error),
    #[cfg(any(
        leaf_xenia_validate,
        leaf_xenia_admit,
        leaf_xenia__colon_id_observe,
        leaf_xenia__colon_id_run,
        leaf_xenia_remove,
        leaf_xenia_status,
        leaf_xenia_status__colon_id
    ))]
    NameAbsent,
}

#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
pub(crate) const MAX_NSS_BUFFER_SIZE: usize = 1_048_576;

fn nss_buffer(size_hint: libc::c_int, limit: usize) -> Vec<u8> {
    // SAFETY: Only the fixed NSS buffer-size selectors are passed here.
    let suggested = unsafe { libc::sysconf(size_hint) };
    let size = if suggested > 0 {
        usize::try_from(suggested).unwrap_or(16_384)
    } else {
        16_384
    };
    vec![0; size.min(limit)]
}

fn grow_nss_buffer(buffer: &mut Vec<u8>, limit: usize) -> Result<(), NssError> {
    let next = buffer
        .len()
        .checked_mul(2)
        .filter(|size| *size <= limit)
        .ok_or(NssError::BufferExhausted)?;
    buffer.resize(next, 0);
    Ok(())
}

#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
pub(crate) fn passwd_ids_by_name(name: &CStr) -> Result<Option<(libc::uid_t, libc::gid_t)>, NssError> {
    let mut buffer = nss_buffer(libc::_SC_GETPW_R_SIZE_MAX, MAX_NSS_BUFFER_SIZE);
    loop {
        let mut record = MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: Record and result slots are writable; the buffer is live for the call.
        let status = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE {
            grow_nss_buffer(&mut buffer, MAX_NSS_BUFFER_SIZE)?;
            continue;
        }
        if status != 0 {
            return Err(NssError::Lookup(io::Error::from_raw_os_error(status)));
        }
        if found.is_null() {
            return Ok(None);
        }
        // SAFETY: A successful lookup with a non-null result initialized the record.
        let record = unsafe { record.assume_init() };
        return Ok(Some((record.pw_uid, record.pw_gid)));
    }
}

pub(crate) fn group_id_by_name(
    name: &CStr,
    limit: usize,
) -> Result<Option<libc::gid_t>, NssError> {
    let mut buffer = nss_buffer(libc::_SC_GETGR_R_SIZE_MAX, limit);
    loop {
        let mut record = MaybeUninit::<libc::group>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: Record and result slots are writable; the buffer is live for the call.
        let status = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE {
            grow_nss_buffer(&mut buffer, limit)?;
            continue;
        }
        if status != 0 {
            return Err(NssError::Lookup(io::Error::from_raw_os_error(status)));
        }
        if found.is_null() {
            return Ok(None);
        }
        // SAFETY: A successful lookup with a non-null result initialized the record.
        let record = unsafe { record.assume_init() };
        return Ok(Some(record.gr_gid));
    }
}

#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
pub(crate) fn passwd_name_by_uid(uid: libc::uid_t) -> Result<Option<String>, NssError> {
    let mut buffer = nss_buffer(libc::_SC_GETPW_R_SIZE_MAX, MAX_NSS_BUFFER_SIZE);
    loop {
        let mut record = MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: Record and result slots are writable; the buffer is live for the call.
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE {
            grow_nss_buffer(&mut buffer, MAX_NSS_BUFFER_SIZE)?;
            continue;
        }
        if status != 0 {
            return Err(NssError::Lookup(io::Error::from_raw_os_error(status)));
        }
        if found.is_null() {
            return Ok(None);
        }
        // SAFETY: A successful lookup with a non-null result initialized the record.
        let record = unsafe { record.assume_init() };
        if record.pw_name.is_null() {
            return Err(NssError::NameAbsent);
        }
        // SAFETY: The non-null NSS name is NUL-terminated and the buffer is still live.
        return Ok(Some(unsafe { CStr::from_ptr(record.pw_name) }
            .to_string_lossy()
            .into_owned()));
    }
}

#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
pub(crate) fn group_name_by_gid(gid: libc::gid_t) -> Result<Option<String>, NssError> {
    let mut buffer = nss_buffer(libc::_SC_GETGR_R_SIZE_MAX, MAX_NSS_BUFFER_SIZE);
    loop {
        let mut record = MaybeUninit::<libc::group>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: Record and result slots are writable; the buffer is live for the call.
        let status = unsafe {
            libc::getgrgid_r(
                gid,
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE {
            grow_nss_buffer(&mut buffer, MAX_NSS_BUFFER_SIZE)?;
            continue;
        }
        if status != 0 {
            return Err(NssError::Lookup(io::Error::from_raw_os_error(status)));
        }
        if found.is_null() {
            return Ok(None);
        }
        // SAFETY: A successful lookup with a non-null result initialized the record.
        let record = unsafe { record.assume_init() };
        if record.gr_name.is_null() {
            return Err(NssError::NameAbsent);
        }
        // SAFETY: The non-null NSS name is NUL-terminated and the buffer is still live.
        return Ok(Some(unsafe { CStr::from_ptr(record.gr_name) }
            .to_string_lossy()
            .into_owned()));
    }
}
