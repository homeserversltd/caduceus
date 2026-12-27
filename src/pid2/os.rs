//! Descriptor primitives for PID 2's Linux senses; no wake policy lives here.

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

fn owned_fd(raw: libc::c_int) -> io::Result<OwnedFd> {
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Only successful descriptor-creating calls below lend ownership here.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

pub(super) fn duplicate_stdin() -> io::Result<File> {
    // SAFETY: This fcntl command uses a scalar minimum fd and returns a fresh fd,
    // or an error if stdin is not open. It never takes ownership of stdin.
    owned_fd(unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 0) }).map(File::from)
}

fn with_account<T>(
    name: &CStr,
    read: impl FnOnce(&libc::passwd) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let mut record = MaybeUninit::<libc::passwd>::uninit();
    let mut found = std::ptr::null_mut();
    let mut buffer = [0u8; 16384];
    // SAFETY: The name is NUL-terminated and the output slots and buffer are writable.
    let status = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            record.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut found,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    if found.is_null() {
        return Ok(None);
    }
    // SAFETY: A successful lookup with a non-null result initialized the record.
    read(unsafe { record.assume_init_ref() }).map(Some)
}

pub(super) fn account_uid(name: &CStr) -> io::Result<Option<libc::uid_t>> {
    with_account(name, |record| Ok(record.pw_uid))
}

pub(super) fn account_home(name: &CStr) -> io::Result<Option<(libc::uid_t, String)>> {
    Ok(with_account(name, |record| {
        if record.pw_dir.is_null() {
            return Ok(None);
        }
        // SAFETY: The non-null NSS home is NUL-terminated in the live lookup buffer.
        let home = unsafe { CStr::from_ptr(record.pw_dir) }
            .to_str()
            .map_err(io::Error::other)?;
        Ok(Some((record.pw_uid, home.to_owned())))
    })?
    .flatten())
}

pub(super) fn inotify_open() -> io::Result<OwnedFd> {
    // SAFETY: Only scalar creation flags; success returns a new descriptor.
    owned_fd(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) })
}

pub(super) fn inotify_add(fd: BorrowedFd<'_>, path: &CStr, mask: u32) -> io::Result<i32> {
    // SAFETY: The borrowed fd and NUL-terminated path remain live through the call.
    let wd = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), path.as_ptr(), mask) };
    if wd < 0 { Err(io::Error::last_os_error()) } else { Ok(wd) }
}

pub(super) fn inotify_remove(fd: BorrowedFd<'_>, wd: i32) {
    // SAFETY: The fd is live; the kernel validates the scalar watch number.
    unsafe { libc::inotify_rm_watch(fd.as_raw_fd(), wd) };
}

pub(super) fn read(fd: BorrowedFd<'_>, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: The fd is live and the buffer is writable for the full supplied length.
    let n = unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

pub(super) fn inotify_header(bytes: &[u8]) -> Option<libc::inotify_event> {
    if bytes.len() < std::mem::size_of::<libc::inotify_event>() {
        return None;
    }
    // SAFETY: The complete header lies in the slice; all fields are integers,
    // and the read does not require alignment.
    Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) })
}

pub(super) fn queue_look(fd: BorrowedFd<'_>) {
    loop {
        // SAFETY: The pipe is live and the input is one initialized byte.
        let n = unsafe { libc::write(fd.as_raw_fd(), b"\n".as_ptr().cast(), 1) };
        if n >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return;
        }
    }
}

pub(super) fn pidfd_open(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: This syscall takes only the numeric PID and zero flags; success returns a new fd.
    owned_fd(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as libc::c_int })
}
