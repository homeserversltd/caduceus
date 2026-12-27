//! Safe adapters for POSIX operations that are not exposed by the standard library.

use std::ffi::CStr;
use std::io;
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::{ffi::OsStrExt, net::UnixStream};
use std::path::Path;
use std::time::Instant;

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
    // SAFETY: Every caller gives this private helper a fresh, unaliased descriptor.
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

/// Read filesystem counters for a path without interpreting its units.
pub(crate) fn filesystem_stat(path: &[u8]) -> io::Result<libc::statvfs> {
    let path = std::ffi::CString::new(path)?;
    let mut stat = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: The path is NUL-terminated and the result slot is writable for a statvfs.
    status(unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) })?;
    // SAFETY: A successful statvfs initialized the result.
    Ok(unsafe { stat.assume_init() })
}

/// Clock ticks used by procfs counters; clamp an unavailable value to one.
pub(crate) fn clock_ticks_per_second() -> libc::c_long {
    // SAFETY: This fixed selector only reads the system clock tick frequency.
    unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1)
}

/// Runtime page size; clamp an unavailable value to one.
pub(crate) fn page_size() -> libc::c_long {
    // SAFETY: This fixed selector only reads the page size.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1)
}

/// Wait for the given readiness interests without taking ownership of any fd.
/// An empty slice intentionally waits for the timeout without watching an fd.
pub(crate) fn poll(descriptors: &mut [libc::pollfd], timeout_ms: i32) -> io::Result<usize> {
    let count = libc::nfds_t::try_from(descriptors.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many poll descriptors"))?;
    // SAFETY: The slice is writable for exactly count pollfd entries; poll does not own fds.
    let ready = unsafe { libc::poll(descriptors.as_mut_ptr(), count, timeout_ms) };
    if ready < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ready as usize)
    }
}

/// Create a nonblocking close-on-exec event counter, initially zero.
pub(crate) fn eventfd() -> io::Result<OwnedFd> {
    // SAFETY: No pointers; a successful call returns a new fd.
    owned_fd(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })
}

/// Duplicate a live descriptor without allowing inheritance across exec.
pub(crate) fn duplicate_cloexec(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    // SAFETY: The fd is live and this fcntl command takes an integer minimum fd.
    owned_fd(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })
}

/// Wake the consumer; saturation means a wake is already pending.
pub(crate) fn signal_eventfd(event_fd: BorrowedFd<'_>) -> io::Result<()> {
    let value = 1u64.to_ne_bytes();
    loop {
        // SAFETY: The fd is live and the input is exactly one initialized u64.
        let written = unsafe { libc::write(event_fd.as_raw_fd(), value.as_ptr().cast(), value.len()) };
        if written == value.len() as isize {
            return Ok(());
        }
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // A saturated eventfd is already readable, so the wake is pending.
            if error.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(error);
        }
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short eventfd write",
        ));
    }
}

/// Drain a nonblocking event counter until no wake remains.
#[cfg(leaf_storage_disk_census)]
pub(crate) fn drain_eventfd(event_fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut value = [0u8; std::mem::size_of::<u64>()];
    loop {
        // SAFETY: The fd is live and the buffer is writable for its full length.
        let count = unsafe { libc::read(event_fd.as_raw_fd(), value.as_mut_ptr().cast(), value.len()) };
        if count == value.len() as isize {
            continue;
        }
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(error);
        }
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short eventfd read",
        ));
    }
}

/// Subscribe a raw route netlink socket before the caller requests its snapshots.
pub(crate) fn route_netlink(groups: u32) -> io::Result<OwnedFd> {
    netlink_socket(libc::SOCK_RAW, libc::NETLINK_ROUTE, groups)
}

/// Subscribe to the libudev monitor multicast group; callers filter the events.
#[cfg(any(leaf_storage_disk_census, leaf_pid2))]
pub(crate) fn block_uevent_socket() -> io::Result<OwnedFd> {
    netlink_socket(libc::SOCK_DGRAM, libc::NETLINK_KOBJECT_UEVENT, 2)
}

fn netlink_socket(kind: libc::c_int, protocol: libc::c_int, groups: u32) -> io::Result<OwnedFd> {
    // SAFETY: Fixed netlink domain with scalar arguments; an fd is new on success.
    let socket = owned_fd(unsafe {
        libc::socket(
            libc::AF_NETLINK,
            kind | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            protocol,
        )
    })?;
    let mut address = netlink_kernel_address();
    address.nl_groups = groups;
    // SAFETY: The fd and fully initialized address are live, with the exact address size.
    status(unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&address as *const libc::sockaddr_nl).cast(),
            std::mem::size_of_val(&address) as libc::socklen_t,
        )
    })?;
    Ok(socket)
}

fn netlink_kernel_address() -> libc::sockaddr_nl {
    // SAFETY: sockaddr_nl has only integers; zero initializes reserved bytes and kernel pid.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    address
}

/// Send one datagram to the netlink kernel endpoint (port and groups zero).
pub(crate) fn send_netlink_kernel(fd: BorrowedFd<'_>, bytes: &[u8]) -> io::Result<usize> {
    let address = netlink_kernel_address();
    // SAFETY: The live fd, input slice, and initialized destination cover the supplied lengths.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
            (&address as *const libc::sockaddr_nl).cast(),
            std::mem::size_of_val(&address) as libc::socklen_t,
        )
    };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(sent as usize)
    }
}

/// Read one uevent, returning the original datagram length even if truncated.
#[cfg(any(leaf_storage_disk_census, leaf_pid2))]
pub(crate) fn receive_uevent(fd: BorrowedFd<'_>, bytes: &mut [u8]) -> io::Result<usize> {
    // SAFETY: The fd is live; recv writes at most the slice length even with MSG_TRUNC.
    let count = unsafe { libc::recv(fd.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len(), libc::MSG_TRUNC) };
    if count < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(count as usize)
    }
}

/// Read a complete kernel-origin route datagram, or None when the queue is empty.
pub(crate) fn receive_route_datagram(
    socket: BorrowedFd<'_>,
    bytes: &mut [u8],
) -> io::Result<Option<usize>> {
    // SAFETY: sockaddr_nl has only integer fields, including its padding.
    let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut vector = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    loop {
        // SAFETY: An empty msghdr is valid (null pointers and zero lengths).
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_name = (&mut sender as *mut libc::sockaddr_nl).cast();
        message.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as _;
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        // SAFETY: The header points to writable sender storage and a live writable slice.
        let received = unsafe {
            libc::recvmsg(
                socket.as_raw_fd(),
                &mut message,
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
        };
        if received < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(error);
        }
        if received == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty rtnetlink datagram",
            ));
        }
        if received as usize > bytes.len() || message.msg_flags & libc::MSG_TRUNC != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated rtnetlink datagram",
            ));
        }
        if message.msg_namelen < std::mem::size_of::<libc::sockaddr_nl>() as _
            || sender.nl_family as i32 != libc::AF_NETLINK
            || sender.nl_pid != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rtnetlink datagram was not sent by the kernel",
            ));
        }
        return Ok(Some(received as usize));
    }
}

pub(crate) struct Ipv4Interface {
    pub(crate) name: String,
    pub(crate) address: Ipv4Addr,
    pub(crate) netmask: Option<Ipv4Addr>,
}

struct InterfaceList(*mut libc::ifaddrs);

impl Drop for InterfaceList {
    fn drop(&mut self) {
        // SAFETY: This private guard owns a list from a successful getifaddrs call.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

/// Copy UTF-8 interface names and IPv4 addresses out of the system list.
pub(crate) fn ipv4_interfaces() -> Vec<Ipv4Interface> {
    let mut head = std::ptr::null_mut();
    // SAFETY: The output pointer is writable; libc owns allocation of the result.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Vec::new();
    }

    let list = InterfaceList(head);
    let mut current = list.0;
    let mut interfaces = Vec::new();
    while !current.is_null() {
        // SAFETY: Each non-null node and its optional address and name pointers
        // belong to the live list. The strings and addresses are copied before drop.
        let entry = unsafe {
            let node = &*current;
            current = node.ifa_next;
            if let Some(address) = sockaddr_ipv4(node.ifa_addr) {
                if !node.ifa_name.is_null() {
                    CStr::from_ptr(node.ifa_name).to_str().ok().map(|name| Ipv4Interface {
                        name: name.to_owned(),
                        address,
                        netmask: sockaddr_ipv4(node.ifa_netmask),
                    })
                } else {
                    None
                }
            } else {
                None
            }
        };
        interfaces.extend(entry);
    }
    interfaces
}

/// The pointer must be null or a live address from the getifaddrs list.
unsafe fn sockaddr_ipv4(address: *const libc::sockaddr) -> Option<Ipv4Addr> {
    // SAFETY: The caller guarantees validity; AF_INET selects the sockaddr_in layout.
    if address.is_null() || unsafe { (*address).sa_family } as i32 != libc::AF_INET {
        return None;
    }
    // SAFETY: A non-null getifaddrs IPv4 address points to a sockaddr_in.
    let address = unsafe { &*address.cast::<libc::sockaddr_in>() };
    Some(Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)))
}

/// Connect within the caller's deadline and return a blocking Unix stream.
pub(crate) fn connect_unix_stream(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    let pathname = path.as_os_str().as_bytes();
    // SAFETY: sockaddr_un consists of integers and a byte array.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if pathname.is_empty()
        || pathname.len() >= address.sun_path.len()
        || pathname.contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix socket pathname is invalid or too long",
        ));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (destination, source) in address.sun_path.iter_mut().zip(pathname) {
        *destination = *source as libc::c_char;
    }

    // SAFETY: These fixed arguments create a fresh nonblocking Unix stream fd.
    let socket = owned_fd(unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    })?;
    let address_len = (std::mem::size_of::<libc::sa_family_t>() + pathname.len() + 1)
        as libc::socklen_t;
    // SAFETY: The live socket and validated pathname buffer cover address_len bytes.
    let result = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            address_len,
        )
    };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINPROGRESS) {
            wait_for_unix_connect(socket.as_fd(), deadline)?;
        } else {
            // AF_UNIX EAGAIN means the listen backlog is full; do not wait or retry.
            return Err(error);
        }
    }

    // SAFETY: The descriptor is owned and F_GETFL uses no third argument.
    let flags = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK != 0 {
        // SAFETY: F_SETFL takes an integer flags value for the live descriptor.
        status(unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) })?;
    }
    Ok(UnixStream::from(socket))
}

fn wait_for_unix_connect(fd: BorrowedFd<'_>, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Unix socket connect deadline elapsed",
            ));
        }
        let fractional_millisecond = remaining.subsec_nanos() % 1_000_000 != 0;
        let timeout_ms = remaining
            .as_millis()
            .saturating_add(if fractional_millisecond { 1 } else { 0 })
            .max(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        let ready = match poll(std::slice::from_mut(&mut descriptor), timeout_ms) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if ready == 0 {
            continue;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Unix socket connect deadline elapsed",
            ));
        }

        let mut socket_error: libc::c_int = 0;
        let mut option_length = std::mem::size_of_val(&socket_error) as libc::socklen_t;
        // SAFETY: The borrowed socket and both writable output slots are live.
        let result = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut socket_error as *mut libc::c_int).cast(),
                &mut option_length,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if socket_error != 0 {
            return Err(io::Error::from_raw_os_error(socket_error));
        }
        return Ok(());
    }
}
