//! Event-driven gateway connectivity from the kernel's rtnetlink state.
//!
//! One route socket is subscribed before its three serial dumps. Multicast
//! notifications received while any dump is in flight are retained in receive
//! order and replayed over the completed snapshot before it is published. The
//! socket queue is then drained before the first publication. Any dump
//! interruption, receive loss, truncation, or ambiguous delete discards the
//! whole connection and takes a fresh baseline; events are never silently
//! dropped or repaired with a periodic read.
use super::{named_signal, now_ts, InternetObservation};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const NLMSG_HEADER_LEN: usize = 16;
const IFINFO_LEN: usize = 16;
const RTMSG_LEN: usize = 12;
const NDMSG_LEN: usize = 12;

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_OVERRUN: u16 = 4;
const NLM_F_REQUEST: u16 = 0x001;
const NLM_F_DUMP_INTR: u16 = 0x010;
const NLM_F_DUMP: u16 = 0x300;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_GETNEIGH: u16 = 30;

const RTMGRP_LINK: u32 = 1;
const RTMGRP_NEIGH: u32 = 4;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;

const AF_INET_U8: u8 = libc::AF_INET as u8;
const AF_INET6_U8: u8 = libc::AF_INET6 as u8;
const RT_TABLE_MAIN: u32 = 254;
const RTN_UNICAST: u8 = 1;
const RTM_F_CLONED: u32 = 0x200;
const IFF_LOWER_UP: u32 = 0x1_0000;
const NUD_FAILED: u16 = 0x20;
const RTNH_F_DEAD: u8 = 0x01;
const RTNH_F_LINKDOWN: u8 = 0x10;
const RTA_TYPE_MASK: u16 = 0x3fff;

const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTA_VIA: u16 = 18;
const RTA_NH_ID: u16 = 30;
const NDA_DST: u16 = 1;

const MAX_DATAGRAM: usize = 256 * 1024;
const MAX_PENDING_EVENTS: usize = 8192;
const MAX_PENDING_EVENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_TRACKED_ROWS: usize = 65_536;
const RECONNECT_MIN: Duration = Duration::from_millis(250);
const RECONNECT_MAX: Duration = Duration::from_secs(30);
const UNAVAILABLE_SIGNAL: &str = "caduceus-stats-internet-netlink-unavailable";
const SNAPSHOT_TIMEOUT: Duration = Duration::from_millis(500);

/// Owns the worker's cancellation descriptor and joins the worker on drop.
pub(in crate::stats::indicators) struct Gateway {
    cancel: OwnedFd,
    worker: Option<JoinHandle<()>>,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let value = 1u64.to_ne_bytes();
        loop {
            let written = unsafe {
                libc::write(
                    self.cancel.as_raw_fd(),
                    value.as_ptr().cast(),
                    value.len(),
                )
            };
            if written == value.len() as isize {
                break;
            }
            if written < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // A single eventfd write cannot fill the counter. If it is already
            // readable, cancellation is already pending; other errors cannot
            // be repaired by writing again.
            break;
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Start the dedicated rtnetlink subscriber. Its first observation is emitted
/// as soon as the initial snapshot has been reconciled with queued events.
pub(in crate::stats::indicators) fn start(
    publish: impl Fn(InternetObservation) + Send + 'static,
) -> io::Result<Gateway> {
    let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let cancel = unsafe { OwnedFd::from_raw_fd(raw) };
    let reader = unsafe { libc::fcntl(cancel.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if reader < 0 {
        return Err(io::Error::last_os_error());
    }
    let reader = unsafe { OwnedFd::from_raw_fd(reader) };
    let worker = thread::Builder::new()
        .name("caduceus-internet-netlink".to_owned())
        .spawn(move || worker_loop(publish, reader))?;
    Ok(Gateway {
        cancel,
        worker: Some(worker),
    })
}

fn worker_loop(publish: impl Fn(InternetObservation), cancel: OwnedFd) {
    let mut backoff = RECONNECT_MIN;
    let mut receive_buffer = vec![0u8; MAX_DATAGRAM];
    loop {
        if cancel_requested(&cancel).unwrap_or(true) {
            return;
        }
        match connect_and_seed(&cancel, None, &mut receive_buffer) {
            Ok(None) => return,
            Err(_) => {
                publish(unavailable());
                if !wait_backoff(&cancel, backoff).unwrap_or(false) {
                    return;
                }
                backoff = next_backoff(backoff);
            }
            Ok(Some((socket, mut state))) => {
                if cancel_requested(&cancel).unwrap_or(true) {
                    return;
                }
                publish(state.observation());
                backoff = RECONNECT_MIN;
                let result = watch_session(
                    &socket,
                    &cancel,
                    &mut state,
                    &publish,
                    &mut receive_buffer,
                );
                drop(socket);
                match result {
                    Ok(false) => return,
                    Ok(true) => {}
                    Err(_) => {
                        publish(unavailable());
                        if !wait_backoff(&cancel, backoff).unwrap_or(false) {
                            return;
                        }
                        backoff = next_backoff(backoff);
                    }
                }
            }
        }
    }
}

fn next_backoff(current: Duration) -> Duration {
    current.saturating_mul(2).min(RECONNECT_MAX)
}

fn unavailable() -> InternetObservation {
    InternetObservation {
        ts: now_ts(),
        status: None,
        source: Some("netlink"),
        first_missing_signal: named_signal(UNAVAILABLE_SIGNAL),
    }
}

/// Seed once on demand; no subscriber survives the returned observation.
pub(super) fn snapshot_once() -> InternetObservation {
    let deadline = Instant::now() + SNAPSHOT_TIMEOUT;
    let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if raw < 0 {
        return unavailable();
    }
    let cancel = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut receive_buffer = vec![0u8; MAX_DATAGRAM];
    match connect_and_seed(&cancel, Some(deadline), &mut receive_buffer) {
        Ok(Some((socket, state))) => {
            let observation = state.observation();
            drop(socket);
            if check_deadline(Some(deadline)).is_ok() {
                observation
            } else {
                unavailable()
            }
        }
        _ => unavailable(),
    }
}

fn check_deadline(deadline: Option<Instant>) -> io::Result<()> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        Err(io::Error::new(io::ErrorKind::TimedOut, "rtnetlink snapshot deadline"))
    } else {
        Ok(())
    }
}

fn wait_backoff(cancel: &OwnedFd, duration: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + duration;
    loop {
        if cancel_requested(cancel)? {
            return Ok(false);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(true);
        }
        let millis = remaining.as_millis().saturating_add(1).min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd: cancel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            return Ok(true);
        }
        return Ok(false);
    }
}

fn cancel_requested(cancel: &OwnedFd) -> io::Result<bool> {
    let mut descriptor = libc::pollfd {
        fd: cancel.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return Ok(result > 0 && descriptor.revents != 0);
    }
}

/// Poll has no healthy-path timeout. The eventfd is always checked first.
fn wait_for_socket(socket: &OwnedFd, cancel: &OwnedFd, deadline: Option<Instant>) -> io::Result<bool> {
    let mut descriptors = [
        libc::pollfd {
            fd: cancel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        check_deadline(deadline)?;
        let timeout = deadline.map_or(-1, |end| {
            end.saturating_duration_since(Instant::now())
                .as_millis()
                .saturating_add(1)
                .min(i32::MAX as u128) as i32
        });
        let result = unsafe { libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, timeout) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        check_deadline(deadline)?;
        if result == 0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "rtnetlink snapshot deadline"));
        }
        if descriptors[0].revents != 0 {
            return Ok(false);
        }
        let events = descriptors[1].revents;
        if events & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "rtnetlink poll reported socket failure",
            ));
        }
        if events & libc::POLLIN != 0 {
            return Ok(true);
        }
    }
}

fn route_socket() -> io::Result<OwnedFd> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as _;
    address.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE | RTMGRP_NEIGH;
    let result = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&address as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as _,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

#[derive(Clone, Copy)]
struct DumpRequest {
    kind: u16,
    object_kind: u16,
    payload_len: usize,
}

const DUMPS: [DumpRequest; 3] = [
    DumpRequest {
        kind: RTM_GETLINK,
        object_kind: RTM_NEWLINK,
        payload_len: IFINFO_LEN,
    },
    DumpRequest {
        kind: RTM_GETROUTE,
        object_kind: RTM_NEWROUTE,
        payload_len: RTMSG_LEN,
    },
    DumpRequest {
        kind: RTM_GETNEIGH,
        object_kind: RTM_NEWNEIGH,
        payload_len: NDMSG_LEN,
    },
];

fn send_dump(socket: &OwnedFd, request: DumpRequest, sequence: u32) -> io::Result<()> {
    let mut message = vec![0u8; NLMSG_HEADER_LEN + request.payload_len];
    let request_len = message.len() as u32;
    write_u32(&mut message[0..4], request_len);
    write_u16(&mut message[4..6], request.kind);
    write_u16(&mut message[6..8], NLM_F_REQUEST | NLM_F_DUMP);
    write_u32(&mut message[8..12], sequence);
    write_u32(&mut message[12..16], 0);
    // AF_UNSPEC requests one full dump across both IP families. The remaining
    // ifinfomsg/rtmsg/ndmsg bytes are the kernel ABI's required zero values.
    message[NLMSG_HEADER_LEN] = libc::AF_UNSPEC as u8;
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as _;
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            message.as_ptr().cast(),
            message.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as _,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != message.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short rtnetlink dump request",
        ));
    }
    Ok(())
}

fn receive_datagram(socket: &OwnedFd, bytes: &mut [u8]) -> io::Result<Option<usize>> {
    let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut vector = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    loop {
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_name = (&mut sender as *mut libc::sockaddr_nl).cast();
        message.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as _;
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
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

#[derive(Clone, Copy)]
struct Message<'a> {
    kind: u16,
    flags: u16,
    sequence: u32,
    payload: &'a [u8],
    raw: &'a [u8],
}

fn visit_datagram(
    bytes: &[u8],
    mut visit: impl FnMut(Message<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let remaining = bytes.len() - offset;
        if remaining < NLMSG_HEADER_LEN {
            if bytes[offset..].iter().all(|byte| *byte == 0) {
                return Ok(());
            }
            return Err(invalid_data("short rtnetlink message header"));
        }
        let length = read_u32(&bytes[offset..offset + 4])? as usize;
        if length < NLMSG_HEADER_LEN || length > remaining {
            return Err(invalid_data("invalid rtnetlink message length"));
        }
        let raw = &bytes[offset..offset + length];
        let message = Message {
            kind: read_u16(&raw[4..6])?,
            flags: read_u16(&raw[6..8])?,
            sequence: read_u32(&raw[8..12])?,
            payload: &raw[NLMSG_HEADER_LEN..],
            raw,
        };
        visit(message)?;
        let aligned = length
            .checked_add(3)
            .ok_or_else(|| invalid_data("rtnetlink message length overflow"))?
            & !3;
        if aligned > remaining {
            if length == remaining {
                return Ok(());
            }
            if bytes[offset + length..].iter().all(|byte| *byte == 0) {
                return Ok(());
            }
            return Err(invalid_data("invalid rtnetlink message padding"));
        }
        offset += aligned;
    }
    Ok(())
}

fn parse_error(message: Message<'_>) -> io::Result<()> {
    if message.payload.len() < 4 {
        return Err(invalid_data("short rtnetlink error"));
    }
    let code = read_i32(&message.payload[..4])?;
    if code == 0 {
        return Ok(());
    }
    if code > 0 {
        return Err(invalid_data("positive rtnetlink error code"));
    }
    Err(io::Error::from_raw_os_error(-code))
}

fn parse_done(message: Message<'_>) -> io::Result<()> {
    if message.flags & NLM_F_DUMP_INTR != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "rtnetlink dump was interrupted",
        ));
    }
    if message.payload.len() >= 4 {
        let code = read_i32(&message.payload[..4])?;
        if code != 0 {
            if code < 0 {
                return Err(io::Error::from_raw_os_error(-code));
            }
            return Err(invalid_data("positive rtnetlink dump status"));
        }
    }
    Ok(())
}

fn connect_and_seed(
    cancel: &OwnedFd,
    deadline: Option<Instant>,
    receive_buffer: &mut [u8],
) -> io::Result<Option<(OwnedFd, State)>> {
    check_deadline(deadline)?;
    let socket = route_socket()?;
    let mut state = State::default();
    let mut pending = VecDeque::<Vec<u8>>::new();
    let mut pending_bytes = 0usize;

    // Subscription is already active here. Each query waits for its own DONE
    // before the next begins, so replies cannot be confused across dump kinds.
    for (index, request) in DUMPS.iter().copied().enumerate() {
        check_deadline(deadline)?;
        if cancel_requested(cancel)? {
            return Ok(None);
        }
        let sequence = index as u32 + 1;
        send_dump(&socket, request, sequence)?;
        let mut complete = false;
        while !complete {
            if !wait_for_socket(&socket, cancel, deadline)? {
                return Ok(None);
            }
            let Some(length) = receive_datagram(&socket, receive_buffer)? else {
                continue;
            };
            let datagram = &receive_buffer[..length];
            if cancel_requested(cancel)? {
                return Ok(None);
            }
            let mut done_in_packet = false;
            visit_datagram(datagram, |message| {
                check_deadline(deadline)?;
                if message.kind == NLMSG_NOOP {
                    return Ok(());
                }
                if message.kind == NLMSG_OVERRUN {
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        "rtnetlink reported receive overrun",
                    ));
                }
                if message.sequence == 0 {
                    if message.kind == NLMSG_ERROR {
                        return parse_error(message);
                    }
                    if is_notification(message.kind) {
                        if pending.len() >= MAX_PENDING_EVENTS
                            || pending_bytes.saturating_add(message.raw.len())
                                > MAX_PENDING_EVENT_BYTES
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::Other,
                                "rtnetlink notification buffer exceeded its bound",
                            ));
                        }
                        pending_bytes += message.raw.len();
                        pending.push_back(message.raw.to_vec());
                    }
                    return Ok(());
                }
                if message.sequence != sequence {
                    return Err(invalid_data("unexpected rtnetlink dump sequence"));
                }
                if done_in_packet {
                    return Err(invalid_data("rtnetlink data followed dump completion"));
                }
                if message.flags & NLM_F_DUMP_INTR != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "rtnetlink dump was interrupted",
                    ));
                }
                match message.kind {
                    NLMSG_ERROR => parse_error(message),
                    NLMSG_DONE => {
                        parse_done(message)?;
                        done_in_packet = true;
                        Ok(())
                    }
                    kind if kind == request.object_kind => {
                        apply_dump_object(&mut state, kind, message.payload)
                    }
                    _ => Err(invalid_data("unexpected rtnetlink dump message kind")),
                }
            })?;
            complete = done_in_packet;
        }
    }

    // Replay every notification observed during the serial dumps after the
    // baseline. Then drain notifications queued since the final DONE. Since
    // both queues retain kernel receive order, delete/new races resolve to the
    // latest event; loss or an ambiguous delete forces a fresh connection.
    while let Some(raw) = pending.pop_front() {
        check_deadline(deadline)?;
        apply_notification(&mut state, &raw)?;
    }
    loop {
        check_deadline(deadline)?;
        if cancel_requested(cancel)? {
            return Ok(None);
        }
        let Some(length) = receive_datagram(&socket, receive_buffer)? else {
            break;
        };
        let datagram = &receive_buffer[..length];
        visit_datagram(datagram, |message| {
            check_deadline(deadline)?;
            if message.kind == NLMSG_NOOP {
                return Ok(());
            }
            if message.kind == NLMSG_OVERRUN {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "rtnetlink reported receive overrun",
                ));
            }
            if message.sequence != 0 {
                if message.kind == NLMSG_ERROR {
                    return parse_error(message);
                }
                return Err(invalid_data("unexpected message after rtnetlink dumps"));
            }
            apply_message_event(&mut state, message)
        })?;
    }
    Ok(Some((socket, state)))
}

fn is_notification(kind: u16) -> bool {
    matches!(
        kind,
        RTM_NEWLINK | RTM_DELLINK | RTM_NEWROUTE | RTM_DELROUTE | RTM_NEWNEIGH | RTM_DELNEIGH
    )
}

fn apply_notification(state: &mut State, raw: &[u8]) -> io::Result<()> {
    let mut found = false;
    visit_datagram(raw, |message| {
        if message.sequence != 0 || !is_notification(message.kind) {
            return Err(invalid_data("invalid queued rtnetlink notification"));
        }
        found = true;
        apply_message_event(state, message)
    })?;
    if !found {
        return Err(invalid_data("empty queued rtnetlink notification"));
    }
    Ok(())
}

fn apply_message_event(state: &mut State, message: Message<'_>) -> io::Result<()> {
    if let Some(event) = parse_event(message.kind, message.payload)? {
        state.apply(event)?;
    }
    Ok(())
}

fn apply_dump_object(state: &mut State, kind: u16, payload: &[u8]) -> io::Result<()> {
    let Some(event) = parse_event(kind, payload)? else {
        // Full kernel dumps also include non-default routes and non-IP neighbors.
        return Ok(());
    };
    match event {
        Event::LinkNew { index, lower_up } => state.put_link(index, lower_up),
        Event::RouteNew(route) => state.put_route(route),
        Event::NeighborNew { key, state: value } => state.put_neighbor(key, value),
        Event::LinkDelete { .. } | Event::RouteDelete(_) | Event::NeighborDelete { .. } => {
            Err(invalid_data("delete in rtnetlink snapshot dump"))
        }
    }
}

fn watch_session(
    socket: &OwnedFd,
    cancel: &OwnedFd,
    state: &mut State,
    publish: &dyn Fn(InternetObservation),
    receive_buffer: &mut [u8],
) -> io::Result<bool> {
    loop {
        if !wait_for_socket(socket, cancel, None)? {
            return Ok(false);
        }
        let mut changed = false;
        loop {
            if cancel_requested(cancel)? {
                return Ok(false);
            }
            let Some(length) = receive_datagram(socket, receive_buffer)? else {
                break;
            };
            let datagram = &receive_buffer[..length];
            visit_datagram(datagram, |message| {
                if message.kind == NLMSG_NOOP {
                    return Ok(());
                }
                if message.kind == NLMSG_OVERRUN {
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        "rtnetlink reported receive overrun",
                    ));
                }
                if message.sequence != 0 {
                    if message.kind == NLMSG_ERROR {
                        return parse_error(message);
                    }
                    return Err(invalid_data("unexpected unsolicited rtnetlink reply"));
                }
                if message.kind == NLMSG_ERROR {
                    return parse_error(message);
                }
                if let Some(event) = parse_event(message.kind, message.payload)? {
                    state.apply(event)?;
                    changed = true;
                }
                Ok(())
            })?;
        }
        if changed {
            publish(state.observation());
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct NeighborKey {
    family: u8,
    index: i32,
    address: IpAddr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NextHop {
    index: i32,
    gateway: Option<IpAddr>,
    flags: u8,
    weight: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RouteBase {
    family: u8,
    table: u32,
    protocol: u8,
    scope: u8,
    route_type: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Route {
    base: RouteBase,
    metric: u32,
    next_hops: Vec<NextHop>,
    next_hop_id: Option<u32>,
}

#[derive(Clone, Debug)]
struct RouteSpec {
    base: RouteBase,
    metric: Option<u32>,
    next_hops: Option<Vec<NextHop>>,
    next_hop_id: Option<u32>,
}

impl RouteSpec {
    fn into_route(self) -> Route {
        let next_hops = self.next_hops.unwrap_or_else(|| {
            if self.next_hop_id.is_some() {
                Vec::new()
            } else {
                vec![NextHop {
                    index: 0,
                    gateway: None,
                    flags: 0,
                    weight: 0,
                }]
            }
        });
        Route {
            base: self.base,
            metric: self.metric.unwrap_or(0),
            next_hops,
            next_hop_id: self.next_hop_id,
        }
    }

    fn matches_delete(&self, route: &Route) -> bool {
        self.base == route.base
            && self.metric.is_none_or(|metric| metric == route.metric)
            && self
                .next_hops
                .as_ref()
                .is_none_or(|next_hops| next_hops == &route.next_hops)
            && self
                .next_hop_id
                .is_none_or(|id| route.next_hop_id == Some(id))
    }
}

#[derive(Default)]
struct State {
    links: HashMap<i32, bool>,
    routes: Vec<Route>,
    neighbors: HashMap<NeighborKey, u16>,
}

impl State {
    fn put_link(&mut self, index: i32, lower_up: bool) -> io::Result<()> {
        if index <= 0 {
            return Err(invalid_data("invalid rtnetlink interface index"));
        }
        if self.links.len() >= MAX_TRACKED_ROWS && !self.links.contains_key(&index) {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "rtnetlink link snapshot exceeded its bound",
            ));
        }
        self.links.insert(index, lower_up);
        Ok(())
    }

    fn put_route(&mut self, route: Route) -> io::Result<()> {
        if self.routes.iter().any(|existing| existing == &route) {
            return Ok(());
        }
        if self.routes.len() >= MAX_TRACKED_ROWS {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "rtnetlink default-route snapshot exceeded its bound",
            ));
        }
        self.routes.push(route);
        Ok(())
    }

    fn delete_route(&mut self, spec: RouteSpec) -> io::Result<()> {
        let has_base_candidate = self.routes.iter().any(|route| {
            route.base == spec.base
                && spec.metric.is_none_or(|metric| metric == route.metric)
        });
        let mut matches = self
            .routes
            .iter()
            .enumerate()
            .filter_map(|(index, route)| spec.matches_delete(route).then_some(index));
        let Some(index) = matches.next() else {
            if has_base_candidate {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "rtnetlink route deletion did not identify a baseline row",
                ));
            }
            // A notification for a route already absent from the dump is
            // harmless. The later kernel event remains authoritative.
            return Ok(());
        };
        if matches.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "ambiguous rtnetlink route deletion; rebaseline required",
            ));
        }
        self.routes.remove(index);
        Ok(())
    }

    fn put_neighbor(&mut self, key: NeighborKey, value: u16) -> io::Result<()> {
        if self.neighbors.len() >= MAX_TRACKED_ROWS && !self.neighbors.contains_key(&key) {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "rtnetlink neighbor snapshot exceeded its bound",
            ));
        }
        self.neighbors.insert(key, value);
        Ok(())
    }

    fn apply(&mut self, event: Event) -> io::Result<()> {
        match event {
            Event::LinkNew { index, lower_up } => self.put_link(index, lower_up),
            Event::LinkDelete { index } => {
                self.links.remove(&index);
                Ok(())
            }
            Event::RouteNew(route) => self.put_route(route),
            Event::RouteDelete(spec) => self.delete_route(spec),
            Event::NeighborNew { key, state } => self.put_neighbor(key, state),
            Event::NeighborDelete { key } => {
                self.neighbors.remove(&key);
                Ok(())
            }
        }
    }

    fn observation(&self) -> InternetObservation {
        if self.routes.is_empty() {
            return answer(
                "disconnected",
                "caduceus-stats-internet-netlink-no-default-route",
            );
        }
        let mut best_metrics = HashMap::<u8, u32>::new();
        for route in &self.routes {
            best_metrics
                .entry(route.base.family)
                .and_modify(|metric| *metric = (*metric).min(route.metric))
                .or_insert(route.metric);
        }
        let mut carrier_down = false;
        let mut neighbor_failed = false;
        for route in &self.routes {
            if best_metrics.get(&route.base.family) != Some(&route.metric) {
                continue;
            }
            if route.next_hops.is_empty() {
                carrier_down = true;
                continue;
            }
            for hop in &route.next_hops {
                if hop.flags & (RTNH_F_DEAD | RTNH_F_LINKDOWN) != 0
                    || hop.index <= 0
                    || self.links.get(&hop.index) != Some(&true)
                {
                    carrier_down = true;
                    continue;
                }
                if let Some(gateway) = hop.gateway {
                    let key = NeighborKey {
                        family: match gateway {
                            IpAddr::V4(_) => AF_INET_U8,
                            IpAddr::V6(_) => AF_INET6_U8,
                        },
                        index: hop.index,
                        address: gateway,
                    };
                    if self
                        .neighbors
                        .get(&key)
                        .is_some_and(|state| *state & NUD_FAILED != 0)
                    {
                        neighbor_failed = true;
                        continue;
                    }
                }
                // A usable path wins over any failed alternate, regardless of
                // the order in which route and neighbor events were received.
                return answer("connected", "");
            }
        }
        if carrier_down {
            answer(
                "disconnected",
                "caduceus-stats-internet-netlink-carrier-down",
            )
        } else if neighbor_failed {
            answer(
                "disconnected",
                "caduceus-stats-internet-netlink-neighbor-failed",
            )
        } else {
            answer("connected", "")
        }
    }
}

fn answer(status: &str, signal: &str) -> InternetObservation {
    InternetObservation {
        ts: now_ts(),
        status: Some(status.to_owned()),
        source: Some("netlink"),
        first_missing_signal: if signal.is_empty() {
            None
        } else {
            named_signal(signal)
        },
    }
}

#[derive(Debug)]
enum Event {
    LinkNew { index: i32, lower_up: bool },
    LinkDelete { index: i32 },
    RouteNew(Route),
    RouteDelete(RouteSpec),
    NeighborNew { key: NeighborKey, state: u16 },
    NeighborDelete { key: NeighborKey },
}

fn parse_event(kind: u16, payload: &[u8]) -> io::Result<Option<Event>> {
    match kind {
        RTM_NEWLINK => {
            let (index, lower_up) = parse_link(payload)?;
            Ok(Some(Event::LinkNew { index, lower_up }))
        }
        RTM_DELLINK => {
            let (index, _) = parse_link(payload)?;
            Ok(Some(Event::LinkDelete { index }))
        }
        RTM_NEWROUTE => Ok(parse_route(payload)?.map(|spec| Event::RouteNew(spec.into_route()))),
        RTM_DELROUTE => Ok(parse_route(payload)?.map(Event::RouteDelete)),
        RTM_NEWNEIGH => Ok(parse_neighbor(payload)?.map(|(key, state)| {
            Event::NeighborNew { key, state }
        })),
        RTM_DELNEIGH => Ok(parse_neighbor(payload)?.map(|(key, _)| Event::NeighborDelete { key })),
        _ => Ok(None),
    }
}

fn parse_link(payload: &[u8]) -> io::Result<(i32, bool)> {
    if payload.len() < IFINFO_LEN {
        return Err(invalid_data("short rtnetlink link message"));
    }
    let index = read_i32(&payload[4..8])?;
    if index <= 0 {
        return Err(invalid_data("invalid rtnetlink interface index"));
    }
    let flags = read_u32(&payload[8..12])?;
    // Validate the whole attribute stream even though this observer only needs
    // ifindex and IFF_LOWER_UP.
    let _ = parse_attributes(&payload[IFINFO_LEN..])?;
    Ok((index, flags & IFF_LOWER_UP != 0))
}

fn parse_route(payload: &[u8]) -> io::Result<Option<RouteSpec>> {
    if payload.len() < RTMSG_LEN {
        return Err(invalid_data("short rtnetlink route message"));
    }
    let family = payload[0];
    let destination_len = payload[1];
    let source_len = payload[2];
    let tos = payload[3];
    let table_byte = payload[4];
    let protocol = payload[5];
    let scope = payload[6];
    let route_type = payload[7];
    let flags = read_u32(&payload[8..12])?;
    let attributes = parse_attributes(&payload[RTMSG_LEN..])?;
    let table = match unique_attribute(&attributes, RTA_TABLE)? {
        Some(value) => read_u32(value)?,
        None => u32::from(table_byte),
    };
    if !matches!(family, AF_INET_U8 | AF_INET6_U8)
        || destination_len != 0
        || source_len != 0
        || tos != 0
        || table != RT_TABLE_MAIN
        || route_type != RTN_UNICAST
        || flags & RTM_F_CLONED != 0
    {
        return Ok(None);
    }
    let address_len = if family == AF_INET_U8 { 4 } else { 16 };
    let destination = unique_attribute(&attributes, RTA_DST)?;
    if let Some(value) = destination {
        if value.len() != address_len {
            return Err(invalid_data("invalid default-route destination attribute"));
        }
        if value.iter().any(|byte| *byte != 0) {
            return Ok(None);
        }
    }
    if let Some(value) = unique_attribute(&attributes, RTA_SRC)? {
        if !parse_ip(family, value)?.is_unspecified() {
            return Ok(None);
        }
    }

    let metric = unique_attribute(&attributes, RTA_PRIORITY)?
        .map(read_u32)
        .transpose()?;
    let output_index = unique_attribute(&attributes, RTA_OIF)?
        .map(read_u32)
        .transpose()?
        .map(|index| i32::try_from(index).map_err(|_| invalid_data("route interface index overflow")))
        .transpose()?;
    if output_index.is_some_and(|index| index <= 0) {
        return Err(invalid_data("invalid route interface index"));
    }
    let gateway = unique_attribute(&attributes, RTA_GATEWAY)?
        .map(|value| parse_ip(family, value))
        .transpose()?;
    let via = unique_attribute(&attributes, RTA_VIA)?
        .map(parse_via)
        .transpose()?;
    if gateway.is_some() && via.is_some() {
        return Err(invalid_data("route has both gateway and via attributes"));
    }
    let multipath = unique_attribute(&attributes, RTA_MULTIPATH)?
        .map(|value| parse_multipath(value, family))
        .transpose()?;
    let next_hop_id = unique_attribute(&attributes, RTA_NH_ID)?
        .map(read_u32)
        .transpose()?;
    if multipath.is_some()
        && (output_index.is_some() || gateway.is_some() || via.is_some() || next_hop_id.is_some())
    {
        return Err(invalid_data("ambiguous rtnetlink multipath route"));
    }
    if next_hop_id.is_some()
        && (output_index.is_some() || gateway.is_some() || via.is_some())
    {
        return Err(invalid_data("ambiguous rtnetlink nexthop-id route"));
    }
    let next_hops = if let Some(multipath) = multipath {
        Some(multipath)
    } else if let Some(index) = output_index {
        Some(vec![NextHop {
            index,
            gateway: gateway.or(via),
            flags: 0,
            weight: 0,
        }])
    } else if gateway.is_some() || via.is_some() {
        Some(vec![NextHop {
            index: 0,
            gateway: gateway.or(via),
            flags: 0,
            weight: 0,
        }])
    } else if next_hop_id.is_some() {
        Some(Vec::new())
    } else {
        None
    };
    Ok(Some(RouteSpec {
        base: RouteBase {
            family,
            table,
            protocol,
            scope,
            route_type,
        },
        metric,
        next_hops,
        next_hop_id,
    }))
}

fn parse_multipath(bytes: &[u8], family: u8) -> io::Result<Vec<NextHop>> {
    let mut next_hops = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let remaining = bytes.len() - offset;
        if remaining < 8 {
            if bytes[offset..].iter().all(|byte| *byte == 0) {
                break;
            }
            return Err(invalid_data("short rtnetlink multipath record"));
        }
        let length = usize::from(read_u16(&bytes[offset..offset + 2])?);
        if length < 8 || length > remaining {
            return Err(invalid_data("invalid rtnetlink multipath length"));
        }
        let flags = bytes[offset + 2];
        let weight = bytes[offset + 3];
        let index = read_i32(&bytes[offset + 4..offset + 8])?;
        if index <= 0 {
            return Err(invalid_data("invalid multipath interface index"));
        }
        let attributes = parse_attributes(&bytes[offset + 8..offset + length])?;
        let gateway = unique_attribute(&attributes, RTA_GATEWAY)?
            .map(|value| parse_ip(family, value))
            .transpose()?;
        let via = unique_attribute(&attributes, RTA_VIA)?
            .map(parse_via)
            .transpose()?;
        if gateway.is_some() && via.is_some() {
            return Err(invalid_data("multipath entry has gateway and via"));
        }
        next_hops.push(NextHop {
            index,
            gateway: gateway.or(via),
            flags,
            weight,
        });
        if next_hops.len() > MAX_TRACKED_ROWS {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "rtnetlink multipath entry exceeded its bound",
            ));
        }
        let aligned = length
            .checked_add(3)
            .ok_or_else(|| invalid_data("multipath length overflow"))?
            & !3;
        if aligned > remaining {
            if length == remaining {
                break;
            }
            if bytes[offset + length..].iter().all(|byte| *byte == 0) {
                break;
            }
            return Err(invalid_data("invalid multipath padding"));
        }
        offset += aligned;
    }
    if next_hops.is_empty() {
        return Err(invalid_data("empty rtnetlink multipath route"));
    }
    Ok(next_hops)
}

fn parse_neighbor(payload: &[u8]) -> io::Result<Option<(NeighborKey, u16)>> {
    if payload.len() < NDMSG_LEN {
        return Err(invalid_data("short rtnetlink neighbor message"));
    }
    let family = payload[0];
    let attributes = parse_attributes(&payload[NDMSG_LEN..])?;
    if !matches!(family, AF_INET_U8 | AF_INET6_U8) {
        return Ok(None);
    }
    let index = read_i32(&payload[4..8])?;
    if index <= 0 {
        return Err(invalid_data("invalid neighbor interface index"));
    }
    let Some(destination) = unique_attribute(&attributes, NDA_DST)? else {
        return Err(invalid_data("IP neighbor message missing destination"));
    };
    let address = parse_ip(family, destination)?;
    let state = read_u16(&payload[8..10])?;
    Ok(Some((
        NeighborKey {
            family,
            index,
            address,
        },
        state,
    )))
}

fn parse_via(bytes: &[u8]) -> io::Result<IpAddr> {
    if bytes.len() < 2 {
        return Err(invalid_data("short rtnetlink via attribute"));
    }
    let family = read_u16(&bytes[..2])?;
    match family {
        value if value == libc::AF_INET as u16 => parse_ip(AF_INET_U8, &bytes[2..]),
        value if value == libc::AF_INET6 as u16 => parse_ip(AF_INET6_U8, &bytes[2..]),
        _ => Err(invalid_data("unsupported rtnetlink via address family")),
    }
}

fn parse_ip(family: u8, bytes: &[u8]) -> io::Result<IpAddr> {
    match family {
        AF_INET_U8 if bytes.len() == 4 => Ok(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        AF_INET6_U8 if bytes.len() == 16 => {
            let address: [u8; 16] = bytes
                .try_into()
                .map_err(|_| invalid_data("invalid IPv6 rtnetlink address"))?;
            Ok(IpAddr::V6(Ipv6Addr::from(address)))
        }
        AF_INET_U8 | AF_INET6_U8 => Err(invalid_data("invalid rtnetlink address length")),
        _ => Err(invalid_data("unsupported rtnetlink address family")),
    }
}

fn parse_attributes(bytes: &[u8]) -> io::Result<Vec<(u16, &[u8])>> {
    let mut attributes = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let remaining = bytes.len() - offset;
        if remaining < 4 {
            if bytes[offset..].iter().all(|byte| *byte == 0) {
                break;
            }
            return Err(invalid_data("short rtnetlink attribute header"));
        }
        let length = usize::from(read_u16(&bytes[offset..offset + 2])?);
        let kind = read_u16(&bytes[offset + 2..offset + 4])? & RTA_TYPE_MASK;
        if length < 4 || length > remaining {
            return Err(invalid_data("invalid rtnetlink attribute length"));
        }
        attributes.push((kind, &bytes[offset + 4..offset + length]));
        let aligned = length
            .checked_add(3)
            .ok_or_else(|| invalid_data("rtnetlink attribute length overflow"))?
            & !3;
        if aligned > remaining {
            if length == remaining {
                break;
            }
            if bytes[offset + length..].iter().all(|byte| *byte == 0) {
                break;
            }
            return Err(invalid_data("invalid rtnetlink attribute padding"));
        }
        offset += aligned;
    }
    Ok(attributes)
}

fn unique_attribute<'a>(attributes: &[(u16, &'a [u8])], kind: u16) -> io::Result<Option<&'a [u8]>> {
    let mut found = None;
    for (attribute_kind, value) in attributes {
        if *attribute_kind == kind {
            if found.is_some() {
                return Err(invalid_data("duplicate rtnetlink attribute"));
            }
            found = Some(*value);
        }
    }
    Ok(found)
}

fn read_u16(bytes: &[u8]) -> io::Result<u16> {
    let value: [u8; 2] = bytes
        .try_into()
        .map_err(|_| invalid_data("short rtnetlink u16"))?;
    Ok(u16::from_ne_bytes(value))
}

fn read_u32(bytes: &[u8]) -> io::Result<u32> {
    let value: [u8; 4] = bytes
        .try_into()
        .map_err(|_| invalid_data("short rtnetlink u32"))?;
    Ok(u32::from_ne_bytes(value))
}

fn read_i32(bytes: &[u8]) -> io::Result<i32> {
    let value: [u8; 4] = bytes
        .try_into()
        .map_err(|_| invalid_data("short rtnetlink i32"))?;
    Ok(i32::from_ne_bytes(value))
}

fn write_u16(bytes: &mut [u8], value: u16) {
    bytes.copy_from_slice(&value.to_ne_bytes());
}

fn write_u32(bytes: &mut [u8], value: u32) {
    bytes.copy_from_slice(&value.to_ne_bytes());
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
