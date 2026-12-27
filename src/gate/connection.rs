//! Connection identity and the locality predicate shared by both listeners.
use axum::{body::Body, extract::connect_info::ConnectInfo, http::Request};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionInfo {
    Tcp(SocketAddr),
    Unix { uid: u32, gid: u32, pid: u32 },
}
impl std::fmt::Display for ConnectionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(a) => write!(f, "{a}"),
            Self::Unix { uid, gid, pid } => write!(f, "unix(uid={uid},gid={gid},pid={pid})"),
        }
    }
}
impl ConnectionInfo {
    pub(crate) fn pin_peer_key(self) -> String {
        match self {
            Self::Tcp(address) => address.ip().to_canonical().to_string(),
            Self::Unix { .. } => "local".to_owned(),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct TcpLocalIp(pub(super) Option<IpAddr>);

pub(super) fn request_connection(request: &Request<Body>) -> Option<ConnectionInfo> {
    request
        .extensions()
        .get::<ConnectInfo<ConnectionInfo>>()
        .map(|info| info.0)
}

pub(super) fn is_local_connection(request: &Request<Body>) -> bool {
    extensions_are_local(request.extensions())
}

pub(crate) fn extensions_are_local(extensions: &axum::http::Extensions) -> bool {
    match extensions.get::<ConnectInfo<ConnectionInfo>>().map(|info| info.0) {
        Some(ConnectionInfo::Unix { .. }) => true,
        Some(ConnectionInfo::Tcp(peer)) => {
            let peer = peer.ip().to_canonical();
            peer.is_loopback()
                || extensions
                    .get::<TcpLocalIp>()
                    .and_then(|local| local.0)
                    .is_some_and(|local| local.to_canonical() == peer)
        }
        None => false,
    }
}
