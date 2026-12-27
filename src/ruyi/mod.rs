//! Ruyi's MAC-keyed roster, peer observations, and derived agreement.

pub(crate) mod gateway;
mod peers;
mod perspectives;
mod roster;
mod stream;
mod trust;

use crate::{error::CaduceusError, gate::ApiErrorBody};
use axum::{http::StatusCode, Json};

pub(crate) use peers::{
    fetch_peer, fetch_peer_stats, gateway_kea_candidates, local_stats_on_worker, normalized_mac,
    peer_probe_port, post_peer, response_json_200, valid_peer_beam, MAX_PEER_RESPONSE_BYTES,
    PEER_BEAM_PATH, RUYI_PEER_TIMEOUT,
};
pub(crate) use roster::{
    current_identity, list_roster, local_stamp_sha, local_syzygy, put_row, remove_row,
    valid_hostname, RuyiRow,
};
pub(crate) use stream::{stream_roster, RUYI_STREAM_SWEEP_TIMEOUT};

// Carry the existing gate refusal intact, including failures originating in Beam.
pub(crate) type Failure = (StatusCode, Json<ApiErrorBody>);
pub(crate) fn error(status: StatusCode, signal: &'static str) -> Failure {
    crate::gate::api_error_from("ruyi", CaduceusError::refusal(status, signal))
}
