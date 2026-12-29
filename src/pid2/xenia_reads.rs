//! Read access to the validated guest register; never starts the launcher.
use std::sync::OnceLock;

type Units = Result<(i64, Vec<String>), String>;
pub(crate) struct XeniaReads {
    pub(crate) blob_guest_units: fn() -> Units,
    pub(crate) has_blob_guest: fn(&str) -> bool,
}

static READS: OnceLock<XeniaReads> = OnceLock::new();

pub(crate) fn install(reads: XeniaReads) {
    let _ = READS.set(reads);
}

pub(super) fn blob_guest_units() -> Units {
    let reads = READS.get().ok_or_else(|| "xenia-register-reader-unavailable".to_owned())?;
    (reads.blob_guest_units)()
}

pub(super) fn has_blob_guest(id: &str) -> bool {
    READS.get().is_some_and(|reads| (reads.has_blob_guest)(id))
}
