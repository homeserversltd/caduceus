pub mod error;
pub mod gate;
pub mod maintenance;
pub(crate) mod primitives;
pub mod protocol;
pub mod routes;
#[cfg(leaf_ruyi)]
mod ruyi;
pub mod shared;
pub mod stats;
#[cfg(leaf_pid2)]
pub mod pid2;
pub mod storage_categories;
pub mod crossings;
mod profile_id;

/// Start the composed Caduceus application.
pub fn run<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    primitives::install();
    routes::cli::run(args)
}
