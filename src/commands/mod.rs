//! Subcommands, as functions that return report data.
//!
//! Rendering the data is [`crate::output`]'s job.

pub mod apply;
pub mod init;
pub mod plan;
pub mod rollback;
pub mod status;
pub mod validate;
pub mod verify;
