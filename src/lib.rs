//! `kekkai`: generate and inspect a default-deny environment for AI agents
//! from a declarative manifest (`harness.yaml`).
//!
//! The binary in `main.rs` only collects the process environment and calls
//! [`app::run`]; everything else lives in this library so that tests can call
//! it directly.

pub mod app;
pub mod approval_record;
pub mod backend;
pub mod boundary;
pub mod capability;
pub mod cli;
pub mod color;
pub mod commands;
pub mod diagnostic;
pub mod discover;
pub mod docs;
pub mod exit_code;
pub mod generate;
pub mod load;
pub mod manifest;
pub mod names;
pub mod output;
pub mod rules;
pub mod schema;
pub mod state;
pub mod suggest;
pub mod verify;
