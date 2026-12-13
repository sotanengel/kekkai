//! `kekkai`: generate and inspect a default-deny environment for AI agents
//! from a declarative manifest (`harness.yaml`).
//!
//! The binary in `main.rs` only collects the process environment and calls
//! [`app::run`]; everything else lives in this library so that tests can call
//! it directly.

pub mod app;
pub mod cli;
pub mod diagnostic;
pub mod exit_code;
pub mod manifest;
pub mod names;
pub mod rules;
