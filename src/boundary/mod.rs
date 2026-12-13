//! Organisation / team boundary files and subset analysis (§3.2.7, §5.4).
//!
//! Engine choice (§11.4 / §13-9): finite-set pattern matching over the
//! enumerated capability set, plus condition and limit checks. Cedar `SymCC`
//! and a general SMT solver are deferred; analysis failure never counts as a
//! pass ([`HARNESS-E013`](crate::diagnostic::RuleId::BoundaryExceeded)).

mod check;
mod model;
mod parse;
mod pattern;

pub use self::check::{CheckOutcome, check};
pub use self::model::{Boundary, BoundaryLimits, Conditions, Counterexample};
pub use self::parse::parse;
