//! `ws-core` — the pure, testable core of the UReCA client-side rogue-AP /
//! evil-twin detection study. No I/O, no radio, no transmitting: it defines
//! the client-observable feature schema, a hybrid expert-system decision rule,
//! and a RAIM position-consistency test with a provable false-alarm bound.
//!
//! The Mac GUI (`wireless-scope`) feeds it live probe data; the Android
//! collector mirrors [`schema::Sample`] so both produce one comparable dataset.
//!
//! Detection and analysis only — generating the rogue "attack" class is the
//! user's authorized-lab task and lives outside this codebase.

pub mod schema;
pub mod rules;
pub mod raim;

pub use raim::{Anchor, RaimResult};
pub use rules::{assess, Assessment, Evidence, Severity, SsidContext, Verdict};
pub use schema::{ProbeFeatures, Sample, ScanFeatures, Security, Label, Venue};
