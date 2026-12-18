//! # bv-admin
//!
//! The admin side of blindvault. Plaintext never travels on a command line: it comes from
//! `--file` or stdin. Private keys are refused if group/world-accessible.
#![forbid(unsafe_code)]

pub mod cmd;
pub mod config;

pub use cmd::*;
