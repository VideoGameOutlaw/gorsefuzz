//! Gorsefuzz: a coverage-guided fuzzer for programs written in a small
//! instrumented language.

pub mod corpus;
pub mod coverage;
pub mod dedup;
pub mod fuzzer;
pub mod lang;
pub mod minimize;
pub mod mutate;
#[cfg(not(target_arch = "wasm32"))]
pub mod parallel;
pub mod redqueen;
pub mod rng;
pub mod targets;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use corpus::Schedule;
pub use fuzzer::{Config, CrashRecord, Fuzzer};
pub use lang::compiler::Program;
