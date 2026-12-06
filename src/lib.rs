//! Vault as a library: used by the program itself, the tests and the fuzzers.
pub mod cli;
pub mod crypto;
pub mod crypto3;
#[cfg(feature = "gui")]
pub mod gui;
pub mod index;
pub mod keys;
pub mod ops;
pub mod pack;
pub mod recovery;
pub mod scratch;
pub mod secure;
pub mod serpent;
pub mod thumbs;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod timing_tests;
#[cfg(test)]
mod attack_tests;
