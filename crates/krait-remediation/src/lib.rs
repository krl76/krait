//! Safe cache cleaner, disk hygiene analyzers, and remediation primitives for Krait.

pub mod atomic;
pub mod caches;
pub mod delete;
pub mod disk;
pub mod duplicates;
pub mod leftovers;
pub mod processes;
pub mod startup;
pub mod tamper;
