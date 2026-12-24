//! The service runs as SYSTEM and any program of the user can reach the pipe, so all input is treated as hostile.

#[cfg(windows)]
pub mod client;
#[cfg(windows)]
pub mod pipe;
pub mod protocol;
