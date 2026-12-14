//! Web4 networking (spec 6 and 7).
//!
//! - [`proto`]: sync messages and the one framing used on every transport
//!   (4-byte big-endian length, then a CBOR message).
//! - [`lan`]: milestone-1 LAN transport — mDNS discovery (`_web4._tcp`) and TCP.
//! - [`sync`]: chain-head sync between two nodes over any [`proto::Channel`].
//!
//! Blocking I/O on plain threads: milestone 1 talks to a handful of LAN peers, so
//! an async runtime would add weight without adding anything.

pub mod lan;
pub mod proto;
pub mod sync;
