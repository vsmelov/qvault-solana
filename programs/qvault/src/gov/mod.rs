//! Quantum-safe, timelocked program governance (SPEC-qvault-solana-v1 §6).
//!
//! The program's upgrade authority is the `gov_authority` PDA, not an Ed25519
//! key. Upgrades, key rotation and closing therefore need an SLH-DSA
//! (FIPS 205) signature by the governance key, and then wait out a public
//! delay ([`crate::constants::GOV_DELAY_SECS`]) before anyone can execute them.
//!
//! | module | topic |
//! |---|---|
//! | [`state`] | `GovState` and `PendingAction` layouts |
//! | [`digest`] | the signed governance digest (SPEC §6.3, §6.4) |
//! | [`loader`] | BPF Upgradeable Loader parsing and CPIs |
//! | [`auth`] | buffer + signature + nonce flow shared by every signed action |

pub mod auth;
pub mod digest;
pub mod loader;
pub mod state;
