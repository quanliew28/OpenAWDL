//! A small AirDrop application-protocol proof of concept.
//!
//! It runs `/Discover`, `/Ask` and `/Upload` over TLS on a scoped IPv6
//! address, such as the `awdl0` link-local address the lab brings up. The
//! protocol core, TLS identity and sandboxed CPIO extraction come from
//! [`owly_airdrop`] (MIT); this crate adds a CLI, interactive consent,
//! progress, cancellation, limits and SHA-256 reporting.
//!
//! It is Everyone-mode only: no Apple identity, no contacts-only
//! impersonation, and no Bluetooth wake-up. Discovery uses the shared
//! [`awdl_mdns`] browser on `awdl0`; a BLE advertiser is started separately
//! by the caller and is not coupled to this crate.

pub mod addr;
pub mod consent;
pub mod receiver;
pub mod sender;
pub mod staging;
pub mod storage;

/// Installs rustls's ring crypto provider once per process. The protocol
/// library deliberately leaves the choice to its application. Safe to call
/// repeatedly.
#[allow(deprecated)] // ring is the provider that cross-builds for Android.
pub fn install_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
