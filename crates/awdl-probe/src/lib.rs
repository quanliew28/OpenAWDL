//! Read-only probe of the Wi-Fi capabilities AWDL depends on.
//!
//! The probe reads build properties, sysfs, driver configuration and the
//! nl80211 wiphy description. It never changes device state and never
//! transmits: every conclusion it draws is at most evidence level E2.

pub mod model;
pub use awdl_nl80211 as nl80211;
pub mod probe;
pub mod sanitize;
pub mod shell;
