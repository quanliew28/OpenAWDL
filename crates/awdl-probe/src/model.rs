//! Report vocabulary: raw observations, capability assessments and evidence levels.

use serde::Serialize;

/// Result of reading one fact from the target.
///
/// A failure to read is never collapsed into "absent": a permission error or a
/// missing utility says nothing about the hardware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", content = "detail", rename_all = "snake_case")]
pub enum Outcome {
    /// The fact was read; the string is its (sanitised) value.
    Value(String),
    /// The read succeeded and the thing does not exist or is not set.
    Absent,
    /// The read was refused (DAC or SELinux).
    PermissionDenied,
    /// The tool needed to read it is not installed on the target.
    UtilityUnavailable,
    /// Anything else went wrong; the string says what.
    Failed(String),
}

/// One raw fact, with the command or source that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Observation {
    /// Section the fact belongs to, such as `device` or `driver`.
    pub section: &'static str,
    /// Stable identifier within the section.
    pub key: String,
    /// What was found.
    #[serde(flatten)]
    pub outcome: Outcome,
    /// How it was obtained, so the reading can be reproduced by hand.
    pub source: String,
}

/// Radio capabilities AWDL depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[allow(missing_docs)] // The names are the documentation; see research/capability-matrix.md.
pub enum Capability {
    MonitorRx,
    ManagementFrameTx,
    ManagementFrameRx,
    RawDataFrameTx,
    RawDataFrameRx,
    TxCompletion,
    TxAcknowledgement,
    RemainOnChannel,
    ChannelSwitch,
    ConcurrentInterfaces,
    HardwareTimestamp,
    /// The driver command set Google's Mosey daemon uses for AWDL
    /// (`ART_SET_CHAN`, `ART_BSSID`, ...), i.e. a vendor AWDL offload.
    MoseyDriverCommands,
}

/// Assessment of a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Status {
    Supported,
    Unsupported,
    PermissionDenied,
    UtilityUnavailable,
    NotExposed,
    NotTested,
    Unknown,
}

/// Strength of the evidence behind an assessment.
///
/// Levels are kinds of evidence, not a pipeline: a capability need not pass
/// through every lower level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Evidence {
    /// Not investigated.
    E0,
    /// Source-level (or binary-level) evidence.
    E1,
    /// Advertised by the driver.
    E2,
    /// A runtime API or the driver reported success.
    E3,
    /// Independently observed over the air.
    E4,
    /// Interoperated with a peer.
    E5,
    /// Reproducible end to end.
    E6,
}

/// What this probe concludes about one capability, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Assessment {
    /// The capability assessed.
    pub capability: Capability,
    /// The conclusion.
    pub status: Status,
    /// How strong the basis for the conclusion is.
    pub evidence: Evidence,
    /// The facts the conclusion rests on.
    pub basis: String,
}

impl Assessment {
    /// An assessment that this read-only probe cannot make.
    pub fn not_tested(capability: Capability, basis: impl Into<String>) -> Self {
        Self {
            capability,
            status: Status::NotTested,
            evidence: Evidence::E0,
            basis: basis.into(),
        }
    }
}

/// The complete, sanitised output of a probe run.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Format version of this structure.
    pub schema: u32,
    /// Name and version of the tool that produced it.
    pub tool: &'static str,
    /// How the target was reached: `adb` or `local`.
    pub transport: &'static str,
    /// Raw facts.
    pub observations: Vec<Observation>,
    /// Conclusions drawn from them.
    pub capabilities: Vec<Assessment>,
}
