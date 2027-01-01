//! Reference cross-platform host bridges (Phase 6 `P6.3`–`P6.5`).

pub mod blender;
pub mod external;
pub mod faber;

#[cfg(test)]
mod tests;

pub use blender::{BlenderBridge, BlenderBridgeConfig};
pub use external::{
    ArgSchema, ExternalBinaryBridge, FlagRule, FlagValueRule, PositionalRule, discover_executable,
    validate_executable_file,
};
pub use faber::{
    FaberMockCall, FaberProjectInfo, FaberRenderRequest, FaberRenderResult, FaberRpcBridge,
    FaberRpcClient, FaberStatus, FaberTrackInfo, MockFaberRpcClient, default_faber_policy,
};
