//! Cross-platform process-tree supervision, transparent NDJSON message envelope, and bounded `stderr` ring.

pub mod channel;
pub mod error;
pub mod logs;
pub mod manager;
pub mod materialize;
pub mod process;
pub mod runtime;
pub mod traits;

pub use channel::{ChannelConfig, ChannelHandle, GlobalWaiterBudget};
pub use error::SessionError;
pub use ipab_protocol::ABI_VERSION;
pub use logs::LogRing;
pub use manager::{SessionConfig, SessionManager};
pub use materialize::{
    materialize_readonly, validate_entry_path, validate_program_entries, MaterializedWorkspace,
};
pub use process::{SpawnSpec, SupervisedProcess, ENV_IPAB_ENDPOINT};
pub use runtime::{
    discover_and_validate_node, node_binary_filename, parse_node_version, validate_node_binary,
    NodeDiscoveryConfig, NodeDiscoverySource, NodeRuntimeError, NodeVersion, ResolvedNodeRuntime,
    ENV_IPAB_NODE_BIN, MIN_NODE_MAJOR_VERSION,
};
pub use traits::{
    BoxFuture, ClosureGuard, LaunchTrustAuthorizer, LaunchTrustGuard, PreparedProgram,
    ProgramEntry, ProgramEntryKind, ProgramMaterializer, SessionEvent, SessionEventSink,
};
