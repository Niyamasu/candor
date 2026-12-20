//! The protocol between Candor and the one-shot elevated helper (`candor-elevated`).
//!
//! One size-limited JSON request (schema version, a closed set of typed operations, unknown
//! fields rejected), one response, exit. The helper re-checks the exclusion list and the
//! protected-path policy itself, opens targets without following reparse points and compares
//! the file key with the confirmed plan before acting on that handle.

pub mod blocks;
pub mod catalogue;
pub mod handler;
pub mod mft_frames;
pub mod protocol;
pub mod recovery_ops;

pub use catalogue::{DISK_CLEANUP_PROFILE, disk_cleanup_handler, is_allowed};
pub use handler::{HelperDeps, PeerCheck, SecurityWriter, StateFlagsStore, handle_request};
pub use protocol::{
    BlockServeSource, ElevatedOperation, ElevatedOutcome, ElevatedRequest, ElevatedResponse,
    MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, PROTOCOL_VERSION, ProtocolError, RefusalReason,
    decode_request, decode_response, encode_request, encode_response,
};
