//! Request and response types, their limits and their encoding.

use std::path::PathBuf;

use candor_os::startup::MAX_BOOT_EVENTS;
use candor_os::{
    BootEvent, FileKey, Message, OsCommand, ServiceStartConfig, TaskPath, TaskState, ToMessage,
    WideText,
};
use serde::{Deserialize, Serialize};

use crate::cleaning::{ItemId, PlanHash};

/// The protocol version both sides must speak.
pub const PROTOCOL_VERSION: u32 = 1;

/// The largest request the helper reads; anything longer is refused unread.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// The largest response the unelevated side reads.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// The longest service name, in UTF-16 units, the helper accepts (the Service Control
/// Manager's own limit is 256 characters).
pub const MAX_SERVICE_NAME_UNITS: usize = 256;

/// The longest task path, in UTF-16 units, the helper accepts.
pub const MAX_TASK_PATH_UNITS: usize = 4096;

/// The most boot events one request may ask for (the OS trait's own cap).
pub const MAX_REQUESTED_BOOT_EVENTS: u32 = 512;

/// The largest JSON list of boot events the helper puts in a response's output; JSON writes
/// each output byte as up to four characters, so this keeps a response under
/// [`MAX_RESPONSE_BYTES`].
pub const MAX_BOOT_EVENTS_JSON_BYTES: usize = 200 * 1024;

/// One request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElevatedRequest {
    /// Must equal [`PROTOCOL_VERSION`].
    pub schema_version: u32,
    /// The one operation.
    pub operation: ElevatedOperation,
} // End of struct ElevatedRequest.

/// The closed set of operations the helper performs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ElevatedOperation {
    /// Run one OS mechanism; the helper refuses any command not in its fixed catalogue.
    RunOsMechanism {
        /// The confirmed plan's hash.
        plan_hash: PlanHash,
        /// The plan item.
        item: ItemId,
        /// The exact command.
        command: OsCommand,
    },
    /// Run Disk Cleanup with only the confirmed handlers selected (`StateFlagsNNNN` saved,
    /// set, `cleanmgr /sagerun:NNNN`, then restored).
    RunDiskCleanup {
        /// The confirmed plan's hash.
        plan_hash: PlanHash,
        /// The plan item.
        item: ItemId,
        /// Handler key names under `VolumeCaches`.
        handlers: Vec<String>,
        /// The `/sagerun` profile number (0 to 9999).
        profile: u16,
    },
    /// Write back an owner or SACL that needs privileges, after a file-key match.
    RestoreSecurity {
        /// The restored file.
        #[serde(with = "crate::cleaning::wide_path")]
        path: PathBuf,
        /// The key recorded in the quarantine manifest, written as its `volume:fileid` hex text
        /// (an internally tagged enum cannot carry a `u128` through serde).
        #[serde(with = "file_key_text")]
        file_key: FileKey,
        /// The SDDL to apply.
        sddl: String,
    },
    /// Set one service's start configuration, only while it still equals `expected` (the
    /// helper re-reads it first; a different value is refused as drift).
    SetServiceStart {
        /// The confirmed plan's hash.
        plan_hash: PlanHash,
        /// The plan item.
        item: ItemId,
        /// The service name (exact UTF-16, at most [`MAX_SERVICE_NAME_UNITS`] units).
        service: WideText,
        /// The configuration the helper must find before it writes.
        #[serde(with = "strict_service_config")]
        expected: ServiceStartConfig,
        /// The configuration to write.
        #[serde(with = "strict_service_config")]
        new: ServiceStartConfig,
    },
    /// Enable or disable one scheduled task, only while its state still equals `expected`.
    SetTaskState {
        /// The confirmed plan's hash.
        plan_hash: PlanHash,
        /// The plan item.
        item: ItemId,
        /// The task path (exact UTF-16, at most [`MAX_TASK_PATH_UNITS`] units).
        task: TaskPath,
        /// The state the helper must find before it writes.
        expected: TaskState,
        /// The state to write.
        new: TaskState,
    },
    /// Read up to `max_events` boot-performance events (read-only; a standard user is refused
    /// by Windows). The events come back as JSON in the `Done` output.
    ReadBootEvents {
        /// How many events, newest first (1 to [`MAX_REQUESTED_BOOT_EVENTS`]).
        max_events: u32,
    },
    /// Open one block source read-only and serve aligned block reads over the pipe until the
    /// client ends the session (part H.2.5; frames in `elevation::blocks`). The parsers stay
    /// in the unelevated process.
    ServeBlockReads {
        /// What to open.
        source: BlockServeSource,
    },
    /// List the Volume Shadow Copy snapshots (admin; read-only).
    ListShadowCopies,
    /// Copy one file out of a snapshot to a new file on another volume (never overwrites).
    CopyFromShadowCopy {
        /// The snapshot device object (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`).
        shadow_device: WideText,
        /// The volume-relative path inside the snapshot.
        relative_path: WideText,
        /// The new file to create.
        #[serde(with = "crate::cleaning::wide_path")]
        destination: PathBuf,
    },
    /// Read one NTFS volume's `$MFT` read-only and stream metadata frames (part A10; frames in
    /// `elevation::mft_frames`).
    ScanMft {
        /// The volume GUID path.
        volume: WideText,
    },
} // End of enum ElevatedOperation.

/// The block source a `ServeBlockReads` request opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BlockServeSource {
    /// A live volume, by its volume GUID path (`\\?\Volume{...}\`).
    Volume {
        /// The volume GUID path.
        volume: WideText,
    },
    /// A VHD or VHDX file, attached read-only without a drive letter for the session.
    VirtualDisk {
        /// The image file.
        #[serde(with = "crate::cleaning::wide_path")]
        path: PathBuf,
    },
} // End of enum BlockServeSource.

/// One response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElevatedResponse {
    /// Always [`PROTOCOL_VERSION`].
    pub schema_version: u32,
    /// What happened.
    pub outcome: ElevatedOutcome,
} // End of struct ElevatedResponse.

/// What the helper did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ElevatedOutcome {
    /// Done; the tool's exit code and output when one ran.
    Done {
        /// The exit code.
        exit_code: Option<i32>,
        /// The tool's standard output (bounded by [`MAX_RESPONSE_BYTES`]).
        stdout: Vec<u8>,
    },
    /// Refused before acting.
    Refused {
        /// Why.
        reason: RefusalReason,
    },
    /// Tried and failed.
    Failed {
        /// The OS error code.
        os_code: Option<i32>,
    },
} // End of enum ElevatedOutcome.

/// Why the helper refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum RefusalReason {
    /// Not a known operation, or unknown fields.
    UnknownOperation,
    /// Longer than [`MAX_REQUEST_BYTES`].
    Oversized,
    /// Another protocol version.
    BadSchemaVersion,
    /// The pipe peer is not the expected process.
    WrongClient,
    /// The file key of the target differs from the request's.
    FileKeyMismatch,
    /// The target is in the protected-path policy.
    Protected,
    /// The target is on the exclusion list.
    Excluded,
    /// The command is not in the helper's catalogue.
    CommandNotInCatalogue,
    /// The value changed since the plan was built; nothing was written.
    Drifted,
    /// A name, path or count in the request is outside its limit.
    OutOfRange,
} // End of enum RefusalReason.

/// A protocol failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// The message is larger than its limit.
    #[error("message of {size} bytes exceeds the limit of {limit}")]
    Oversized {
        /// The size seen.
        size: usize,
        /// The limit.
        limit: usize,
    },
    /// The bytes are not a valid message (unknown operation or field included).
    #[error("message is not valid: {0}")]
    Invalid(String),
    /// Another protocol version.
    #[error("protocol version {0} is not supported")]
    BadSchemaVersion(u32),
    /// The helper refused.
    #[error("the elevated helper refused: {0:?}")]
    Refused(RefusalReason),
} // End of enum ProtocolError.

impl ToMessage for ProtocolError {
    fn to_message(&self) -> Message {
        match self {
            Self::Oversized { size, limit } => Message::new("elevated-error-oversized")
                .with_arg("size", u64::try_from(*size).unwrap_or(u64::MAX))
                .with_arg("limit", u64::try_from(*limit).unwrap_or(u64::MAX)),
            Self::Invalid(_) => Message::new("elevated-error-invalid"),
            Self::BadSchemaVersion(found) => {
                Message::new("elevated-error-bad-schema-version").with_arg("found", *found)
            }
            Self::Refused(RefusalReason::Drifted) => Message::new("elevated-error-refused-drifted"),
            Self::Refused(RefusalReason::OutOfRange) => {
                Message::new("elevated-error-refused-out-of-range")
            }
            Self::Refused(reason) => {
                Message::new("elevated-error-refused").with_arg("reason", refusal_selector(*reason))
            }
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for ProtocolError.

/// The Fluent selector key of a refusal reason.
fn refusal_selector(reason: RefusalReason) -> &'static str {
    match reason {
        RefusalReason::UnknownOperation => "unknown-operation",
        RefusalReason::Oversized => "oversized",
        RefusalReason::BadSchemaVersion => "bad-schema-version",
        RefusalReason::WrongClient => "wrong-client",
        RefusalReason::FileKeyMismatch => "file-key-mismatch",
        RefusalReason::Protected => "protected",
        RefusalReason::Excluded => "excluded",
        RefusalReason::CommandNotInCatalogue => "command-not-in-catalogue",
        RefusalReason::Drifted => "drifted",
        RefusalReason::OutOfRange => "out-of-range",
    } // End of match reason.
} // End of fn refusal_selector.

/// Encodes a request.
///
/// # Errors
///
/// [`ProtocolError::Invalid`] when encoding fails, [`ProtocolError::Oversized`] past the limit.
pub fn encode_request(request: &ElevatedRequest) -> Result<Vec<u8>, ProtocolError> {
    encode(request, MAX_REQUEST_BYTES)
} // End of fn encode_request.

/// Decodes a request, checking the size before parsing and the version after.
///
/// # Errors
///
/// [`ProtocolError::Oversized`], [`ProtocolError::Invalid`] or
/// [`ProtocolError::BadSchemaVersion`].
pub fn decode_request(bytes: &[u8]) -> Result<ElevatedRequest, ProtocolError> {
    let request: ElevatedRequest = decode(bytes, MAX_REQUEST_BYTES)?;

    check_version(request.schema_version)?;
    Ok(request)
} // End of fn decode_request.

/// Encodes a response.
///
/// # Errors
///
/// [`ProtocolError::Invalid`] when encoding fails, [`ProtocolError::Oversized`] past the limit.
pub fn encode_response(response: &ElevatedResponse) -> Result<Vec<u8>, ProtocolError> {
    encode(response, MAX_RESPONSE_BYTES)
} // End of fn encode_response.

/// Decodes a response.
///
/// # Errors
///
/// [`ProtocolError::Oversized`], [`ProtocolError::Invalid`] or
/// [`ProtocolError::BadSchemaVersion`].
pub fn decode_response(bytes: &[u8]) -> Result<ElevatedResponse, ProtocolError> {
    let response: ElevatedResponse = decode(bytes, MAX_RESPONSE_BYTES)?;

    check_version(response.schema_version)?;
    Ok(response)
} // End of fn decode_response.

/// Serializes `value` and checks the size limit.
fn encode<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, ProtocolError> {
    let bytes: Vec<u8> =
        serde_json::to_vec(value).map_err(|error| ProtocolError::Invalid(error.to_string()))?;
    let is_too_large = bytes.len() > limit;

    if is_too_large {
        return Err(ProtocolError::Oversized {
            size: bytes.len(),
            limit,
        });
    } // End of if is_too_large.

    Ok(bytes)
} // End of fn encode.

/// Checks the size limit, then parses.
fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8], limit: usize) -> Result<T, ProtocolError> {
    let is_too_large = bytes.len() > limit;

    if is_too_large {
        return Err(ProtocolError::Oversized {
            size: bytes.len(),
            limit,
        });
    } // End of if is_too_large.

    serde_json::from_slice(bytes).map_err(|error| ProtocolError::Invalid(error.to_string()))
} // End of fn decode.

/// Refuses other protocol versions.
fn check_version(found: u32) -> Result<(), ProtocolError> {
    let is_supported = found == PROTOCOL_VERSION;

    if is_supported {
        Ok(())
    } else {
        Err(ProtocolError::BadSchemaVersion(found))
    } // End of if is_supported.
} // End of fn check_version.

/// The request that reads up to `max_events` boot events through the helper (capped at
/// [`MAX_REQUESTED_BOOT_EVENTS`]).
#[must_use]
pub fn boot_events_request(max_events: u32) -> ElevatedRequest {
    let capped: u32 = max_events.min(MAX_REQUESTED_BOOT_EVENTS);

    ElevatedRequest {
        schema_version: PROTOCOL_VERSION,
        operation: ElevatedOperation::ReadBootEvents { max_events: capped },
    }
} // End of fn boot_events_request.

/// Encodes boot events as the JSON the helper puts in a `Done` output, dropping the oldest
/// events (the list is newest first) until it fits [`MAX_BOOT_EVENTS_JSON_BYTES`].
///
/// # Errors
///
/// [`ProtocolError::Invalid`] when the events cannot be encoded.
pub fn encode_boot_events(events: &[BootEvent]) -> Result<Vec<u8>, ProtocolError> {
    let mut kept: usize = events.len().min(MAX_BOOT_EVENTS);

    loop {
        let slice: &[BootEvent] = events.get(..kept).unwrap_or_default();
        let bytes: Vec<u8> =
            serde_json::to_vec(slice).map_err(|error| ProtocolError::Invalid(error.to_string()))?;
        let fits = bytes.len() <= MAX_BOOT_EVENTS_JSON_BYTES;

        if fits {
            break Ok(bytes);
        } // End of if fits.

        // Halving advances the state every pass; an empty list always fits, so it ends.
        kept /= 2;
    } // End of loop shrink.
} // End of fn encode_boot_events.

/// Decodes the boot events of a `Done` output, refusing more than [`MAX_BOOT_EVENTS`].
///
/// # Errors
///
/// [`ProtocolError::Oversized`] past [`MAX_BOOT_EVENTS_JSON_BYTES`] or [`MAX_BOOT_EVENTS`]
/// events, [`ProtocolError::Invalid`] for bytes that are not an event list.
pub fn decode_boot_events(bytes: &[u8]) -> Result<Vec<BootEvent>, ProtocolError> {
    let events: Vec<BootEvent> = decode(bytes, MAX_BOOT_EVENTS_JSON_BYTES)?;
    let is_too_many = events.len() > MAX_BOOT_EVENTS;

    if is_too_many {
        return Err(ProtocolError::Oversized {
            size: events.len(),
            limit: MAX_BOOT_EVENTS,
        });
    } // End of if is_too_many.

    Ok(events)
} // End of fn decode_boot_events.

/// Serde of a [`ServiceStartConfig`] that refuses unknown fields (the OS type itself accepts
/// them).
mod strict_service_config {
    use candor_os::{ServiceStartConfig, ServiceStartType};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// The strict mirror of [`ServiceStartConfig`].
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Strict {
        /// The start type.
        start_type: ServiceStartType,
        /// The delayed-start flag.
        delayed_auto_start: bool,
    } // End of struct Strict.

    /// Writes the configuration's two fields.
    pub(super) fn serialize<S: Serializer>(
        config: &ServiceStartConfig,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let strict = Strict {
            start_type: config.start_type,
            delayed_auto_start: config.delayed_auto_start,
        };

        strict.serialize(serializer)
    } // End of fn serialize.

    /// Reads exactly the two fields.
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ServiceStartConfig, D::Error> {
        let strict: Strict = Strict::deserialize(deserializer)?;

        Ok(ServiceStartConfig {
            start_type: strict.start_type,
            delayed_auto_start: strict.delayed_auto_start,
        })
    } // End of fn deserialize.
} // End of mod strict_service_config.

/// Serde of a [`FileKey`] as its display text (`volume:fileid` in hex).
mod file_key_text {
    use candor_os::FileKey;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Writes the key's display text.
    pub(super) fn serialize<S: Serializer>(
        key: &FileKey,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(key)
    } // End of fn serialize.

    /// Parses the key's display text.
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<FileKey, D::Error> {
        let text: String = String::deserialize(deserializer)?;

        crate::cleaning::exclusions::parse_file_key(&text).map_err(serde::de::Error::custom)
    } // End of fn deserialize.
} // End of mod file_key_text.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_request_is_refused_before_parsing() {
        let bytes: Vec<u8> = vec![b' '; MAX_REQUEST_BYTES + 1];

        assert!(matches!(
            decode_request(&bytes),
            Err(ProtocolError::Oversized { .. })
        ));
    } // End of fn oversized_request_is_refused_before_parsing.

    #[test]
    fn restore_security_round_trips_a_full_128_bit_key() {
        let request = ElevatedRequest {
            schema_version: PROTOCOL_VERSION,
            operation: ElevatedOperation::RestoreSecurity {
                path: PathBuf::from(r"D:\x"),
                file_key: FileKey {
                    volume: candor_os::VolumeSerial(u64::MAX),
                    file: candor_os::FileId(u128::MAX - 5),
                },
                sddl: "D:".to_owned(),
            },
        };
        let bytes: Vec<u8> = encode_request(&request).unwrap();

        assert_eq!(decode_request(&bytes).unwrap(), request);
    } // End of fn restore_security_round_trips_a_full_128_bit_key.

    #[test]
    fn unknown_operation_is_refused() {
        let bytes: &[u8] = br#"{"schema_version":1,"operation":{"op":"format-disk"}}"#;

        assert!(matches!(
            decode_request(bytes),
            Err(ProtocolError::Invalid(_))
        ));
    } // End of fn unknown_operation_is_refused.
} // End of mod tests.
