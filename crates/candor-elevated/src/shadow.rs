//! Lists shadow copies and copies one file out of a snapshot (part H.2.2). Candor never creates,
//! deletes, reverts or resizes a snapshot: only `ShadowCopySource::list` and `copy_out` run.
//!
//! `ListShadowCopies` answers `Done` with the list in [`encode_shadow_list`]'s binary form.
//! `CopyFromShadowCopy` first confirms the device names a listed snapshot, then re-checks the
//! destination itself right before the copy (absolute local path, folder exists, file does not
//! exist, volume differs from the snapshot's original volume: rule 6, part H.2.5), and answers
//! `Done` with the bytes copied (`u64`, little-endian). A target that fails a check is refused
//! (`OutOfRange`) before anything is opened; a failed copy answers `Failed` with the OS code.
//! The copy stops when Candor's end of the pipe goes away.
//!
//! The copy itself runs under a [`CopyPolicy`]: the source must stay inside the snapshot and be
//! readable by the unelevated caller (the pipe server's token), and the destination folder is
//! held by handle with no reparse point in its path. Right before the file is created, the
//! folder's final path is checked again ([`FinalDestinationCheck`]): not protected, not
//! excluded, and every check of `check_copy_destination` on that final path.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use candor_core::cleaning::{ExclusionList, ExclusionQuery, ProtectedPaths};
use candor_core::elevation::recovery_ops::check_copy_destination;
use candor_core::elevation::{
    ElevatedOutcome, ElevatedResponse, MAX_RESPONSE_BYTES, PROTOCOL_VERSION, ProtocolError,
    RefusalReason,
};
use candor_os::{
    CancelToken, FileTime, OsError, ShadowCopy, ShadowCopySource, VolumeIdentityProbe, WideText,
};
use candor_os_windows::caller_access::CallerToken;
use candor_os_windows::known_folders::WindowsKnownFolders;
use candor_os_windows::pipe::PipeClient;
use candor_os_windows::shadow_copies::{CopyPolicy, DestinationCheck, WindowsShadowCopies};
use candor_os_windows::volume_identity::WindowsVolumeIdentity;

use crate::HelperExit;
use crate::session::{LoadError, load_exclusions};

/// The rule id a copy-out destination is looked up under in the exclusion list.
pub const COPY_OUT_RULE_ID: &str = "recover-shadow-copy";

/// The prefix of every snapshot device object.
const SHADOW_DEVICE_PREFIX: &str = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy";

/// The longest snapshot device text accepted, in UTF-16 units.
const MAX_SHADOW_DEVICE_UNITS: usize = 128;

/// How often the copy checks that Candor is still connected.
const WATCH_INTERVAL: Duration = Duration::from_millis(200);

/// The bytes of a list header (the entry count).
const LIST_HEADER_BYTES: usize = 4;

/// The fixed bytes of one list entry (creation time and three text lengths).
const LIST_ENTRY_FIXED_BYTES: usize = 8 + 3 * 2;

/// Answers a `ListShadowCopies` request with the snapshot list.
#[must_use]
pub fn serve_list(client: &PipeClient) -> HelperExit {
    let source = WindowsShadowCopies::new();
    let cancel = CancelToken::new();
    let answer: ElevatedResponse = list_response(&source, &cancel);

    crate::streams::send_response(client, &answer)
} // End of fn serve_list.

/// Answers a `CopyFromShadowCopy` request: copies `relative_path` out of `shadow_device` to the
/// new file `destination` on another volume.
#[must_use]
pub fn serve_copy(
    client: &PipeClient,
    shadow_device: &WideText,
    relative_path: &WideText,
    destination: &Path,
) -> HelperExit {
    let target = CopyTarget {
        shadow_device,
        relative_path,
        destination,
    };
    let loaded: Result<CopyParts, LoadError> = CopyParts::load(client.server_pid());
    let answer: ElevatedResponse = match loaded {
        Ok(parts) => watched_copy(client, &parts, &target),
        Err(error) => response(failed(error.os_code())),
    }; // End of match loaded.

    crate::streams::send_response(client, &answer)
} // End of fn serve_copy.

/// What a copy-out needs from the machine, loaded fresh for each request.
struct CopyParts {
    /// The unelevated caller (the pipe server's process), for the read-access check.
    caller: CallerToken,
    /// The protected-path policy.
    protected: ProtectedPaths,
    /// The user's exclusion list.
    exclusions: ExclusionList,
    /// Identifies the destination's volume.
    probe: WindowsVolumeIdentity,
} // End of struct CopyParts.

impl CopyParts {
    /// Loads the policy and the caller token of process `server_pid`.
    fn load(server_pid: u32) -> Result<Self, LoadError> {
        let known = WindowsKnownFolders::new();
        let protected: ProtectedPaths = ProtectedPaths::from_known_folders(&known)?;
        let exclusions: ExclusionList = load_exclusions(&known)?;
        let caller: CallerToken = CallerToken::of_process(server_pid)?;

        Ok(Self {
            caller,
            protected,
            exclusions,
            probe: WindowsVolumeIdentity::new(),
        })
    } // End of fn load.
} // End of impl CopyParts.

/// Runs the copy under the loaded policy while a watcher cancels it once Candor is gone.
fn watched_copy(
    client: &PipeClient,
    parts: &CopyParts,
    target: &CopyTarget<'_>,
) -> ElevatedResponse {
    let check = FinalDestinationCheck {
        protected: &parts.protected,
        exclusions: &parts.exclusions,
        probe: &parts.probe,
    };
    let policy = CopyPolicy {
        caller: &parts.caller,
        destination: &check,
    };
    let source = WindowsShadowCopies::for_copy(policy);
    let cancel = CancelToken::new();
    let finished = AtomicBool::new(false);

    std::thread::scope(|scope| {
        scope.spawn(|| watch_server(client, &cancel, &finished));

        let answer: ElevatedResponse = copy_response(&source, &parts.probe, target, &cancel);

        // Release pairs with the watcher's Acquire load; the flag only ends its loop.
        finished.store(true, Ordering::Release);
        answer
    }) // End of scope watcher.
} // End of fn watched_copy.

/// The check run on the destination's final path (resolved by the held folder handle) right
/// before the file is created: not protected, not excluded, and every check of
/// `check_copy_destination` (local absolute path, name free, folder present, another volume
/// than the snapshot's).
pub struct FinalDestinationCheck<'a> {
    /// The protected-path policy.
    pub protected: &'a ProtectedPaths,
    /// The user's exclusion list.
    pub exclusions: &'a ExclusionList,
    /// Identifies the destination's volume.
    pub probe: &'a dyn VolumeIdentityProbe,
} // End of struct FinalDestinationCheck.

impl std::fmt::Debug for FinalDestinationCheck<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FinalDestinationCheck")
            .field("protected", self.protected)
            .field("exclusions", self.exclusions)
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for FinalDestinationCheck.

impl DestinationCheck for FinalDestinationCheck<'_> {
    fn allows(&self, shadow: &ShadowCopy, final_destination: &Path) -> bool {
        let is_unprotected = self.protected.check(final_destination).is_ok();
        let is_excluded = is_unprotected && self.is_excluded(final_destination);
        let is_allowed_place = is_unprotected && !is_excluded;

        is_allowed_place
            && check_copy_destination(final_destination, &shadow.original_volume, self.probe)
                .is_ok()
    } // End of fn allows.
} // End of impl DestinationCheck for FinalDestinationCheck.

impl FinalDestinationCheck<'_> {
    /// True when the exclusion list covers `final_destination`.
    fn is_excluded(&self, final_destination: &Path) -> bool {
        let query = ExclusionQuery {
            path: final_destination,
            file_key: None,
            rule_id: COPY_OUT_RULE_ID,
        };

        self.exclusions.excludes(&query)
    } // End of fn is_excluded.
} // End of impl FinalDestinationCheck.

/// What a copy-out request names.
#[derive(Debug, Clone, Copy)]
pub struct CopyTarget<'a> {
    /// The snapshot device object.
    pub shadow_device: &'a WideText,
    /// The volume-relative path inside the snapshot.
    pub relative_path: &'a WideText,
    /// The new file to create.
    pub destination: &'a Path,
} // End of struct CopyTarget.

/// The response to a list request: `Done` with the encoded list, or `Failed`.
#[must_use]
pub fn list_response(source: &dyn ShadowCopySource, cancel: &CancelToken) -> ElevatedResponse {
    let listed: Result<Vec<ShadowCopy>, OsError> = source.list(cancel);
    let outcome: ElevatedOutcome = match listed {
        Ok(copies) => list_outcome(&copies),
        Err(error) => failed(error.code()),
    }; // End of match listed.

    response(outcome)
} // End of fn list_response.

/// `Done` with the encoded list, or `Failed` when it would not fit one response.
fn list_outcome(copies: &[ShadowCopy]) -> ElevatedOutcome {
    match encode_shadow_list(copies) {
        Ok(stdout) => ElevatedOutcome::Done {
            exit_code: None,
            stdout,
        },
        Err(_oversized) => failed(None),
    } // End of match encode_shadow_list.
} // End of fn list_outcome.

/// The response to a copy-out request. The device must name a listed snapshot and the
/// destination must pass every check right before the copy; otherwise the request is refused
/// and nothing is opened or created.
#[must_use]
pub fn copy_response(
    source: &dyn ShadowCopySource,
    probe: &dyn VolumeIdentityProbe,
    target: &CopyTarget<'_>,
    cancel: &CancelToken,
) -> ElevatedResponse {
    let outcome: ElevatedOutcome = 'done: {
        let is_device_valid = is_shadow_device(target.shadow_device);

        if !is_device_valid {
            break 'done refused();
        } // End of if not is_device_valid.

        let listed: Result<Vec<ShadowCopy>, OsError> = source.list(cancel);
        let copies: Vec<ShadowCopy> = match listed {
            Ok(copies) => copies,
            Err(error) => break 'done failed(error.code()),
        }; // End of match listed.
        let Some(shadow) = find_shadow(&copies, target.shadow_device) else {
            break 'done refused();
        }; // End of let-else shadow.
        let checked = check_copy_destination(target.destination, &shadow.original_volume, probe);

        if checked.is_err() {
            break 'done refused();
        } // End of if checked is_err.

        copy_outcome(source, shadow, target, cancel)
    }; // End of block 'done.

    response(outcome)
} // End of fn copy_response.

/// Copies the file out and turns the result into an outcome.
fn copy_outcome(
    source: &dyn ShadowCopySource,
    shadow: &ShadowCopy,
    target: &CopyTarget<'_>,
    cancel: &CancelToken,
) -> ElevatedOutcome {
    let copied: Result<u64, OsError> =
        source.copy_out(shadow, target.relative_path, target.destination, cancel);

    match copied {
        Ok(bytes) => ElevatedOutcome::Done {
            exit_code: None,
            stdout: bytes.to_le_bytes().to_vec(),
        },
        Err(error) => failed(error.code()),
    } // End of match copied.
} // End of fn copy_outcome.

/// The listed snapshot whose device is `device` (case ignored).
fn find_shadow<'a>(copies: &'a [ShadowCopy], device: &WideText) -> Option<&'a ShadowCopy> {
    copies
        .iter()
        .find(|copy| copy.device.eq_ignore_case(device))
} // End of fn find_shadow.

/// True for `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy<digits>` (case of the prefix
/// ignored), the only device form a snapshot has.
#[must_use]
pub fn is_shadow_device(device: &WideText) -> bool {
    let units: &[u16] = device.units();
    let prefix: Vec<u16> = SHADOW_DEVICE_PREFIX.encode_utf16().collect();
    let is_short_enough = units.len() <= MAX_SHADOW_DEVICE_UNITS;
    let head: Option<&[u16]> = units.get(..prefix.len());
    let has_prefix = head.is_some_and(|head| units_eq_ignore_ascii_case(head, &prefix));
    let digits: &[u16] = units.get(prefix.len()..).unwrap_or_default();
    let has_digits = !digits.is_empty() && digits.iter().all(|unit| is_ascii_digit(*unit));

    is_short_enough && has_prefix && has_digits
} // End of fn is_shadow_device.

/// True when both unit slices are equal ignoring ASCII case.
fn units_eq_ignore_ascii_case(left: &[u16], right: &[u16]) -> bool {
    let is_same_length = left.len() == right.len();

    is_same_length
        && left
            .iter()
            .zip(right)
            .all(|(a, b)| ascii_lower(*a) == ascii_lower(*b))
} // End of fn units_eq_ignore_ascii_case.

/// The ASCII lower case of one unit (other units unchanged).
fn ascii_lower(unit: u16) -> u16 {
    let is_upper = (u16::from(b'A')..=u16::from(b'Z')).contains(&unit);

    if is_upper { unit + 32 } else { unit } // End of if is_upper.
} // End of fn ascii_lower.

/// True for an ASCII digit unit.
fn is_ascii_digit(unit: u16) -> bool {
    (u16::from(b'0')..=u16::from(b'9')).contains(&unit)
} // End of fn is_ascii_digit.

/// Encodes a snapshot list: the count (`u32`), then per snapshot the creation time (`u64`)
/// and the id, device and original volume, each as a `u16` unit count and the units
/// (little-endian).
///
/// # Errors
///
/// [`ProtocolError::Oversized`] when the list passes [`MAX_RESPONSE_BYTES`] or a text passes
/// `u16::MAX` units.
pub fn encode_shadow_list(copies: &[ShadowCopy]) -> Result<Vec<u8>, ProtocolError> {
    let size: usize = encoded_list_size(copies);
    let is_oversized = size > MAX_RESPONSE_BYTES;

    if is_oversized {
        return Err(ProtocolError::Oversized {
            size,
            limit: MAX_RESPONSE_BYTES,
        });
    } // End of if is_oversized.

    let count: u32 = u32::try_from(copies.len()).map_err(|_| oversized(size))?;
    let mut bytes: Vec<u8> = Vec::with_capacity(size);

    bytes.extend_from_slice(&count.to_le_bytes());

    for copy in copies {
        bytes.extend_from_slice(&copy.created_at.0.to_le_bytes());
        push_text(&mut bytes, &copy.id, size)?;
        push_text(&mut bytes, &copy.device, size)?;
        push_text(&mut bytes, &copy.original_volume, size)?;
    } // End of for copy.

    Ok(bytes)
} // End of fn encode_shadow_list.

/// The encoded size of a list (saturating, so an absurd list reads as oversized).
fn encoded_list_size(copies: &[ShadowCopy]) -> usize {
    copies.iter().fold(LIST_HEADER_BYTES, |total, copy| {
        let units: usize =
            copy.id.units().len() + copy.device.units().len() + copy.original_volume.units().len();
        let entry: usize = LIST_ENTRY_FIXED_BYTES.saturating_add(units.saturating_mul(2));

        total.saturating_add(entry)
    }) // End of closure entry size.
} // End of fn encoded_list_size.

/// Appends one text: its unit count (`u16`) and units.
fn push_text(bytes: &mut Vec<u8>, text: &WideText, size: usize) -> Result<(), ProtocolError> {
    let units: &[u16] = text.units();
    let length: u16 = u16::try_from(units.len()).map_err(|_| oversized(size))?;

    bytes.extend_from_slice(&length.to_le_bytes());

    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    } // End of for unit.

    Ok(())
} // End of fn push_text.

/// The oversized error of a list of `size` bytes.
fn oversized(size: usize) -> ProtocolError {
    ProtocolError::Oversized {
        size,
        limit: MAX_RESPONSE_BYTES,
    }
} // End of fn oversized.

/// Decodes [`encode_shadow_list`]'s form (the client side of `ListShadowCopies`).
///
/// # Errors
///
/// [`ProtocolError::Oversized`] for input over [`MAX_RESPONSE_BYTES`];
/// [`ProtocolError::Invalid`] for truncated input or trailing bytes.
pub fn decode_shadow_list(bytes: &[u8]) -> Result<Vec<ShadowCopy>, ProtocolError> {
    let is_oversized = bytes.len() > MAX_RESPONSE_BYTES;

    if is_oversized {
        return Err(ProtocolError::Oversized {
            size: bytes.len(),
            limit: MAX_RESPONSE_BYTES,
        });
    } // End of if is_oversized.

    let mut reader = ListReader { rest: bytes };
    let count: u32 = u32::from_le_bytes(reader.take_array()?);
    let most_possible: usize = bytes.len() / LIST_ENTRY_FIXED_BYTES;
    let capacity: usize = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(most_possible);
    let mut copies: Vec<ShadowCopy> = Vec::with_capacity(capacity);

    for _ in 0..count {
        let created_at = FileTime(u64::from_le_bytes(reader.take_array()?));
        let id: WideText = reader.take_text()?;
        let device: WideText = reader.take_text()?;
        let original_volume: WideText = reader.take_text()?;

        copies.push(ShadowCopy {
            id,
            device,
            original_volume,
            created_at,
        });
    } // End of for each entry.

    reader.finish()?;
    Ok(copies)
} // End of fn decode_shadow_list.

/// Reads a list front to back.
struct ListReader<'a> {
    /// The bytes not read yet.
    rest: &'a [u8],
} // End of struct ListReader.

impl ListReader<'_> {
    /// The next `N` bytes.
    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        let Some((head, tail)) = self.rest.split_first_chunk::<N>() else {
            return Err(truncated());
        }; // End of let-else head.

        self.rest = tail;
        Ok(*head)
    } // End of fn take_array.

    /// The next text (unit count and units).
    fn take_text(&mut self) -> Result<WideText, ProtocolError> {
        let length: usize = usize::from(u16::from_le_bytes(self.take_array()?));
        let byte_length: usize = length * 2;
        let Some((head, tail)) = self.rest.split_at_checked(byte_length) else {
            return Err(truncated());
        }; // End of let-else head.
        let (pairs, _none_left): (&[[u8; 2]], &[u8]) = head.as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();

        self.rest = tail;
        Ok(WideText::from_units(units))
    } // End of fn take_text.

    /// Fails when bytes are left over.
    fn finish(&self) -> Result<(), ProtocolError> {
        let has_trailing = !self.rest.is_empty();

        if has_trailing {
            Err(ProtocolError::Invalid(
                "trailing bytes after the shadow copy list".to_owned(),
            ))
        } else {
            Ok(())
        } // End of if has_trailing.
    } // End of fn finish.
} // End of impl ListReader.

/// The error of a list that ends early.
fn truncated() -> ProtocolError {
    ProtocolError::Invalid("the shadow copy list is truncated".to_owned())
} // End of fn truncated.

/// A refusal before anything was opened.
fn refused() -> ElevatedOutcome {
    ElevatedOutcome::Refused {
        reason: RefusalReason::OutOfRange,
    }
} // End of fn refused.

/// A failure with the OS code when there is one.
fn failed(os_code: Option<i32>) -> ElevatedOutcome {
    ElevatedOutcome::Failed { os_code }
} // End of fn failed.

/// Wraps an outcome in a response.
fn response(outcome: ElevatedOutcome) -> ElevatedResponse {
    ElevatedResponse {
        schema_version: PROTOCOL_VERSION,
        outcome,
    }
} // End of fn response.

/// Cancels `cancel` once Candor's end of the pipe is gone, until `finished` is set.
fn watch_server(client: &PipeClient, cancel: &CancelToken, finished: &AtomicBool) {
    while is_running(finished) {
        let is_gone = client.is_server_gone();

        if is_gone {
            cancel.cancel();
            return;
        } // End of if is_gone.

        std::thread::sleep(WATCH_INTERVAL);
    } // End of while is_running.
} // End of fn watch_server.

/// True while the copy is still running.
fn is_running(finished: &AtomicBool) -> bool {
    !finished.load(Ordering::Acquire)
} // End of fn is_running.

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )]

    use super::*;

    use std::path::PathBuf;
    use std::sync::Arc;

    use candor_os::VolumeIdentity;
    use candor_testkit::Sandbox;
    use candor_testkit::fakes::{FakeShadowCopies, FakeVolumeIdentity};

    const DEVICE: &str = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7";
    const SOURCE_VOLUME: &str = r"\\?\Volume{11111111-1111-1111-1111-111111111111}\";
    const OTHER_VOLUME: &str = r"\\?\Volume{22222222-2222-2222-2222-222222222222}\";

    fn wide(text: &str) -> WideText {
        WideText::from_str_units(text)
    }

    fn shadow() -> ShadowCopy {
        ShadowCopy {
            id: wide("{aaaaaaaa-0000-0000-0000-000000000001}"),
            device: wide(DEVICE),
            original_volume: wide(SOURCE_VOLUME),
            created_at: FileTime(133_000_000_000_000_000),
        }
    }

    fn identity(guid: &str, disk: u32) -> VolumeIdentity {
        VolumeIdentity {
            volume_guid_path: wide(guid),
            disk_numbers: vec![disk],
        }
    }

    struct Setup {
        sandbox: Arc<Sandbox>,
        source: FakeShadowCopies,
        probe: FakeVolumeIdentity,
    }

    /// A sandbox on `destination_volume`, one snapshot of SOURCE_VOLUME holding one file.
    fn setup(name: &str, destination_volume: &str) -> Setup {
        let sandbox = Arc::new(Sandbox::new(name).unwrap());
        let mut source = FakeShadowCopies::new(Arc::clone(&sandbox));
        let mut probe = FakeVolumeIdentity::new();

        source.add_copy(shadow());
        source.add_file(
            &wide(DEVICE),
            &wide(r"Users\me\report.txt"),
            b"saved".to_vec(),
        );
        probe.add_prefix(r"Q:\", identity(SOURCE_VOLUME, 1));
        probe.add_prefix(sandbox.path(), identity(destination_volume, 2));
        Setup {
            sandbox,
            source,
            probe,
        }
    }

    fn copy(setup: &Setup, device: &str, destination: &Path) -> ElevatedResponse {
        let device = wide(device);
        let relative = wide(r"Users\me\report.txt");
        let target = CopyTarget {
            shadow_device: &device,
            relative_path: &relative,
            destination,
        };

        copy_response(&setup.source, &setup.probe, &target, &CancelToken::new())
    }

    fn is_refused(answer: &ElevatedResponse) -> bool {
        matches!(
            answer.outcome,
            ElevatedOutcome::Refused {
                reason: RefusalReason::OutOfRange
            }
        )
    }

    #[test]
    fn list_round_trips_through_the_binary_form() {
        let copies = vec![shadow(), shadow()];
        let bytes = encode_shadow_list(&copies).unwrap();

        assert_eq!(decode_shadow_list(&bytes).unwrap(), copies);
        assert_eq!(
            decode_shadow_list(&encode_shadow_list(&[]).unwrap()).unwrap(),
            Vec::new()
        );
    }

    #[test]
    fn list_decode_rejects_truncated_and_trailing_bytes() {
        let bytes = encode_shadow_list(&[shadow()]).unwrap();

        for end in 0..bytes.len() {
            assert!(matches!(
                decode_shadow_list(&bytes[..end]),
                Err(ProtocolError::Invalid(_))
            ));
        }

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            decode_shadow_list(&trailing),
            Err(ProtocolError::Invalid(_))
        ));
    }

    #[test]
    fn list_decode_with_a_huge_count_does_not_allocate_it() {
        let bytes = u32::MAX.to_le_bytes();

        assert!(matches!(
            decode_shadow_list(&bytes),
            Err(ProtocolError::Invalid(_))
        ));
    }

    #[test]
    fn list_response_is_done_with_the_list_or_failed() {
        let setup = setup("shadow-list", OTHER_VOLUME);
        let answer = list_response(&setup.source, &CancelToken::new());
        let ElevatedOutcome::Done { stdout, .. } = answer.outcome else {
            panic!("expected Done");
        };

        assert_eq!(decode_shadow_list(&stdout).unwrap(), vec![shadow()]);

        let mut unelevated = FakeShadowCopies::new(Arc::clone(&setup.sandbox));
        unelevated.require_elevation();
        let answer = list_response(&unelevated, &CancelToken::new());
        assert!(matches!(answer.outcome, ElevatedOutcome::Failed { .. }));
    }

    #[test]
    fn device_check_accepts_only_snapshot_devices() {
        assert!(is_shadow_device(&wide(DEVICE)));
        assert!(is_shadow_device(&wide(
            r"\\?\globalroot\device\harddiskvolumeshadowcopy12"
        )));
        assert!(!is_shadow_device(&wide(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy"
        )));
        assert!(!is_shadow_device(&wide(
            r"\\?\GLOBALROOT\Device\HarddiskVolume3"
        )));
        assert!(!is_shadow_device(&wide(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\..\x"
        )));
        assert!(!is_shadow_device(&wide(r"C:\")));
        assert!(!is_shadow_device(&wide("")));
    }

    #[test]
    fn copy_to_another_volume_writes_the_new_file() {
        let setup = setup("shadow-copy-ok", OTHER_VOLUME);
        let destination: PathBuf = setup.sandbox.path().join("report.txt");
        let answer = copy(&setup, DEVICE, &destination);
        let ElevatedOutcome::Done { stdout, .. } = answer.outcome else {
            panic!("expected Done, got {answer:?}");
        };

        assert_eq!(stdout, 5_u64.to_le_bytes().to_vec());
        assert_eq!(std::fs::read(&destination).unwrap(), b"saved");
    }

    #[test]
    fn copy_to_the_source_volume_is_refused_and_writes_nothing() {
        let setup = setup("shadow-copy-same", SOURCE_VOLUME);
        let destination: PathBuf = setup.sandbox.path().join("report.txt");
        let answer = copy(&setup, DEVICE, &destination);

        assert!(is_refused(&answer), "{answer:?}");
        assert!(!destination.exists());
    }

    #[test]
    fn copy_over_an_existing_file_is_refused_and_keeps_it() {
        let setup = setup("shadow-copy-exists", OTHER_VOLUME);
        let destination: PathBuf = setup.sandbox.path().join("report.txt");
        std::fs::write(&destination, b"mine").unwrap();
        let answer = copy(&setup, DEVICE, &destination);

        assert!(is_refused(&answer), "{answer:?}");
        assert_eq!(std::fs::read(&destination).unwrap(), b"mine");
    }

    #[test]
    fn copy_from_an_unlisted_or_malformed_device_is_refused() {
        let setup = setup("shadow-copy-device", OTHER_VOLUME);
        let destination: PathBuf = setup.sandbox.path().join("report.txt");

        let unlisted = copy(
            &setup,
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy8",
            &destination,
        );
        let malformed = copy(
            &setup,
            r"\\?\GLOBALROOT\Device\HarddiskVolume3",
            &destination,
        );

        assert!(is_refused(&unlisted), "{unlisted:?}");
        assert!(is_refused(&malformed), "{malformed:?}");
        assert!(!destination.exists());
    }

    #[test]
    fn copy_to_a_unc_or_relative_destination_is_refused() {
        let setup = setup("shadow-copy-unc", OTHER_VOLUME);

        for destination in [r"\\host\C$\x.txt", r"relative\x.txt", r"\\.\D:\x.txt"] {
            let answer = copy(&setup, DEVICE, Path::new(destination));
            assert!(is_refused(&answer), "{destination}: {answer:?}");
        }
    }

    #[test]
    fn copy_through_a_folder_redirected_to_the_source_volume_is_refused() {
        let mut setup = setup("shadow-copy-junction", OTHER_VOLUME);
        let link: PathBuf = setup.sandbox.path().join("linked");
        std::fs::create_dir(&link).unwrap();
        setup.probe.add_redirect(&link, r"Q:\target");
        let destination: PathBuf = link.join("report.txt");
        let answer = copy(&setup, DEVICE, &destination);

        assert!(is_refused(&answer), "{answer:?}");
        assert!(!destination.exists());
    }
    fn final_check_setup(name: &str) -> (Setup, ProtectedPaths) {
        let setup = setup(name, OTHER_VOLUME);
        let folders =
            candor_testkit::fakes::cleaning::FakeKnownFolders::under(setup.sandbox.path());
        let protected = ProtectedPaths::from_known_folders(&folders).unwrap();

        (setup, protected)
    }

    #[test]
    fn the_final_check_allows_a_new_file_in_a_plain_folder_on_another_volume() {
        let (setup, protected) = final_check_setup("shadow-final-allowed");
        let exclusions = ExclusionList::default();
        let check = FinalDestinationCheck {
            protected: &protected,
            exclusions: &exclusions,
            probe: &setup.probe,
        };
        let folder = setup.sandbox.path().join("out");

        std::fs::create_dir(&folder).unwrap();

        assert!(check.allows(&shadow(), &folder.join("report.txt")));
    }

    #[test]
    fn the_final_check_refuses_a_protected_system_folder() {
        let (setup, protected) = final_check_setup("shadow-final-protected");
        let exclusions = ExclusionList::default();
        let check = FinalDestinationCheck {
            protected: &protected,
            exclusions: &exclusions,
            probe: &setup.probe,
        };
        let system32 = setup.sandbox.path().join("Windows").join("System32");

        std::fs::create_dir_all(&system32).unwrap();

        assert!(!check.allows(&shadow(), &system32.join("evil.dll")));
        assert!(!system32.join("evil.dll").exists());
    }

    #[test]
    fn the_final_check_refuses_an_excluded_folder() {
        let (setup, protected) = final_check_setup("shadow-final-excluded");
        let folder = setup.sandbox.path().join("keep-out");

        std::fs::create_dir(&folder).unwrap();

        let exclusions = ExclusionList::from_toml(&format!(
            "schema_version = 1\n[[path]]\npath = '{}'\nscope = \"subtree\"\n",
            folder.display()
        ))
        .unwrap();
        let check = FinalDestinationCheck {
            protected: &protected,
            exclusions: &exclusions,
            probe: &setup.probe,
        };

        assert!(!check.allows(&shadow(), &folder.join("report.txt")));
    }

    #[test]
    fn the_final_check_refuses_the_snapshots_own_volume() {
        let setup = setup("shadow-final-same-volume", SOURCE_VOLUME);
        let folders =
            candor_testkit::fakes::cleaning::FakeKnownFolders::under(setup.sandbox.path());
        let protected = ProtectedPaths::from_known_folders(&folders).unwrap();
        let exclusions = ExclusionList::default();
        let check = FinalDestinationCheck {
            protected: &protected,
            exclusions: &exclusions,
            probe: &setup.probe,
        };
        let folder = setup.sandbox.path().join("out");

        std::fs::create_dir(&folder).unwrap();

        assert!(!check.allows(&shadow(), &folder.join("report.txt")));
    }
}
