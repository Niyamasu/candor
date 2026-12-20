//! Runs `candor recover ...` (part H.2, Phase 4) over any `candor-os` implementation.
//!
//! - `limits`: the limits panel for a source, shown on its own.
//! - `recycle-bin`: lists the Recycle Bin (no admin) and, with `--to`, saves a restore plan.
//! - `scan`: shows the limits panel first, then scans an image file (no admin) or a volume
//!   (only with `--allow-admin`, after printing the operation and the reason) and, with
//!   `--to`, saves a restore plan whose destination is checked against the source volume and
//!   disk before it is saved.
//! - `image`: copies a volume, sector for sector, into a new image file with a SHA-256
//!   sidecar (admin, explicit choice).
//! - `restore`: reloads the saved plan, confirms it by its code and the selected items, then
//!   shows the list (`--dry-run`, nothing written) or restores it: never overwriting, never to
//!   the source volume or disk, with a JSON and Markdown report, audit entries and a
//!   `file-recovery` history record.
//!
//! Scans are read-only: the block sources have read methods only, and the only writes are
//! Candor's own data folder and the confirmed destination.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use candor_core::audit::{AuditReceipt, FileAuditSink};
use candor_core::cleaning::PlanHash;
use candor_core::disks::{ProtectionState, TrimState};
use candor_core::elevation::protocol::BlockServeSource;
use candor_core::elevation::recovery_ops::{RecoveryTargetRefusal, check_copy_destination};
use candor_core::execute::VolumeMeasurement;
use candor_core::history::HistoryRecord;
use candor_core::recovery::limits::{
    DriveFacts, LimitsInput, LimitsSource, SourceFileSystem, limits_panel,
};
use candor_core::recovery::pipe_source::PipeBlockSource;
use candor_core::recovery::plan::{
    ConfirmedRecoveryPlan, ImageStamp, PlanTarget, RecoveryPlan, RecoveryPlanId, RecoveryPlanItem,
    SourceBinding, recovery_plan_hash,
};
use candor_core::recovery::recycle::{RecycleScan, recycle_candidates};
use candor_core::recovery::report::{
    HistoryInputs, RecoveryRun, append_item_audit, history_record, to_json, to_markdown,
};
use candor_core::recovery::restore::{
    ItemResult, RestoreServices, RestoreSummary, check_destination, restore,
};
use candor_core::recovery::{
    CandidateId, FsKind, RecoveryCandidate, RecoveryError, RecoveryScan, RecoveryScanOptions,
    detect_file_system, scan_source,
};
use candor_os::cleaning::FreeSpaceProbe;
use candor_os::{
    BlockSource, CancelToken, ContentReader, DriveMedia, ElevatedSessions, FileTime, Limitation,
    Message, OsError, QueryAnswer, RawVolumeReader, RecoveredFileWriter, RecycleBinListing,
    RecycleBinReader, VolumeIdentity, VolumeIdentityProbe, WideText,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::care::{CareContext, Finish, emit, ensure_dir, open_history, read_optional, write_file};
use crate::care_args::ReportFormat;
use crate::data_dir::DataDir;
use crate::error::CliError;
use crate::recover_args::{
    ImageArgs, LimitsArgs, RecoverCommand, RecoverRestoreArgs, RecoverScanArgs, RecoverSource,
    RecycleBinArgs,
};
use crate::recover_text;
use crate::text::render;

/// The schema of a saved recovery plan file.
pub const RECOVERY_PLAN_SCHEMA_VERSION: u32 = 1;

/// The kind field of a saved recovery plan (a cleanup plan file never has it).
const SAVED_KIND: &str = "file-recovery";

/// Virtual disk extensions: such files are whole disks with their own format, not raw sector
/// images, so the raw image reader refuses them.
const VIRTUAL_DISK_EXTENSIONS: [&str; 2] = ["vhd", "vhdx"];

/// The most numbered report names tried for one run before giving up.
const MAX_REPORT_SUFFIX: u32 = 1000;

/// The bytes read per block while imaging a volume (a multiple of every sector size).
const IMAGE_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// Lists the Recycle Bin of one drive root (`list_drive` on Windows).
pub type DriveLister<'a> = &'a dyn Fn(&Path, &CancelToken) -> Result<RecycleBinListing, OsError>;

/// The file system a mounted volume reports, by its root (`D:\`).
pub type VolumeFileSystem<'a> = &'a dyn Fn(&Path) -> SourceFileSystem;

/// The OS services a recover command uses.
pub struct RecoverDeps<'a> {
    /// Opens image files read-only.
    pub images: &'a dyn RawVolumeReader,
    /// Resolves volume GUIDs and disk numbers.
    pub identity: &'a dyn VolumeIdentityProbe,
    /// Lists every fixed drive's Recycle Bin.
    pub recycle: &'a dyn RecycleBinReader,
    /// Lists one drive root's Recycle Bin.
    pub list_drive: DriveLister<'a>,
    /// Creates folders and new files at the destination (never overwrites).
    pub writer: &'a dyn RecoveredFileWriter,
    /// Reads Recycle Bin `$R` files.
    pub content: &'a dyn ContentReader,
    /// Free space before and after a restore.
    pub free_space: &'a dyn FreeSpaceProbe,
    /// The elevated helper, started only for a volume and only after `--allow-admin`.
    pub sessions: Option<&'a dyn ElevatedSessions>,
    /// The file system of a mounted volume.
    pub volume_file_system: VolumeFileSystem<'a>,
    /// The running Windows volume's root (`C:\`), when known.
    pub system_root: Option<PathBuf>,
} // End of struct RecoverDeps.

/// Where a saved plan reads from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SavedSource {
    /// A raw image file.
    Image {
        /// The checked, canonical image path.
        #[serde(with = "candor_core::cleaning::wide_path")]
        path: PathBuf,
    },
    /// A volume, by its GUID path.
    Volume {
        /// `\\?\Volume{...}\`.
        volume: WideText,
    },
    /// The Recycle Bin of one drive root.
    RecycleBin {
        /// The drive root.
        #[serde(with = "candor_core::cleaning::wide_path")]
        drive: PathBuf,
    },
} // End of enum SavedSource.

/// A recovery plan as saved in `<data>\plans\<id>.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedRecovery {
    /// Always [`RECOVERY_PLAN_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Always `file-recovery`.
    pub kind: String,
    /// Where the plan reads from.
    pub source: SavedSource,
    /// The limits panel shown before the scan and what the scan could not check.
    pub limitations: Vec<Limitation>,
    /// The plan the user confirms.
    pub plan: RecoveryPlan,
} // End of struct SavedRecovery.

/// Runs one recover command.
///
/// # Errors
///
/// The [`CliError`] that stopped the command (rendered through its Fluent message).
pub fn run_recover(
    command: &RecoverCommand,
    deps: &RecoverDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    match command {
        RecoverCommand::Limits(args) => limits(args, deps, context),
        RecoverCommand::RecycleBin(args) => recycle_bin(args, deps, context),
        RecoverCommand::Scan(args) => scan(args, deps, context),
        RecoverCommand::Image(args) => image(args, deps, context),
        RecoverCommand::Restore(args) => restore_plan(args, deps, context),
    } // End of match command.
} // End of fn run_recover.

/// `recover limits`: the panel alone, without scanning.
fn limits(
    args: &LimitsArgs,
    deps: &RecoverDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let file_system: SourceFileSystem = match &args.source {
        RecoverSource::Image(path) => {
            let checked: PathBuf = image_path(path)?;
            let mut source: Box<dyn BlockSource> = deps.images.open_image(&checked)?;

            supported(detect_file_system(source.as_mut())?)
        }
        RecoverSource::Volume(letter) => (deps.volume_file_system)(&drive_root(letter)),
    }; // End of match source.
    let panel: Vec<Limitation> = panel_for(&args.source, file_system, deps);
    let text: String = if args.common.json {
        let view = LimitsJson {
            schema_version: crate::SCHEMA_VERSION,
            limits: &panel,
        };

        serde_json::to_string_pretty(&view)?
    } else {
        recover_text::render_limits(&panel, context.localizer)?
    }; // End of if json.

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn limits.

/// The `--json` view of `recover limits`.
#[derive(Debug, Serialize)]
struct LimitsJson<'a> {
    /// The JSON schema version.
    schema_version: u32,
    /// The limits panel.
    limits: &'a [Limitation],
} // End of struct LimitsJson.

/// `recover recycle-bin`.
fn recycle_bin(
    args: &RecycleBinArgs,
    deps: &RecoverDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let listing: RecycleBinListing = match &args.drive {
        Some(root) => (deps.list_drive)(root, context.cancel)?,
        None => deps.recycle.list(context.cancel)?,
    }; // End of match drive.
    let found: RecycleScan = recycle_candidates(&listing);
    let saved: Option<(RecoveryPlan, PlanHash)> = match (&args.drive, &args.to) {
        (Some(drive), Some(to)) => {
            let source = SavedSource::RecycleBin {
                drive: drive.clone(),
            };
            let label: WideText = WideText::from_units(drive_label_units(drive));

            Some(save_new_plan(
                source,
                label,
                to,
                &found.candidates,
                &found.limitations,
                deps,
                context,
            )?)
        }
        _ => None,
    }; // End of match drive and to.

    print_scan(
        None,
        &[],
        &found.candidates,
        &found.limitations,
        saved.as_ref(),
        args.common.json,
        context,
    )
} // End of fn recycle_bin.

/// `recover scan`: limits panel, scan, optional plan.
fn scan(
    args: &RecoverScanArgs,
    deps: &RecoverDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let (saved_source, mut source): (SavedSource, Box<dyn BlockSource>) =
        open_source(&args.source, deps, context)?;
    let detected: Option<FsKind> = detect_file_system(source.as_mut())?;
    let panel: Vec<Limitation> = panel_for(&args.source, supported(detected), deps);

    // The panel comes before the scan starts (H.2.6): print it now, not with the results.
    if !args.common.json {
        let text: String = recover_text::render_limits(&panel, context.localizer)?;

        emit(context.out, &text)?;
    } // End of if not json.

    let options = RecoveryScanOptions {
        carve: args.deep,
        max_candidates: args.max_candidates,
    };
    let found: RecoveryScan = scan_source(source.as_mut(), &options, context.cancel)?;
    let mut limitations: Vec<Limitation> = panel.clone();

    limitations.extend(found.limitations.iter().cloned());

    let saved: Option<(RecoveryPlan, PlanHash)> = match &args.to {
        Some(to) => {
            let label: WideText = source_label(&args.source);

            Some(save_new_plan(
                saved_source,
                label,
                to,
                &found.candidates,
                &limitations,
                deps,
                context,
            )?)
        }
        None => None,
    }; // End of match to.

    print_scan(
        found.file_system,
        &panel,
        &found.candidates,
        &found.limitations,
        saved.as_ref(),
        args.common.json,
        context,
    )
} // End of fn scan.

/// Prints the scan result (text or JSON) and how it ended.
fn print_scan(
    file_system: Option<FsKind>,
    panel: &[Limitation],
    candidates: &[RecoveryCandidate],
    limitations: &[Limitation],
    saved: Option<&(RecoveryPlan, PlanHash)>,
    json: bool,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let text: String = if json {
        let view = ScanJson {
            schema_version: crate::SCHEMA_VERSION,
            file_system: file_system.map(fs_name),
            limits: panel,
            candidates,
            limitations,
            plan_id: saved.map(|(plan, _)| plan.id.0.clone()),
            confirm_code: saved.map(|(_, hash)| hash.to_string()),
        };

        serde_json::to_string_pretty(&view)?
    } else {
        recover_text::render_scan(candidates, limitations, saved, context.localizer)?
    }; // End of if json.

    emit(context.out, &text)?;

    let was_cancelled = context.cancel.is_cancelled();

    Ok(if was_cancelled {
        Finish::Cancelled
    } else {
        Finish::Done
    })
} // End of fn print_scan.

/// The `--json` view of a scan.
#[derive(Debug, Serialize)]
struct ScanJson<'a> {
    /// The JSON schema version.
    schema_version: u32,
    /// `ntfs`, `exfat`, `fat32`, or absent.
    file_system: Option<&'static str>,
    /// The limits panel shown before the scan.
    limits: &'a [Limitation],
    /// Every candidate.
    candidates: &'a [RecoveryCandidate],
    /// What the scan could not check.
    limitations: &'a [Limitation],
    /// The saved plan, with `--to`.
    plan_id: Option<String>,
    /// Its confirmation code.
    confirm_code: Option<String>,
} // End of struct ScanJson.

/// Opens the source read-only: an image file directly, a volume through the helper after the
/// notice.
fn open_source(
    source: &RecoverSource,
    deps: &RecoverDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<(SavedSource, Box<dyn BlockSource>), CliError> {
    match source {
        RecoverSource::Image(path) => {
            let checked: PathBuf = image_path(path)?;
            let opened: Box<dyn BlockSource> = deps.images.open_image(&checked)?;

            Ok((SavedSource::Image { path: checked }, opened))
        }
        RecoverSource::Volume(letter) => {
            let volume: WideText = volume_guid(letter, deps)?;
            let drive: String = letter.to_string_lossy().into_owned();
            let opened: Box<dyn BlockSource> = open_volume(&volume, &drive, deps, context)?;

            Ok((SavedSource::Volume { volume }, opened))
        }
    } // End of match source.
} // End of fn open_source.

/// Starts the helper's block reads of `volume`, after printing the operation and the reason;
/// `drive` is how the user named it (`E:`), for the notice.
fn open_volume(
    volume: &WideText,
    drive: &str,
    deps: &RecoverDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Box<dyn BlockSource>, CliError> {
    let Some(sessions) = deps.sessions else {
        return Err(needs_admin(drive));
    }; // End of let-else sessions.

    print_elevation_notice(drive, context)?;

    let source = BlockServeSource::Volume {
        volume: volume.clone(),
    };
    let opened: PipeBlockSource = PipeBlockSource::open(sessions, source, context.cancel)?;

    Ok(Box::new(opened))
} // End of fn open_volume.

/// The refusal of a volume read without `--allow-admin`, naming the drive.
fn needs_admin(drive: &str) -> CliError {
    CliError::RecoveryNeedsAdmin {
        drive: drive.to_owned(),
    }
} // End of fn needs_admin.

/// Prints why the helper starts (rule 8), before the UAC prompt.
fn print_elevation_notice(drive: &str, context: &mut CareContext<'_>) -> Result<(), CliError> {
    let text: String = elevation_notice_text(drive, context.localizer);

    writeln!(context.notices, "{text}")?;
    context.notices.flush()?;
    Ok(())
} // End of fn print_elevation_notice.

/// The notice that names the drive, the operation and the reason.
pub(crate) fn elevation_notice_text(drive: &str, localizer: &crate::i18n::Localizer) -> String {
    let operation: Message =
        Message::new("recovery-elevation-block-reads-operation").with_arg("source", drive);
    let reason: Message = Message::new("recovery-elevation-block-reads-why");

    recover_text::render_notice(
        &render(localizer, &operation),
        &render(localizer, &reason),
        localizer,
    )
} // End of fn elevation_notice_text.

/// A raw `.img`/`.dd` image as an absolute, resolved path. A raw image is a plain file read
/// with read access only, so it needs no admin; a missing file or a virtual disk (VHD, VHDX)
/// is refused here.
fn image_path(path: &Path) -> Result<PathBuf, CliError> {
    let is_virtual_disk = is_virtual_disk(path);

    if is_virtual_disk {
        return Err(CliError::RecoveryImageNotRaw {
            path: path.to_path_buf(),
        });
    } // End of if is_virtual_disk.

    std::fs::canonicalize(path).map_err(|source| CliError::read_file(path, source))
} // End of fn image_path.

/// True for a `.vhd` or `.vhdx` file (any letter case).
fn is_virtual_disk(path: &Path) -> bool {
    path.extension().is_some_and(|extension| {
        VIRTUAL_DISK_EXTENSIONS
            .iter()
            .any(|known| extension.eq_ignore_ascii_case(known))
    })
} // End of fn is_virtual_disk.

/// The volume GUID path of a drive letter, through the identity probe (no admin).
fn volume_guid(letter: &OsString, deps: &RecoverDeps<'_>) -> Result<WideText, CliError> {
    let identity: VolumeIdentity = deps.identity.identify_path(&drive_root(letter))?;

    Ok(identity.volume_guid_path)
} // End of fn volume_guid.

/// `E:` (or `E:\`) as the root path `E:\`.
fn drive_root(letter: &OsString) -> PathBuf {
    let mut root: OsString = letter.clone();
    let has_separator = Path::new(letter).has_root();

    if !has_separator {
        root.push("\\");
    } // End of if not has_separator.

    PathBuf::from(root)
} // End of fn drive_root.

/// The limits panel for `source`.
fn panel_for(
    source: &RecoverSource,
    file_system: SourceFileSystem,
    deps: &RecoverDeps<'_>,
) -> Vec<Limitation> {
    let limits_source: LimitsSource = match source {
        RecoverSource::Image(_) => LimitsSource::ImageFile,
        RecoverSource::Volume(letter) => LimitsSource::Volume {
            drive: unknown_drive_facts(),
            is_system_volume: is_system_root(&drive_root(letter), deps.system_root.as_deref()),
        },
    }; // End of match source.

    limits_panel(&LimitsInput {
        source: limits_source,
        file_system,
    })
} // End of fn panel_for.

/// Drive facts the command line does not query (part F's `disks` command does): every answer
/// is "unknown", so the panel keeps its cautious TRIM and encryption entries.
fn unknown_drive_facts() -> DriveFacts {
    let media: QueryAnswer<DriveMedia> = QueryAnswer::NotSupported { os_code: None };
    let trim_supported: QueryAnswer<bool> = QueryAnswer::NotSupported { os_code: None };

    DriveFacts {
        media,
        trim_supported,
        trim: TrimState::Unknown,
        bitlocker: ProtectionState::Unknown,
    }
} // End of fn unknown_drive_facts.

/// True when `root` is the running Windows volume's root (compared case-insensitively).
fn is_system_root(root: &Path, system_root: Option<&Path>) -> bool {
    system_root.is_some_and(|system| system.as_os_str().eq_ignore_ascii_case(root.as_os_str()))
} // End of fn is_system_root.

/// The panel's file system for what detection found.
fn supported(detected: Option<FsKind>) -> SourceFileSystem {
    detected.map_or(SourceFileSystem::Unknown, SourceFileSystem::Supported)
} // End of fn supported.

/// The JSON name of a file system.
fn fs_name(kind: FsKind) -> &'static str {
    match kind {
        FsKind::Ntfs => "ntfs",
        FsKind::Exfat => "exfat",
        FsKind::Fat32 => "fat32",
    } // End of match kind.
} // End of fn fs_name.

/// The source as the plan shows it: the image path or the volume as typed.
fn source_label(source: &RecoverSource) -> WideText {
    match source {
        RecoverSource::Image(path) => WideText::from_units(drive_label_units(path)),
        RecoverSource::Volume(letter) => WideText::from_units(drive_label_units(Path::new(letter))),
    } // End of match source.
} // End of fn source_label.

/// The exact UTF-16 units of a path (Windows), or its lossless bytes widened elsewhere.
fn drive_label_units(path: &Path) -> Vec<u16> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;

        path.as_os_str().encode_wide().collect()
    }
    #[cfg(not(windows))]
    {
        path.as_os_str()
            .as_encoded_bytes()
            .iter()
            .map(|byte| u16::from(*byte))
            .collect()
    }
} // End of fn drive_label_units.

/// The identity of a saved source's volume (no admin).
fn source_identity(
    source: &SavedSource,
    deps: &RecoverDeps<'_>,
) -> Result<VolumeIdentity, CliError> {
    let identity: VolumeIdentity = match source {
        SavedSource::Image { path } => deps.identity.identify_path(path)?,
        SavedSource::Volume { volume } => deps.identity.identify_volume(volume)?,
        SavedSource::RecycleBin { drive } => deps.identity.identify_path(drive)?,
    }; // End of match source.

    Ok(identity)
} // End of fn source_identity.

/// Builds the plan for `candidates`, checks its destination against the source volume and
/// disk (nothing is created), and saves it; returns its id and confirmation code.
fn save_new_plan(
    source: SavedSource,
    label: WideText,
    to: &Path,
    candidates: &[RecoveryCandidate],
    limitations: &[Limitation],
    deps: &RecoverDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<(RecoveryPlan, PlanHash), CliError> {
    let identity: VolumeIdentity = source_identity(&source, deps)?;

    check_destination(&identity, deps.identity, to)?;

    let id = RecoveryPlanId(format!("recover-{:016x}", (context.now)().0));
    let binding: SourceBinding = source_binding(&source)?;
    let target = PlanTarget {
        id,
        source: binding,
        source_label: label,
        destination_folder: to.to_path_buf(),
    };
    let plan: RecoveryPlan = RecoveryPlan::build(target, candidates);
    let hash: PlanHash = recovery_plan_hash(&plan)?;
    let saved = SavedRecovery {
        schema_version: RECOVERY_PLAN_SCHEMA_VERSION,
        kind: SAVED_KIND.to_owned(),
        source,
        limitations: limitations.to_vec(),
        plan,
    };

    save_recovery(context.data, &saved)?;
    Ok((saved.plan, hash))
} // End of fn save_new_plan.

/// The hashed binding of a saved source: its key, and for an image its size and last-write
/// time, so a restore from another or a changed source is refused.
fn source_binding(source: &SavedSource) -> Result<SourceBinding, CliError> {
    let binding: SourceBinding = match source {
        SavedSource::Image { path } => SourceBinding {
            key: WideText::from_units(drive_label_units(path)),
            image: Some(image_stamp(path)?),
        },
        SavedSource::Volume { volume } => SourceBinding {
            key: volume.clone(),
            image: None,
        },
        SavedSource::RecycleBin { drive } => SourceBinding {
            key: WideText::from_units(drive_label_units(drive)),
            image: None,
        },
    }; // End of match source.

    Ok(binding)
} // End of fn source_binding.

/// The size and last-write time of an image file (a time the file system cannot give is 0).
fn image_stamp(path: &Path) -> Result<ImageStamp, CliError> {
    let metadata: std::fs::Metadata =
        std::fs::metadata(path).map_err(|source| CliError::read_file(path, source))?;
    let last_write: FileTime = metadata
        .modified()
        .ok()
        .and_then(FileTime::from_system_time)
        .unwrap_or(FileTime(0));

    Ok(ImageStamp {
        size: metadata.len(),
        last_write,
    })
} // End of fn image_stamp.

/// Saves a recovery plan file.
fn save_recovery(data: &DataDir, saved: &SavedRecovery) -> Result<(), CliError> {
    let path: PathBuf = data.plan_file(&saved.plan.id.0)?;
    let json: String = serde_json::to_string_pretty(saved)?;

    write_file(&path, &json)
} // End of fn save_recovery.

/// Loads a saved recovery plan; a cleanup plan or an unknown schema is refused.
fn load_recovery(data: &DataDir, plan_id: &str) -> Result<SavedRecovery, CliError> {
    let path: PathBuf = data.plan_file(plan_id)?;
    let Some(json) = read_optional(&path)? else {
        return Err(CliError::RecoveryPlanNotFound {
            id: plan_id.to_owned(),
        });
    }; // End of let-else json.
    let Ok(saved) = serde_json::from_str::<SavedRecovery>(&json) else {
        return Err(CliError::PlanKindMismatch {
            id: plan_id.to_owned(),
        });
    }; // End of let-else saved.
    let is_known = saved.schema_version == RECOVERY_PLAN_SCHEMA_VERSION && saved.kind == SAVED_KIND;

    if is_known {
        Ok(saved)
    } else {
        Err(CliError::PlanUnreadable { path })
    } // End of if is_known.
} // End of fn load_recovery.

/// `recover restore`.
fn restore_plan(
    args: &RecoverRestoreArgs,
    deps: &RecoverDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let saved: SavedRecovery = load_recovery(context.data, &args.plan)?;
    let presented: PlanHash = args.confirm.trim().parse()?;
    let selected: Vec<CandidateId> = selection(&saved.plan, args.items.as_deref());
    let confirmed: ConfirmedRecoveryPlan =
        ConfirmedRecoveryPlan::confirm(saved.plan.clone(), &presented, &selected)?;
    let current: SourceBinding = source_binding(&saved.source)?;

    // The hash covers the plan's binding; this ties it to the source the file names now.
    confirmed.plan().source.check_matches(&current)?;
    let identity: VolumeIdentity = source_identity(&saved.source, deps)?;

    // Checked in a dry run too: the preview must not promise a destination that is refused.
    check_destination(
        &identity,
        deps.identity,
        &confirmed.plan().destination_folder,
    )?;

    if args.dry_run {
        let text: String = recover_text::render_preview(&confirmed, context.localizer)?;

        emit(context.out, &text)?;
        return Ok(Finish::Done);
    } // End of if dry_run.

    let mut blocks: Option<Box<dyn BlockSource>> = restore_blocks(&saved, args, deps, context)?;
    // Opened before anything is written: an audit log that cannot be opened stops the restore.
    let mut audit: FileAuditSink = FileAuditSink::open(&context.data.audit())?;
    let mut audit_head: Option<AuditReceipt> = None;
    let started_at: FileTime = (context.now)();
    let before = deps
        .free_space
        .free_space(&confirmed.plan().destination_folder)
        .ok();
    let summary: RestoreSummary = {
        let now = context.now;
        let mut recorder = |item: &RecoveryPlanItem, result: &ItemResult| {
            record_item_audit(
                &mut audit,
                &confirmed,
                (item, result),
                now(),
                &mut audit_head,
            )
        };
        let mut services = RestoreServices {
            probe: deps.identity,
            writer: deps.writer,
            content: deps.content,
            blocks: blocks
                .as_deref_mut()
                .map(|source| source as &mut dyn BlockSource),
            shadow: None,
            recorder: Some(&mut recorder),
        };

        restore(&confirmed, &identity, &mut services, context.cancel)?
    }; // End of block summary.
    let after = deps
        .free_space
        .free_space(&confirmed.plan().destination_folder)
        .ok();
    let finished_at: FileTime = (context.now)();

    let run = RecoveryRun {
        plan: &confirmed,
        summary: &summary,
        limitations: &saved.limitations,
        audit_head,
    };

    record_run(
        &run,
        (started_at, finished_at),
        (before, after),
        args.format,
        context,
    )
} // End of fn restore_plan.

/// Appends one item's audit entry right after its outcome and keeps the new head; an error
/// stops the restore after this item.
fn record_item_audit(
    audit: &mut FileAuditSink,
    confirmed: &ConfirmedRecoveryPlan,
    (item, result): (&RecoveryPlanItem, &ItemResult),
    time: FileTime,
    head: &mut Option<AuditReceipt>,
) -> Result<(), RecoveryError> {
    let receipt: AuditReceipt = append_item_audit(audit, confirmed, item, &result.outcome, time)?;

    *head = Some(receipt);
    Ok(())
} // End of fn record_item_audit.

/// The block source a restore reads pieces from: the image again, or the volume through the
/// helper (only with `--allow-admin`); none for a Recycle Bin plan.
fn restore_blocks(
    saved: &SavedRecovery,
    args: &RecoverRestoreArgs,
    deps: &RecoverDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Option<Box<dyn BlockSource>>, CliError> {
    match &saved.source {
        SavedSource::Image { path } => Ok(Some(deps.images.open_image(path)?)),
        SavedSource::Volume { volume } => {
            let drive: String = saved.plan.source_label.to_string_lossy();

            if !args.allow_admin {
                return Err(needs_admin(&drive));
            } // End of if not allow_admin.

            Ok(Some(open_volume(volume, &drive, deps, context)?))
        }
        SavedSource::RecycleBin { .. } => Ok(None),
    } // End of match source.
} // End of fn restore_blocks.

/// Writes the reports and the history record (the audit entries were appended per item),
/// then prints the result.
fn record_run(
    run: &RecoveryRun<'_>,
    times: (FileTime, FileTime),
    space: (Option<candor_os::FreeSpace>, Option<candor_os::FreeSpace>),
    format: ReportFormat,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let summary: &RestoreSummary = run.summary;
    let json: String = to_json(run)?;
    let markdown: String = to_markdown(run, context.localizer)?;
    let report_name: String = report_name(&run.plan.plan().id, times.0);
    let report_paths: Vec<PathBuf> = save_reports(context.data, &report_name, &json, &markdown)?;
    let measurements: Vec<VolumeMeasurement> = space
        .0
        .map(|before| VolumeMeasurement {
            before,
            after: space.1,
        })
        .into_iter()
        .collect();
    let inputs = HistoryInputs {
        started_at: times.0,
        finished_at: times.1,
        measurements,
        report_paths,
    };
    let record: HistoryRecord = history_record(run, inputs);

    open_history(context.data)?.insert(&record)?;

    let text: String = match format {
        ReportFormat::Text => recover_text::render_summary(summary, context.localizer)?,
        ReportFormat::Json => json,
        ReportFormat::Markdown | ReportFormat::Html => markdown,
    }; // End of match format.

    emit(context.out, &text)?;
    Ok(finish_of(summary, context.cancel.is_cancelled()))
} // End of fn record_run.

/// The report file name of one run: the plan id and the run's start time, so running the
/// same plan again never replaces the reports an earlier history record points to.
fn report_name(id: &RecoveryPlanId, started_at: FileTime) -> String {
    format!("{}-run-{:016x}", id.0, started_at.0)
} // End of fn report_name.

/// Saves `<data>\reports\<name>.json` and `.md`.
fn save_reports(
    data: &DataDir,
    name: &str,
    json: &str,
    markdown: &str,
) -> Result<Vec<PathBuf>, CliError> {
    let folder: PathBuf = data.reports();

    ensure_dir(&folder)?;

    let (json_path, markdown_path): (PathBuf, PathBuf) = free_report_paths(&folder, name)?;

    write_file(&json_path, json)?;
    write_file(&markdown_path, markdown)?;
    Ok(vec![json_path, markdown_path])
} // End of fn save_reports.

/// The first `<name>.json`/`.md` pair (then `<name>-2`, `<name>-3` ...) where neither file
/// exists, so an earlier run's reports are never replaced.
fn free_report_paths(folder: &Path, name: &str) -> Result<(PathBuf, PathBuf), CliError> {
    'done: {
        for number in 1..=MAX_REPORT_SUFFIX {
            let stem: String = if number == 1 {
                name.to_owned()
            } else {
                format!("{name}-{number}")
            }; // End of if number.
            let json_path: PathBuf = folder.join(format!("{stem}.json"));
            let markdown_path: PathBuf = folder.join(format!("{stem}.md"));
            let is_free = !json_path.exists() && !markdown_path.exists();

            if is_free {
                break 'done Ok((json_path, markdown_path));
            } // End of if is_free.
        } // End of for number.

        let taken: PathBuf = folder.join(format!("{name}.json"));
        let source = std::io::Error::from(std::io::ErrorKind::AlreadyExists);

        Err(CliError::write_file(&taken, source))
    } // End of block 'done.
} // End of fn free_report_paths.

/// Problems when any selected item was not written; cancelled wins.
fn finish_of(summary: &RestoreSummary, was_cancelled: bool) -> Finish {
    let all_written = usize::try_from(summary.files_written)
        .is_ok_and(|written| written == summary.results.len());

    if was_cancelled {
        Finish::Cancelled
    } else if all_written {
        Finish::Done
    } else {
        Finish::Problems
    } // End of if was_cancelled.
} // End of fn finish_of.

/// The `--item` ids, or the plan's default selection (Intact items whose structure check did
/// not fail; Review items are restored only when named with `--item`).
fn selection(plan: &RecoveryPlan, items: Option<&[u32]>) -> Vec<CandidateId> {
    match items {
        Some(ids) => ids.iter().map(|id| CandidateId(*id)).collect(),
        None => plan.default_selection(),
    } // End of match items.
} // End of fn selection.

/// `recover image`: a sector copy of a volume into a new file plus a SHA-256 sidecar.
fn image(
    args: &ImageArgs,
    deps: &RecoverDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let volume: WideText = volume_guid(&args.volume, deps)?;

    check_copy_destination(&args.to, &volume, deps.identity)?;

    let drive: String = args.volume.to_string_lossy().into_owned();
    let mut source: Box<dyn BlockSource> = open_volume(&volume, &drive, deps, context)?;
    let sidecar: PathBuf = sidecar_path(&args.to);
    // Re-checked right before the first byte is written: the destination may have changed.
    check_copy_destination(&args.to, &volume, deps.identity)?;

    let copied: ImageCopy = copy_blocks(source.as_mut(), &args.to, deps.writer, context.cancel)?;
    let file_name: String = args
        .to
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let sidecar_text: String = format!("{} *{file_name}\n", copied.sha256);
    let mut sidecar_sink = deps.writer.create_new(&sidecar)?;

    sidecar_sink.write_all(sidecar_text.as_bytes())?;
    sidecar_sink.finish()?;

    let text: String = recover_text::render_image(&args.to, &sidecar, &copied, context.localizer)?;

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn image.

/// What an image copy wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageCopy {
    /// Bytes copied.
    pub bytes: u64,
    /// The SHA-256 of the copy, lowercase hex.
    pub sha256: String,
} // End of struct ImageCopy.

/// `<file>.sha256` next to the image.
fn sidecar_path(image: &Path) -> PathBuf {
    let mut name: OsString = image.as_os_str().to_owned();

    name.push(".sha256");
    PathBuf::from(name)
} // End of fn sidecar_path.

/// Copies every byte of `source` into a new file at `to`, hashing as it goes.
///
/// # Errors
///
/// [`CliError::Os`] when the file exists or a write fails; [`CliError::Core`] for a block read
/// failure or cancellation (the partial file stays, and is reported, never deleted silently).
pub fn copy_blocks(
    source: &mut dyn BlockSource,
    to: &Path,
    writer: &dyn RecoveredFileWriter,
    cancel: &CancelToken,
) -> Result<ImageCopy, CliError> {
    let total: u64 = source.total_bytes();
    let mut sink = writer.create_new(to)?;
    let mut hasher = Sha256::new();
    let mut offset: u64 = 0;
    let mut buffer: Vec<u8> = Vec::new();

    while has_bytes_left(offset, total) {
        cancel
            .check()
            .map_err(|_| candor_core::recovery::RecoveryError::Cancelled)?;

        let length: u64 = IMAGE_CHUNK_BYTES.min(total.saturating_sub(offset));
        let size: usize =
            usize::try_from(length).map_err(|_| candor_core::recovery::RecoveryError::Block {
                step: candor_core::recovery::RecoveryStep::ReadContent,
                source: candor_os::BlockError::TooLarge { length },
            })?;

        buffer.resize(size, 0);
        source.read_at(offset, &mut buffer).map_err(|error| {
            candor_core::recovery::RecoveryError::Block {
                step: candor_core::recovery::RecoveryStep::ReadContent,
                source: error,
            }
        })?;
        hasher.update(&buffer);
        sink.write_all(&buffer)?;
        offset = offset.saturating_add(length);
    } // End of while has_bytes_left.

    sink.finish()?;

    let sha256: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    Ok(ImageCopy {
        bytes: offset,
        sha256,
    })
} // End of fn copy_blocks.

/// True while `offset` is below `total`.
fn has_bytes_left(offset: u64, total: u64) -> bool {
    offset < total
} // End of fn has_bytes_left.

/// Refusal of a source or destination, as a CLI error.
impl From<RecoveryTargetRefusal> for CliError {
    fn from(refusal: RecoveryTargetRefusal) -> Self {
        Self::RecoveryTarget(refusal)
    } // End of fn from.
} // End of impl From<RecoveryTargetRefusal> for CliError.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_root_adds_the_separator_once() {
        assert_eq!(drive_root(&OsString::from("E:")), PathBuf::from("E:\\"));
        assert_eq!(drive_root(&OsString::from("E:\\")), PathBuf::from("E:\\"));
    } // End of fn drive_root_adds_the_separator_once.

    #[test]
    fn the_system_root_is_recognized_case_insensitively() {
        let system: PathBuf = PathBuf::from("C:\\");

        assert!(is_system_root(Path::new("c:\\"), Some(&system)));
        assert!(!is_system_root(Path::new("E:\\"), Some(&system)));
        assert!(!is_system_root(Path::new("C:\\"), None));
    } // End of fn the_system_root_is_recognized_case_insensitively.

    #[test]
    fn sidecar_sits_next_to_the_image() {
        assert_eq!(
            sidecar_path(Path::new("F:\\e.img")),
            PathBuf::from("F:\\e.img.sha256")
        );
    } // End of fn sidecar_sits_next_to_the_image.

    #[test]
    fn a_cleanup_plan_file_is_not_a_recovery_plan() {
        let cleanup = r#"{"schema_version":1,"id":"p1","items":[]}"#;

        assert!(serde_json::from_str::<SavedRecovery>(cleanup).is_err());
    } // End of fn a_cleanup_plan_file_is_not_a_recovery_plan.

    #[test]
    fn the_elevation_notice_names_the_drive() {
        let localizer = crate::i18n::Localizer::en_us().unwrap();

        let text: String = elevation_notice_text("E:", &localizer);

        assert!(text.contains("Read E: sector by sector"), "{text}");
        assert!(!text.contains("recovery-elevation"), "{text}");
    } // End of fn the_elevation_notice_names_the_drive.

    #[test]
    fn virtual_disks_are_refused_as_raw_images_and_raw_images_are_not() {
        let refused = image_path(Path::new("D:\\disks\\card.VHDX"));

        assert!(matches!(refused, Err(CliError::RecoveryImageNotRaw { .. })));
        assert!(is_virtual_disk(Path::new("card.vhd")));
        assert!(!is_virtual_disk(Path::new("card.img")));
        assert!(!is_virtual_disk(Path::new("card.vhdx.img")));
    } // End of fn virtual_disks_are_refused_as_raw_images_and_raw_images_are_not.

    #[test]
    fn each_run_of_a_plan_gets_its_own_report_name() {
        let id = RecoveryPlanId("recover-1".to_owned());

        assert_ne!(report_name(&id, FileTime(1)), report_name(&id, FileTime(2)));
        assert!(report_name(&id, FileTime(1)).starts_with("recover-1-run-"));
    } // End of fn each_run_of_a_plan_gets_its_own_report_name.
} // End of mod tests.
