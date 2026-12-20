//! Runs `candor recover scan --to` and `candor recover restore` in process over a synthetic
//! FAT32 image written under `CANDOR_TEST_ROOT` (testkit `Sandbox`). The image and the
//! destination folder are told apart by a fake volume identity (two volumes on two disks), so
//! nothing outside the sandbox is read or written and no administrator rights are needed.

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers fail the test on any unexpected error"
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use candor_cli::CliError;
use candor_cli::care::{CareContext, Finish};
use candor_cli::care_args::ReportFormat;
use candor_cli::data_dir::DataDir;
use candor_cli::i18n::Localizer;
use candor_cli::recover::{RecoverDeps, SavedRecovery, SavedSource, run_recover};
use candor_cli::recover_args::{
    RecoverCommand, RecoverCommon, RecoverRestoreArgs, RecoverScanArgs, RecoverSource,
};
use candor_core::error::CoreError;
use candor_core::recovery::limits::SourceFileSystem;
use candor_core::recovery::plan::recovery_plan_hash;
use candor_core::recovery::{CarveScope, RecoveryError};
use candor_os::{CancelToken, FileTime, RecycleBinReader, VolumeIdentity, WideText};
use candor_os_windows::image_file::WindowsRawVolumeReader;
use candor_testkit::fakes::cleaning::FakeFreeSpace;
use candor_testkit::fakes::recovery::{
    FakeRecycleBinReader, FakeVolumeIdentity, SandboxFileReader, SandboxRecoveredFiles,
};
use candor_testkit::images::Scenario;
use candor_testkit::images::fat32::{HighWordDeletion, fat32_image};
use candor_testkit::{Sandbox, SandboxError};

/// The sandbox, the data folder and the fakes of one test.
struct Rig {
    sandbox: Arc<Sandbox>,
    data: DataDir,
    localizer: Localizer,
    images: WindowsRawVolumeReader,
    identity: FakeVolumeIdentity,
    recycle: FakeRecycleBinReader,
    writer: SandboxRecoveredFiles,
    content: SandboxFileReader,
    free_space: FakeFreeSpace,
} // End of struct Rig.

impl Rig {
    /// A rig with the S2 image in `img\` and the destination `out\` on another fake volume.
    fn new(name: &str) -> Option<Self> {
        let sandbox: Arc<Sandbox> = match Sandbox::new(name) {
            Ok(sandbox) => Arc::new(sandbox),
            Err(SandboxError::RootNotSet) => {
                eprintln!("skipped: CANDOR_TEST_ROOT is not set");
                return None;
            }
            Err(error) => panic!("sandbox refused: {error}"),
        };
        let image = fat32_image(Scenario::S2, HighWordDeletion::Clear).unwrap();

        std::fs::create_dir_all(sandbox.path().join("img")).unwrap();
        std::fs::write(sandbox.path().join(r"img\s2.img"), &image.bytes).unwrap();

        let mut identity = FakeVolumeIdentity::new();

        identity
            .add_prefix(sandbox.path().join("img"), volume("{aaaa}", 1))
            .add_prefix(sandbox.path().join("out"), volume("{bbbb}", 2))
            .add_prefix(sandbox.path().join("data"), volume("{bbbb}", 2));

        Some(Self {
            data: DataDir::resolve(Some(&sandbox.path().join("data")), None).unwrap(),
            localizer: Localizer::en_us().unwrap(),
            images: WindowsRawVolumeReader::new(),
            identity,
            recycle: FakeRecycleBinReader::new(),
            writer: SandboxRecoveredFiles::new(Arc::clone(&sandbox)),
            content: SandboxFileReader::new(Arc::clone(&sandbox)),
            free_space: FakeFreeSpace::default(),
            sandbox,
        })
    } // End of fn new.

    fn image(&self) -> PathBuf {
        std::fs::canonicalize(self.sandbox.path().join(r"img\s2.img")).unwrap()
    } // End of fn image.

    fn out(&self) -> PathBuf {
        self.sandbox.path().join("out")
    } // End of fn out.

    /// Runs one recover command and returns how it ended and its output.
    fn run(&self, command: &RecoverCommand) -> Result<(Finish, String), CliError> {
        let recycle: &FakeRecycleBinReader = &self.recycle;
        let list_drive = |_: &Path, cancel: &CancelToken| recycle.list(cancel);
        let volume_file_system = |_: &Path| SourceFileSystem::Unknown;
        let deps = RecoverDeps {
            images: &self.images,
            identity: &self.identity,
            recycle: &self.recycle,
            list_drive: &list_drive,
            writer: &self.writer,
            content: &self.content,
            free_space: &self.free_space,
            sessions: None,
            volume_file_system: &volume_file_system,
            system_root: None,
        };
        let cancel = CancelToken::new();
        let now = || FileTime(133_000_000_000_000_000);
        let mut out: Vec<u8> = Vec::new();
        let mut notices: Vec<u8> = Vec::new();
        let mut context = CareContext {
            localizer: &self.localizer,
            data: &self.data,
            cancel: &cancel,
            now: &now,
            out: &mut out,
            notices: &mut notices,
        };
        let finish: Finish = run_recover(command, &deps, &mut context)?;

        Ok((finish, String::from_utf8(out).unwrap()))
    } // End of fn run.

    /// Scans the image with `--to out` and returns the saved plan and its code.
    fn scan_and_save(&self) -> (SavedRecovery, String) {
        let scan = RecoverCommand::Scan(RecoverScanArgs {
            source: RecoverSource::Image(self.image()),
            deep: CarveScope::FreeSpace,
            to: Some(self.out()),
            max_candidates: 1000,
            allow_admin: false,
            common: RecoverCommon::default(),
        });

        self.run(&scan).unwrap();

        let saved: SavedRecovery = self.saved_plan();
        let code: String = recovery_plan_hash(&saved.plan).unwrap().to_string();

        (saved, code)
    } // End of fn scan_and_save.

    fn saved_plan(&self) -> SavedRecovery {
        let entry = std::fs::read_dir(self.data.plans())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();

        serde_json::from_str(&std::fs::read_to_string(entry.path()).unwrap()).unwrap()
    } // End of fn saved_plan.

    fn restore(&self, plan: &str, code: &str, dry_run: bool) -> Result<(Finish, String), CliError> {
        self.run(&RecoverCommand::Restore(RecoverRestoreArgs {
            plan: plan.to_owned(),
            confirm: code.to_owned(),
            items: None,
            dry_run,
            allow_admin: false,
            format: ReportFormat::Text,
            common: RecoverCommon::default(),
        }))
    } // End of fn restore.
} // End of impl Rig.

fn volume(guid: &str, disk: u32) -> VolumeIdentity {
    VolumeIdentity {
        volume_guid_path: WideText::from_str_units(&format!("\\\\?\\Volume{guid}\\")),
        disk_numbers: vec![disk],
    }
} // End of fn volume.

/// The total size of the files directly in `folder`.
fn folder_bytes(folder: &Path) -> u64 {
    std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum()
} // End of fn folder_bytes.

fn file_count(folder: &Path) -> usize {
    std::fs::read_dir(folder).map_or(0, |entries| entries.count())
} // End of fn file_count.

#[test]
fn a_wrong_code_is_refused_and_nothing_is_written() {
    let Some(rig) = Rig::new("recover-restore-wrong-code") else {
        return;
    };
    let (saved, _) = rig.scan_and_save();
    let wrong: String = "0".repeat(64);

    let result = rig.restore(&saved.plan.id.0, &wrong, false);

    assert!(result.is_err(), "{result:?}");
    assert!(rig.writer.created().is_empty());
    assert!(!rig.data.audit().exists());
} // End of fn a_wrong_code_is_refused_and_nothing_is_written.

#[test]
fn a_dry_run_lists_the_files_and_writes_nothing() {
    let Some(rig) = Rig::new("recover-restore-dry-run") else {
        return;
    };
    let (saved, code) = rig.scan_and_save();

    let (finish, text) = rig.restore(&saved.plan.id.0, &code, true).unwrap();

    assert_eq!(finish, Finish::Done);
    assert!(text.contains("Dry run"), "{text}");
    assert!(rig.writer.created().is_empty());
    assert_eq!(file_count(&rig.data.reports()), 0);
} // End of fn a_dry_run_lists_the_files_and_writes_nothing.

#[test]
fn a_restore_writes_the_files_reports_audit_and_history() {
    let Some(rig) = Rig::new("recover-restore-run") else {
        return;
    };
    let (saved, code) = rig.scan_and_save();
    let preselected: usize = saved.plan.default_selection().len();

    let (_, text) = rig.restore(&saved.plan.id.0, &code, false).unwrap();
    let (_, again) = rig.restore(&saved.plan.id.0, &code, false).unwrap();

    assert!(preselected > 0, "the S2 image has intact deleted files");
    assert!(!text.is_empty() && !again.is_empty());
    assert_eq!(
        rig.writer.created().len(),
        preselected * 2,
        "the second run never overwrote"
    );
    assert_eq!(
        file_count(&rig.data.reports()),
        4,
        "each run keeps its own two reports"
    );
    assert!(
        folder_bytes(&rig.data.audit()) > 0,
        "every item was audited"
    );
    assert!(rig.data.history().exists());
} // End of fn a_restore_writes_the_files_reports_audit_and_history.

#[test]
fn an_edited_source_in_the_plan_file_is_refused() {
    let Some(rig) = Rig::new("recover-restore-source") else {
        return;
    };
    let (mut saved, code) = rig.scan_and_save();
    let other: PathBuf = rig.sandbox.path().join(r"img\other.img");

    std::fs::copy(rig.image(), &other).unwrap();
    saved.source = SavedSource::Image {
        path: std::fs::canonicalize(&other).unwrap(),
    };
    std::fs::write(
        rig.data.plan_file(&saved.plan.id.0).unwrap(),
        serde_json::to_string(&saved).unwrap(),
    )
    .unwrap();

    let result = rig.restore(&saved.plan.id.0, &code, false);

    assert!(
        matches!(
            result,
            Err(CliError::Core(CoreError::Recovery(
                RecoveryError::SourceChanged
            )))
        ),
        "{result:?}"
    );
    assert!(rig.writer.created().is_empty());
} // End of fn an_edited_source_in_the_plan_file_is_refused.

#[test]
fn an_unknown_plan_points_to_the_recovery_scan() {
    let Some(rig) = Rig::new("recover-restore-unknown") else {
        return;
    };

    let result = rig.restore("recover-0000000000000000", &"0".repeat(64), false);

    assert!(
        matches!(result, Err(CliError::RecoveryPlanNotFound { .. })),
        "{result:?}"
    );
} // End of fn an_unknown_plan_points_to_the_recovery_scan.
