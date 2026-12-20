//! In-memory fakes of the cleaning traits of `candor-os`.
//!
//! Each fake holds scripted answers in plain maps and records what callers asked, so tests can
//! assert, for example, the exact arguments an OS tool would have received. None of them
//! touches the real system: no real known folder, Recycle Bin, process list or OS tool.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use candor_os::{
    CancelToken, CommandOutput, Elevation, FileIdentity, FileIdentityInfo, FreeSpace,
    FreeSpaceProbe, InUseProbe, KnownFolder, KnownFolders, OsCommand, OsCommandRunner, OsError,
    OsErrorKind, OsOperation, OsTarget, ProcessUse, RecycleBin, RecycleBinUsage, SyncProvider,
    SyncRootProbe,
};

/// Locks `mutex`, keeping the data after a panic in another test thread (the data is plain
/// records, still meaningful).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
} // End of fn lock.

/// The error a fake returns for a path it was not scripted with.
fn not_found(operation: OsOperation, path: &Path) -> OsError {
    OsError::new(
        operation,
        OsTarget::Path(path.to_path_buf()),
        OsErrorKind::NotFound,
    )
} // End of fn not_found.

/// Known folders and environment variables from maps.
#[derive(Debug, Default)]
pub struct FakeKnownFolders {
    folders: BTreeMap<KnownFolder, PathBuf>,
    env: BTreeMap<OsString, OsString>,
} // End of struct FakeKnownFolders.

impl FakeKnownFolders {
    /// Every known folder placed under `root` with its usual relative layout (`Users\me`,
    /// `Users\me\AppData\Local`, `Windows`, `Program Files`, ...), and `TEMP` set to
    /// `<profile>\AppData\Local\Temp`. Use a sandbox path as `root`.
    #[must_use]
    pub fn under(root: &Path) -> Self {
        let profile: PathBuf = root.join("Users").join("me");
        let local: PathBuf = profile.join("AppData").join("Local");
        let temp: PathBuf = local.join("Temp");
        let folders: BTreeMap<KnownFolder, PathBuf> = BTreeMap::from([
            (KnownFolder::Profile, profile.clone()),
            (KnownFolder::LocalAppData, local.clone()),
            (
                KnownFolder::RoamingAppData,
                profile.join("AppData").join("Roaming"),
            ),
            (KnownFolder::UserPrograms, local.join("Programs")),
            (KnownFolder::Downloads, profile.join("Downloads")),
            (KnownFolder::Temp, temp.clone()),
            (KnownFolder::Windows, root.join("Windows")),
            (KnownFolder::ProgramFiles, root.join("Program Files")),
            (
                KnownFolder::ProgramFilesX86,
                root.join("Program Files (x86)"),
            ),
            (KnownFolder::ProgramData, root.join("ProgramData")),
            (KnownFolder::UserProfiles, root.join("Users")),
        ]);
        let env: BTreeMap<OsString, OsString> = BTreeMap::from([
            (OsString::from("TEMP"), temp.clone().into_os_string()),
            (OsString::from("TMP"), temp.into_os_string()),
            (OsString::from("LOCALAPPDATA"), local.into_os_string()),
        ]);

        Self { folders, env }
    } // End of fn under.

    /// Sets one folder.
    #[must_use]
    pub fn with_folder(mut self, folder: KnownFolder, path: PathBuf) -> Self {
        self.folders.insert(folder, path);
        self
    } // End of fn with_folder.

    /// Sets one environment variable.
    #[must_use]
    pub fn with_env(mut self, name: &str, value: impl Into<OsString>) -> Self {
        self.env.insert(OsString::from(name), value.into());
        self
    } // End of fn with_env.
} // End of impl FakeKnownFolders.

impl KnownFolders for FakeKnownFolders {
    fn path(&self, folder: KnownFolder) -> Result<PathBuf, OsError> {
        self.folders.get(&folder).cloned().ok_or_else(|| {
            OsError::new(
                OsOperation::ResolveKnownFolder,
                OsTarget::System,
                OsErrorKind::NotFound,
            )
        })
    } // End of fn path.

    fn env_var(&self, name: &OsStr) -> Option<OsString> {
        self.env.get(name).cloned()
    } // End of fn env_var.
} // End of impl KnownFolders for FakeKnownFolders.

/// File identities from a map; unknown paths are `NotFound`.
#[derive(Debug, Default)]
pub struct FakeIdentity {
    identities: Mutex<BTreeMap<PathBuf, FileIdentityInfo>>,
} // End of struct FakeIdentity.

impl FakeIdentity {
    /// Sets (or replaces) the identity of `path`; replacing simulates a change after planning.
    pub fn set(&self, path: PathBuf, identity: FileIdentityInfo) {
        lock(&self.identities).insert(path, identity);
    } // End of fn set.

    /// Forgets `path` (it no longer exists).
    pub fn remove(&self, path: &Path) {
        lock(&self.identities).remove(path);
    } // End of fn remove.
} // End of impl FakeIdentity.

impl FileIdentity for FakeIdentity {
    fn identify(&self, path: &Path) -> Result<FileIdentityInfo, OsError> {
        lock(&self.identities)
            .get(path)
            .cloned()
            .ok_or_else(|| not_found(OsOperation::IdentifyFile, path))
    } // End of fn identify.
} // End of impl FileIdentity for FakeIdentity.

/// Files held open by scripted processes.
#[derive(Debug, Default)]
pub struct FakeInUse {
    users: Mutex<BTreeMap<PathBuf, Vec<ProcessUse>>>,
    asked: Mutex<Vec<PathBuf>>,
} // End of struct FakeInUse.

impl FakeInUse {
    /// Marks `path` as held open by `process`.
    pub fn hold(&self, path: PathBuf, process: ProcessUse) {
        lock(&self.users).entry(path).or_default().push(process);
    } // End of fn hold.

    /// Every path asked about, in order.
    #[must_use]
    pub fn asked(&self) -> Vec<PathBuf> {
        lock(&self.asked).clone()
    } // End of fn asked.
} // End of impl FakeInUse.

impl InUseProbe for FakeInUse {
    fn users_of(&self, path: &Path, cancel: &CancelToken) -> Result<Vec<ProcessUse>, OsError> {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(OsError::cancelled(
                OsOperation::QueryFilesInUse,
                OsTarget::Path(path.to_path_buf()),
            ));
        } // End of if is_cancelled.

        lock(&self.asked).push(path.to_path_buf());
        Ok(lock(&self.users).get(path).cloned().unwrap_or_default())
    } // End of fn users_of.
} // End of impl InUseProbe for FakeInUse.

/// Sync roots by folder prefix (exact component prefix, as given).
#[derive(Debug, Default)]
pub struct FakeSyncRoots {
    roots: Vec<(PathBuf, SyncProvider)>,
} // End of struct FakeSyncRoots.

impl FakeSyncRoots {
    /// Declares `root` as synced by `provider`.
    #[must_use]
    pub fn with_root(mut self, root: PathBuf, provider: &str) -> Self {
        let provider = SyncProvider {
            name: provider.to_owned(),
        };

        self.roots.push((root, provider));
        self
    } // End of fn with_root.
} // End of impl FakeSyncRoots.

impl SyncRootProbe for FakeSyncRoots {
    fn sync_provider(&self, path: &Path) -> Result<Option<SyncProvider>, OsError> {
        let found: Option<SyncProvider> = self
            .roots
            .iter()
            .find(|(root, _)| path.starts_with(root))
            .map(|(_, provider)| provider.clone());

        Ok(found)
    } // End of fn sync_provider.
} // End of impl SyncRootProbe for FakeSyncRoots.

/// Free-space readings served in order per volume root; the last one repeats.
#[derive(Debug, Default)]
pub struct FakeFreeSpace {
    readings: Mutex<BTreeMap<PathBuf, VecDeque<FreeSpace>>>,
} // End of struct FakeFreeSpace.

impl FakeFreeSpace {
    /// Queues one reading for the volume whose root is `reading.volume_root`.
    pub fn push(&self, reading: FreeSpace) {
        lock(&self.readings)
            .entry(reading.volume_root.clone())
            .or_default()
            .push_back(reading);
    } // End of fn push.
} // End of impl FakeFreeSpace.

impl FreeSpaceProbe for FakeFreeSpace {
    fn free_space(&self, path: &Path) -> Result<FreeSpace, OsError> {
        let mut readings = lock(&self.readings);
        let queue: Option<&mut VecDeque<FreeSpace>> = readings
            .iter_mut()
            .find(|(root, _)| path.starts_with(root))
            .map(|(_, queue)| queue);
        let Some(queue) = queue else {
            return Err(not_found(OsOperation::QueryFreeSpace, path));
        }; // End of let-else queue.
        let has_more = queue.len() > 1;
        let reading: Option<FreeSpace> = if has_more {
            queue.pop_front()
        } else {
            queue.front().cloned()
        }; // End of if has_more.

        reading.ok_or_else(|| not_found(OsOperation::QueryFreeSpace, path))
    } // End of fn free_space.
} // End of impl FreeSpaceProbe for FakeFreeSpace.

/// A Recycle Bin that records what was sent to it; `refuse_under` simulates a volume without
/// one.
#[derive(Debug, Default)]
pub struct FakeRecycleBin {
    recycled: Mutex<Vec<PathBuf>>,
    refused_roots: Vec<PathBuf>,
} // End of struct FakeRecycleBin.

impl FakeRecycleBin {
    /// Paths under `root` fail with `Unsupported`, as on a volume with no Recycle Bin.
    #[must_use]
    pub fn refuse_under(mut self, root: PathBuf) -> Self {
        self.refused_roots.push(root);
        self
    } // End of fn refuse_under.

    /// Every recycled path, in order.
    #[must_use]
    pub fn recycled(&self) -> Vec<PathBuf> {
        lock(&self.recycled).clone()
    } // End of fn recycled.
} // End of impl FakeRecycleBin.

impl RecycleBin for FakeRecycleBin {
    fn recycle(&self, path: &Path) -> Result<(), OsError> {
        let is_refused = self.refused_roots.iter().any(|root| path.starts_with(root));

        if is_refused {
            return Err(OsError::new(
                OsOperation::RecycleFile,
                OsTarget::Path(path.to_path_buf()),
                OsErrorKind::Unsupported,
            ));
        } // End of if is_refused.

        lock(&self.recycled).push(path.to_path_buf());
        Ok(())
    } // End of fn recycle.

    fn usage(&self, _drive_root: &Path) -> Result<RecycleBinUsage, OsError> {
        let items: u64 = u64::try_from(lock(&self.recycled).len()).unwrap_or(u64::MAX);

        Ok(RecycleBinUsage { bytes: 0, items })
    } // End of fn usage.
} // End of impl RecycleBin for FakeRecycleBin.

/// An OS-command runner that records every command and returns scripted output.
#[derive(Debug, Default)]
pub struct FakeRunner {
    outputs: Mutex<BTreeMap<String, CommandOutput>>,
    ran: Mutex<Vec<OsCommand>>,
} // End of struct FakeRunner.

impl FakeRunner {
    /// The key of a command: program and arguments joined by spaces.
    fn key(command: &OsCommand) -> String {
        let args: Vec<String> = command
            .args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();

        format!("{:?} {}", command.program, args.join(" "))
    } // End of fn key.

    /// Scripts the output of `command` (otherwise it returns exit code 0 and no output).
    pub fn script(&self, command: &OsCommand, output: CommandOutput) {
        lock(&self.outputs).insert(Self::key(command), output);
    } // End of fn script.

    /// Every command run, in order.
    #[must_use]
    pub fn ran(&self) -> Vec<OsCommand> {
        lock(&self.ran).clone()
    } // End of fn ran.
} // End of impl FakeRunner.

impl OsCommandRunner for FakeRunner {
    fn run(&self, command: &OsCommand, cancel: &CancelToken) -> Result<CommandOutput, OsError> {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(OsError::cancelled(
                OsOperation::RunCommand,
                OsTarget::System,
            ));
        } // End of if is_cancelled.

        lock(&self.ran).push(command.clone());
        Ok(lock(&self.outputs)
            .get(&Self::key(command))
            .cloned()
            .unwrap_or_default())
    } // End of fn run.
} // End of impl OsCommandRunner for FakeRunner.

/// Elevation that never elevates: it records each request and returns scripted responses.
#[derive(Debug, Default)]
pub struct FakeElevation {
    is_elevated: bool,
    responses: Mutex<VecDeque<Vec<u8>>>,
    requests: Mutex<Vec<Vec<u8>>>,
} // End of struct FakeElevation.

impl FakeElevation {
    /// Reports the process as already elevated.
    #[must_use]
    pub fn elevated(mut self) -> Self {
        self.is_elevated = true;
        self
    } // End of fn elevated.

    /// Queues the next response bytes.
    pub fn push_response(&self, response: Vec<u8>) {
        lock(&self.responses).push_back(response);
    } // End of fn push_response.

    /// Every request sent, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<Vec<u8>> {
        lock(&self.requests).clone()
    } // End of fn requests.
} // End of impl FakeElevation.

impl Elevation for FakeElevation {
    fn is_elevated(&self) -> Result<bool, OsError> {
        Ok(self.is_elevated)
    } // End of fn is_elevated.

    fn run_elevated(&self, request: &[u8], cancel: &CancelToken) -> Result<Vec<u8>, OsError> {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(OsError::cancelled(OsOperation::Elevate, OsTarget::System));
        } // End of if is_cancelled.

        lock(&self.requests).push(request.to_vec());
        lock(&self.responses).pop_front().ok_or_else(|| {
            OsError::new(
                OsOperation::Elevate,
                OsTarget::System,
                OsErrorKind::Unsupported,
            )
        })
    } // End of fn run_elevated.
} // End of impl Elevation for FakeElevation.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::SystemProgram;

    #[test]
    fn runner_records_exact_arguments() {
        let runner = FakeRunner::default();
        let command = OsCommand {
            program: SystemProgram::Dism,
            args: vec![OsString::from("/Online"), OsString::from("/Cleanup-Image")],
        };

        runner.run(&command, &CancelToken::new()).unwrap();

        assert_eq!(runner.ran(), vec![command]);
    } // End of fn runner_records_exact_arguments.

    #[test]
    fn known_folders_stay_under_the_root() {
        let root = PathBuf::from(r"D:\CandorTestRoot\x");
        let folders = FakeKnownFolders::under(&root);

        assert!(folders.path(KnownFolder::Temp).unwrap().starts_with(&root));
        assert!(folders.env_var(OsStr::new("TEMP")).is_some());
    } // End of fn known_folders_stay_under_the_root.
} // End of mod tests.
