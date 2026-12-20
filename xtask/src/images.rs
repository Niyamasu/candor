//! `cargo xtask images`: builds the Windows-made recovery images (part H.2 "Tests", the
//! reference images) for the elevated CI job. Never run it on a developer's PC.
//!
//! For each file system (NTFS, exFAT, FAT32) three images are built: `main` (S1 to S4 and S7,
//! plus a live control file), `trim` (S5) and `format` (S6). Each image is a dynamic VHDX
//! created through virtdisk's `CreateVirtualDisk` (by `diskpart create vdisk`, which needs no
//! Hyper-V module), attached with `Mount-DiskImage`, given one MBR partition and formatted
//! with `Format-Volume`. The scenario writes its files, records their clusters
//! (`fsutil file queryextents`) and SHA-256 (`Get-FileHash`) before deleting anything, then
//! deletes them the way the scenario says. The VHDX is detached, attached again read-only and
//! its partition is copied byte for byte into `<name>.img` (a raw volume image); the VHDX is
//! then removed. The ground truth (`<name>.truth.json`, the shape of
//! `candor_testkit::images::truth::GroundTruth`) states each file's extents in image bytes and
//! the outcome found by comparing the final image bytes with the originals, so nothing is
//! assumed: a cluster that Windows reused shows up as an overwrite.
//!
//! Safety: it refuses to run unless `CANDOR_ELEVATED_IMAGES=1` is set and the process is
//! elevated; it touches only the image files it creates in its output folder (it never
//! overwrites one) and the volumes of those images. A live control file per image checks the
//! cluster-to-byte mapping; a mismatch fails the run instead of writing a wrong truth.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::run::{XtaskError, capture, workspace_root};

/// The variable that must be `1` for the images to be built.
pub const OPT_IN_VARIABLE: &str = "CANDOR_ELEVATED_IMAGES";

/// The usage text of the command.
const USAGE: &str = "usage: cargo xtask images [--out DIR] [--fs ntfs|exfat|fat32|all]";

/// The size of every virtual disk.
const IMAGE_MEGABYTES: u64 = 64;

/// The bytes copied per read when an image is converted to raw.
const COPY_CHUNK_BYTES: u64 = 1024 * 1024;

/// The volume label every image gets.
const VOLUME_LABEL: &str = "CANDORTEST";

/// The size of an S1 file (small enough to stay resident in its NTFS record).
const RESIDENT_BYTES: usize = 300;

/// The size of the large S2, S4 and S6 files.
const LARGE_BYTES: usize = 2 * 1024 * 1024;

/// The size of the control and S7 files.
const SMALL_BYTES: usize = 64 * 1024;

/// The bytes the S4 overwrite file writes after the S4 file is deleted.
const OVERWRITE_BYTES: usize = 1024 * 1024;

/// The filler files written before the S3 file (every other one is deleted to leave holes).
const S3_FILLERS: usize = 32;

/// The clusters of one S3 filler.
const S3_FILLER_CLUSTERS: usize = 4;

/// An LCN of `-1` marks a run with no clusters (sparse or virtual).
const NO_LCN: u64 = u64::MAX;

/// The bytes of a ZIP local file header without its name.
const ZIP_LOCAL_HEADER_BYTES: usize = 30;

/// The bytes of a ZIP central directory entry without its name.
const ZIP_CENTRAL_ENTRY_BYTES: usize = 46;

/// The bytes of a ZIP end-of-central-directory record.
const ZIP_END_BYTES: usize = 22;

/// The member name inside every scenario ZIP.
const ZIP_MEMBER: &str = "data.bin";

/// Runs `cargo xtask images`.
///
/// # Errors
///
/// [`XtaskError::Limitation`] when not opted in or not elevated, [`XtaskError::Usage`] for bad
/// arguments, and the error of any step that fails.
pub fn run(args: &[String]) -> Result<(), XtaskError> {
    let options: Options = parse_args(args)?;
    let opt_in: Option<std::ffi::OsString> = std::env::var_os(OPT_IN_VARIABLE);

    ensure_opted_in(opt_in.as_deref())?;
    ensure_elevated()?;
    std::fs::create_dir_all(&options.out).map_err(|source| io_error(&options.out, source))?;

    for file_system in &options.file_systems {
        for kind in ImageKind::ALL {
            build_image(&options.out, *file_system, kind)?;
        } // End of for kind.
    } // End of for file_system.

    Ok(())
} // End of fn run.

/// The parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    /// Where the images and truth files go.
    out: PathBuf,
    /// The file systems to build.
    file_systems: Vec<ImageFs>,
} // End of struct Options.

/// Parses `--out DIR` and `--fs NAME`.
fn parse_args(args: &[String]) -> Result<Options, XtaskError> {
    let mut out: PathBuf = workspace_root()
        .join("target")
        .join("recovery-images")
        .join("windows");
    let mut file_systems: Vec<ImageFs> = ImageFs::ALL.to_vec();
    let mut rest = args.iter();

    while let Some(flag) = rest.next() {
        let value: &String = rest.next().ok_or_else(usage)?;

        match flag.as_str() {
            "--out" => out = PathBuf::from(value),
            "--fs" => file_systems = parse_file_systems(value)?,
            _ => return Err(usage()),
        } // End of match flag.
    } // End of while let flag.

    Ok(Options { out, file_systems })
} // End of fn parse_args.

/// The file systems one `--fs` value names.
fn parse_file_systems(value: &str) -> Result<Vec<ImageFs>, XtaskError> {
    let is_all = value == "all";

    if is_all {
        return Ok(ImageFs::ALL.to_vec());
    } // End of if is_all.

    let named: ImageFs = ImageFs::ALL
        .into_iter()
        .find(|file_system| file_system.truth_name() == value)
        .ok_or_else(usage)?;

    Ok(vec![named])
} // End of fn parse_file_systems.

/// The usage error.
fn usage() -> XtaskError {
    XtaskError::Usage(USAGE.to_owned())
} // End of fn usage.

/// Refuses unless the opt-in variable is exactly `1`.
fn ensure_opted_in(value: Option<&OsStr>) -> Result<(), XtaskError> {
    let is_opted_in = value == Some(OsStr::new("1"));

    if is_opted_in {
        Ok(())
    } else {
        Err(XtaskError::Limitation {
            what: "the Windows-made recovery images were not built".to_owned(),
            why: "building them creates, attaches and formats virtual disks, which needs \
                  administrator rights and belongs in the elevated CI job"
                .to_owned(),
            how: format!("set {OPT_IN_VARIABLE}=1 in that job (never on a developer's PC)"),
        })
    } // End of if is_opted_in.
} // End of fn ensure_opted_in.

/// Refuses unless the process runs with administrator rights.
fn ensure_elevated() -> Result<(), XtaskError> {
    let answer: String = powershell(
        "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::\
         GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    )?;
    let is_elevated = answer.trim() == "True";

    if is_elevated {
        Ok(())
    } else {
        Err(XtaskError::Limitation {
            what: "the Windows-made recovery images were not built".to_owned(),
            why: "the process is not elevated".to_owned(),
            how: "run it in the elevated CI job".to_owned(),
        })
    } // End of if is_elevated.
} // End of fn ensure_elevated.

/// A file system of the reference images.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImageFs {
    /// NTFS.
    Ntfs,
    /// exFAT.
    Exfat,
    /// FAT32.
    Fat32,
} // End of enum ImageFs.

impl ImageFs {
    /// Every file system, in build order.
    const ALL: [Self; 3] = [Self::Ntfs, Self::Exfat, Self::Fat32];

    /// The name `Format-Volume` takes.
    fn format_name(self) -> &'static str {
        match self {
            Self::Ntfs => "NTFS",
            Self::Exfat => "exFAT",
            Self::Fat32 => "FAT32",
        } // End of match self.
    } // End of fn format_name.

    /// The name the ground truth uses.
    fn truth_name(self) -> &'static str {
        match self {
            Self::Ntfs => "ntfs",
            Self::Exfat => "exfat",
            Self::Fat32 => "fat32",
        } // End of match self.
    } // End of fn truth_name.
} // End of impl ImageFs.

/// Which scenarios an image holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImageKind {
    /// S1 (NTFS), S2, S3, S4 and S7.
    Main,
    /// S5 (freed clusters trimmed).
    Trim,
    /// S6 (quick format after a large file).
    Format,
} // End of enum ImageKind.

impl ImageKind {
    /// Every kind, in build order.
    const ALL: [Self; 3] = [Self::Main, Self::Trim, Self::Format];

    /// The name part of the image files.
    fn name(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Trim => "trim",
            Self::Format => "format",
        } // End of match self.
    } // End of fn name.
} // End of impl ImageKind.

/// A scenario of part H.2 "Tests".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scenario {
    /// A live control file (labelled with the scenario of its image).
    Control,
    /// Small resident file, deleted.
    S1,
    /// Large contiguous file, deleted.
    S2,
    /// Fragmented file, deleted.
    S3,
    /// S2, then partly overwritten.
    S4,
    /// Freed clusters trimmed.
    S5,
    /// Quick format after S2.
    S6,
    /// Shell delete to the Recycle Bin, and Shift+Delete.
    S7,
} // End of enum Scenario.

impl Scenario {
    /// The truth name (`candor_testkit` serializes its scenarios in kebab case).
    fn truth_name(self, kind: ImageKind) -> &'static str {
        match self {
            Self::Control => match kind {
                ImageKind::Main => "s2",
                ImageKind::Trim => "s5",
                ImageKind::Format => "s6",
            }, // End of match kind.
            Self::S1 => "s1",
            Self::S2 => "s2",
            Self::S3 => "s3",
            Self::S4 => "s4",
            Self::S5 => "s5",
            Self::S6 => "s6",
            Self::S7 => "s7",
        } // End of match self.
    } // End of fn truth_name.
} // End of impl Scenario.

/// How a scenario file ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disposal {
    /// Left in place.
    Live,
    /// Deleted permanently (or lost to a format).
    Deleted,
    /// Sent to the Recycle Bin by the shell.
    Recycled,
} // End of enum Disposal.

/// One file written by a scenario.
#[derive(Debug, Clone)]
struct PlannedFile {
    /// The path from the volume root, `/`-separated.
    path: String,
    /// The content written.
    content: Vec<u8>,
    /// The scenario.
    scenario: Scenario,
    /// How it ends.
    disposal: Disposal,
    /// Its runs as (LCN, clusters), recorded before anything was deleted.
    runs: Vec<(u64, u64)>,
    /// The SHA-256 of the file as Windows read it back, lowercase hex.
    sha256: String,
} // End of struct PlannedFile.

/// The partition of an attached image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Partition {
    /// Its drive letter.
    letter: char,
    /// Its first byte on the disk.
    offset: u64,
    /// Its size in bytes.
    size: u64,
} // End of struct Partition.

/// The output files of one image.
#[derive(Debug, Clone)]
struct ImagePaths {
    /// The image name (`<fs>-<kind>`).
    name: String,
    /// The temporary VHDX.
    vhdx: PathBuf,
    /// The raw volume image.
    raw: PathBuf,
    /// The ground truth.
    truth: PathBuf,
} // End of struct ImagePaths.

/// Builds one image and its ground truth.
fn build_image(out: &Path, file_system: ImageFs, kind: ImageKind) -> Result<(), XtaskError> {
    let paths: ImagePaths = image_paths(out, file_system, kind);

    refuse_existing(&[&paths.vhdx, &paths.raw, &paths.truth])?;
    create_vhdx(&paths.vhdx, out)?;

    let (partition, files): (Partition, Vec<PlannedFile>) = {
        let attached = AttachedImage::attach(&paths.vhdx, Access::ReadWrite)?;
        let partition: Partition = format_partition(&paths.vhdx, file_system)?;
        let files: Vec<PlannedFile> = run_scenarios(&partition, file_system, kind)?;

        flush_volume(partition.letter)?;
        drop(attached);
        (partition, files)
    }; // End of block attached.

    copy_partition(&paths.vhdx, &partition, &paths.raw)?;
    std::fs::remove_file(&paths.vhdx).map_err(|source| io_error(&paths.vhdx, source))?;

    let truth: Value = ground_truth(&paths, file_system, &files)?;

    write_new(&paths.truth, truth.to_string().as_bytes())?;
    println!(
        "built {} ({} files in the truth)",
        paths.raw.display(),
        files.len()
    );
    Ok(())
} // End of fn build_image.

/// The output paths of one image.
fn image_paths(out: &Path, file_system: ImageFs, kind: ImageKind) -> ImagePaths {
    let name: String = format!("{}-{}", file_system.truth_name(), kind.name());

    ImagePaths {
        vhdx: out.join(format!("{name}.vhdx")),
        raw: out.join(format!("{name}.img")),
        truth: out.join(format!("{name}.truth.json")),
        name,
    }
} // End of fn image_paths.

/// Refuses when any output exists (nothing is ever overwritten).
fn refuse_existing(paths: &[&Path]) -> Result<(), XtaskError> {
    let existing: Vec<String> = paths
        .iter()
        .filter(|path| path.exists())
        .map(|path| path.display().to_string())
        .collect();
    let has_existing = !existing.is_empty();

    if has_existing {
        return Err(XtaskError::Check {
            check: "images (outputs must not exist)",
            violations: existing,
        });
    } // End of if has_existing.

    Ok(())
} // End of fn refuse_existing.

/// Creates a dynamic VHDX through `diskpart create vdisk` (virtdisk `CreateVirtualDisk`).
fn create_vhdx(vhdx: &Path, out: &Path) -> Result<(), XtaskError> {
    let script_path: PathBuf = out.join("create-vdisk.diskpart.txt");
    let vhdx_text: &str = path_text(vhdx)?;
    let script: String =
        format!("create vdisk file=\"{vhdx_text}\" maximum={IMAGE_MEGABYTES} type=expandable\r\n");

    write_new(&script_path, script.as_bytes())?;

    let script_text: &str = path_text(&script_path)?;
    let created: Result<String, XtaskError> = capture("diskpart", &["/s", script_text]);
    let removed = std::fs::remove_file(&script_path);

    created?;
    removed.map_err(|source| io_error(&script_path, source))
} // End of fn create_vhdx.

/// How an image is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    /// Read and write (scenarios run).
    ReadWrite,
    /// Read only, without a drive letter (conversion).
    ReadOnly,
} // End of enum Access.

/// An attached image, detached on drop.
#[derive(Debug)]
struct AttachedImage {
    /// The VHDX path, quoted for PowerShell.
    quoted: String,
} // End of struct AttachedImage.

impl AttachedImage {
    /// Attaches `vhdx`.
    fn attach(vhdx: &Path, access: Access) -> Result<Self, XtaskError> {
        let quoted: String = ps_quote(path_text(vhdx)?);
        let switches: &str = match access {
            Access::ReadWrite => "-Access ReadWrite",
            Access::ReadOnly => "-Access ReadOnly -NoDriveLetter",
        }; // End of match access.

        powershell(&format!(
            "Mount-DiskImage -ImagePath {quoted} {switches} | Out-Null"
        ))?;
        Ok(Self { quoted })
    } // End of fn attach.

    /// The disk number Windows gave the attached image.
    fn disk_number(&self) -> Result<u32, XtaskError> {
        let answer: String = powershell(&format!(
            "(Get-DiskImage -ImagePath {} | Get-Disk).Number",
            self.quoted
        ))?;

        answer
            .trim()
            .parse::<u32>()
            .map_err(|_| XtaskError::Usage(format!("unexpected disk number {:?}", answer.trim())))
    } // End of fn disk_number.
} // End of impl AttachedImage.

impl Drop for AttachedImage {
    fn drop(&mut self) {
        let script: String = format!("Dismount-DiskImage -ImagePath {} | Out-Null", self.quoted);

        // A failed detach cannot be propagated from drop; it is reported, and the next step
        // (reattach or removal of the VHDX) fails loudly if the image is still attached.
        if let Err(error) = powershell(&script) {
            eprintln!("xtask images: detaching failed: {error}");
        } // End of if let detach error.
    } // End of fn drop.
} // End of impl Drop for AttachedImage.

/// Initializes the attached disk (MBR), adds one partition and formats it.
fn format_partition(vhdx: &Path, file_system: ImageFs) -> Result<Partition, XtaskError> {
    let quoted: String = ps_quote(path_text(vhdx)?);
    let script: String = format!(
        "$ErrorActionPreference = 'Stop'; \
         $disk = Get-DiskImage -ImagePath {quoted} | Get-Disk; \
         Initialize-Disk -Number $disk.Number -PartitionStyle MBR; \
         $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter; \
         Format-Volume -Partition $part -FileSystem {fs} -NewFileSystemLabel {VOLUME_LABEL} \
         -Confirm:$false -Force | Out-Null; \
         $part = Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber; \
         \"$($part.DriveLetter)|$($part.Offset)|$($part.Size)\"",
        fs = file_system.format_name(),
    );
    let answer: String = powershell(&script)?;

    parse_partition(&answer)
} // End of fn format_partition.

/// Parses `letter|offset|size` (the last line of the answer).
fn parse_partition(answer: &str) -> Result<Partition, XtaskError> {
    let line: &str = answer.lines().last().unwrap_or_default().trim();
    let mut parts = line.split('|');
    let letter: Option<char> = parts.next().and_then(|text| text.chars().next());
    let offset: Option<u64> = parts.next().and_then(|text| text.parse::<u64>().ok());
    let size: Option<u64> = parts.next().and_then(|text| text.parse::<u64>().ok());
    let has_extra = parts.next().is_some();

    match (letter, offset, size, has_extra) {
        (Some(letter), Some(offset), Some(size), false) if letter.is_ascii_alphabetic() => {
            Ok(Partition {
                letter,
                offset,
                size,
            })
        }
        _ => Err(XtaskError::Usage(format!(
            "unexpected partition answer {line:?}"
        ))),
    } // End of match parts.
} // End of fn parse_partition.

/// Writes, records and disposes of the files of one image.
fn run_scenarios(
    partition: &Partition,
    file_system: ImageFs,
    kind: ImageKind,
) -> Result<Vec<PlannedFile>, XtaskError> {
    let root: PathBuf = PathBuf::from(format!("{}:\\", partition.letter));

    match kind {
        ImageKind::Main => main_scenarios(&root, file_system),
        ImageKind::Trim => trim_scenario(&root, partition.letter),
        ImageKind::Format => format_scenario(&root, partition.letter, file_system),
    } // End of match kind.
} // End of fn run_scenarios.

/// S1 (NTFS), S2, S3, S4 and S7, plus a live control.
fn main_scenarios(root: &Path, file_system: ImageFs) -> Result<Vec<PlannedFile>, XtaskError> {
    let cluster: usize = cluster_bytes(root)?;
    let mut files: Vec<PlannedFile> = Vec::new();

    files.push(write_planned(
        root,
        "control/live.zip",
        SMALL_BYTES,
        Scenario::Control,
        Disposal::Live,
    )?);

    let is_ntfs = file_system == ImageFs::Ntfs;

    if is_ntfs {
        files.push(write_planned(
            root,
            "s1/resident.zip",
            RESIDENT_BYTES,
            Scenario::S1,
            Disposal::Deleted,
        )?);
    } // End of if is_ntfs.

    files.push(write_planned(
        root,
        "s2/contiguous.zip",
        LARGE_BYTES,
        Scenario::S2,
        Disposal::Deleted,
    )?);

    if let Some(fragmented) = write_fragmented(root, cluster)? {
        files.push(fragmented);
    } // End of if let fragmented.

    let s4: PlannedFile = write_planned(
        root,
        "s4/overwritten.zip",
        LARGE_BYTES,
        Scenario::S4,
        Disposal::Deleted,
    )?;

    files.push(write_planned(
        root,
        "s7/recycled.zip",
        SMALL_BYTES,
        Scenario::S7,
        Disposal::Recycled,
    )?);
    files.push(write_planned(
        root,
        "s7/shift-deleted.zip",
        SMALL_BYTES,
        Scenario::S7,
        Disposal::Deleted,
    )?);

    // S4 first, so the overwrite has its freed clusters to reuse.
    dispose(root, &s4)?;
    write_new(
        &root.join("s4").join("overwrite.bin"),
        &vec![0xA5; OVERWRITE_BYTES],
    )?;
    files.push(s4);

    for file in &files {
        let is_s4 = file.scenario == Scenario::S4;

        if !is_s4 {
            dispose(root, file)?;
        } // End of if not is_s4.
    } // End of for file.

    Ok(files)
} // End of fn main_scenarios.

/// Writes fillers, deletes every other one and writes the S3 file into the holes. `None`
/// (with a message) when Windows did not fragment it: the scenario is then skipped and the
/// file stays live, outside the truth.
fn write_fragmented(root: &Path, cluster: usize) -> Result<Option<PlannedFile>, XtaskError> {
    let filler_bytes: usize = cluster * S3_FILLER_CLUSTERS;
    let mut fillers: Vec<PathBuf> = Vec::with_capacity(S3_FILLERS);

    for index in 0..S3_FILLERS {
        let path: PathBuf = root.join("s3").join(format!("filler-{index:02}.bin"));

        write_new(&path, &vec![0x5A; filler_bytes])?;
        fillers.push(path);
    } // End of for index.

    for path in fillers.iter().step_by(2) {
        std::fs::remove_file(path).map_err(|source| io_error(path, source))?;
    } // End of for even filler.

    let size: usize = filler_bytes * (S3_FILLERS / 2);
    let planned: PlannedFile = write_planned(
        root,
        "s3/fragmented.zip",
        size,
        Scenario::S3,
        Disposal::Deleted,
    )?;
    let is_fragmented = planned.runs.len() > 1;

    if is_fragmented {
        Ok(Some(planned))
    } else {
        println!(
            "S3 skipped under {}: the file was not fragmented",
            root.display()
        );
        Ok(None)
    } // End of if is_fragmented.
} // End of fn write_fragmented.

/// S5: a large file deleted, then the volume's free clusters trimmed.
fn trim_scenario(root: &Path, letter: char) -> Result<Vec<PlannedFile>, XtaskError> {
    let control: PlannedFile = write_planned(
        root,
        "control/live.zip",
        SMALL_BYTES,
        Scenario::Control,
        Disposal::Live,
    )?;
    let trimmed: PlannedFile = write_planned(
        root,
        "s5/trimmed.zip",
        LARGE_BYTES,
        Scenario::S5,
        Disposal::Deleted,
    )?;

    dispose(root, &trimmed)?;
    flush_volume(letter)?;
    powershell(&format!(
        "$ErrorActionPreference = 'Stop'; Optimize-Volume -DriveLetter {letter} -ReTrim"
    ))?;
    Ok(vec![control, trimmed])
} // End of fn trim_scenario.

/// S6: a large file, then a quick format; the control is written after the format.
fn format_scenario(
    root: &Path,
    letter: char,
    file_system: ImageFs,
) -> Result<Vec<PlannedFile>, XtaskError> {
    let formatted: PlannedFile = write_planned(
        root,
        "s6/formatted.zip",
        LARGE_BYTES,
        Scenario::S6,
        Disposal::Deleted,
    )?;

    flush_volume(letter)?;
    powershell(&format!(
        "$ErrorActionPreference = 'Stop'; Format-Volume -DriveLetter {letter} -FileSystem {} \
         -NewFileSystemLabel {VOLUME_LABEL} -Confirm:$false -Force | Out-Null",
        file_system.format_name()
    ))?;

    let control: PlannedFile = write_planned(
        root,
        "control/live.zip",
        SMALL_BYTES,
        Scenario::Control,
        Disposal::Live,
    )?;

    Ok(vec![control, formatted])
} // End of fn format_scenario.

/// Writes a scenario ZIP of about `size` bytes and records its runs and hash.
fn write_planned(
    root: &Path,
    path: &str,
    size: usize,
    scenario: Scenario,
    disposal: Disposal,
) -> Result<PlannedFile, XtaskError> {
    let content: Vec<u8> = scenario_zip(path, size);
    let full: PathBuf = volume_path(root, path);

    write_new(&full, &content)?;

    let runs: Vec<(u64, u64)> = query_runs(&full, scenario)?;
    let sha256: String = file_sha256(&full)?;

    Ok(PlannedFile {
        path: path.to_owned(),
        content,
        scenario,
        disposal,
        runs,
        sha256,
    })
} // End of fn write_planned.

/// Deletes or recycles a file as its disposal says.
fn dispose(root: &Path, file: &PlannedFile) -> Result<(), XtaskError> {
    let full: PathBuf = volume_path(root, &file.path);

    match file.disposal {
        Disposal::Live => Ok(()),
        Disposal::Deleted => std::fs::remove_file(&full).map_err(|source| io_error(&full, source)),
        Disposal::Recycled => {
            let quoted: String = ps_quote(path_text(&full)?);

            powershell(&format!(
                "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName Microsoft.VisualBasic; \
                 [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile({quoted}, \
                 'OnlyErrorDialogs', 'SendToRecycleBin')"
            ))?;
            Ok(())
        }
    } // End of match file.disposal.
} // End of fn dispose.

/// The full path of a `/`-separated volume path.
fn volume_path(root: &Path, path: &str) -> PathBuf {
    path.split('/')
        .fold(root.to_path_buf(), |full, part| full.join(part))
} // End of fn volume_path.

/// The cluster size of the volume at `root`.
fn cluster_bytes(root: &Path) -> Result<usize, XtaskError> {
    let letter: char = path_text(root)?.chars().next().unwrap_or('?');
    let answer: String = powershell(&format!(
        "(Get-Volume -DriveLetter {letter}).AllocationUnitSize"
    ))?;

    answer
        .trim()
        .parse::<usize>()
        .map_err(|_| XtaskError::Usage(format!("unexpected cluster size {:?}", answer.trim())))
} // End of fn cluster_bytes.

/// The runs of a file (`fsutil file queryextents`). An S1 file is resident in its NTFS record
/// and has none, so a failed query of S1 gives no runs.
fn query_runs(path: &Path, scenario: Scenario) -> Result<Vec<(u64, u64)>, XtaskError> {
    let text: &str = path_text(path)?;
    let answer: Result<String, XtaskError> = capture("fsutil", &["file", "queryextents", text]);

    match answer {
        Ok(output) => Ok(parse_extents(&output)),
        Err(_resident) if scenario == Scenario::S1 => Ok(Vec::new()),
        Err(error) => Err(error),
    } // End of match answer.
} // End of fn query_runs.

/// Parses `VCN: 0x0  Clusters: 0x10  LCN: 0x2c4a3` lines; runs without clusters are left out.
fn parse_extents(output: &str) -> Vec<(u64, u64)> {
    output
        .lines()
        .filter_map(|line| {
            let clusters: u64 = hex_field(line, "Clusters:")?;
            let lcn: u64 = hex_field(line, "LCN:")?;
            let is_allocated = lcn != NO_LCN && clusters > 0;

            is_allocated.then_some((lcn, clusters))
        })
        .collect()
} // End of fn parse_extents.

/// The `0x...` value after `label` on a line.
fn hex_field(line: &str, label: &str) -> Option<u64> {
    let start: usize = line.find(label)? + label.len();
    let rest: &str = line.get(start..)?.trim_start();
    let token: &str = rest.split_whitespace().next()?;
    let digits: &str = token.strip_prefix("0x").unwrap_or(token);

    u64::from_str_radix(digits, 16).ok()
} // End of fn hex_field.

/// The SHA-256 of a file as Windows reads it back, lowercase hex.
fn file_sha256(path: &Path) -> Result<String, XtaskError> {
    let quoted: String = ps_quote(path_text(path)?);
    let answer: String = powershell(&format!(
        "(Get-FileHash -Algorithm SHA256 -LiteralPath {quoted}).Hash.ToLowerInvariant()"
    ))?;

    Ok(answer.trim().to_owned())
} // End of fn file_sha256.

/// Flushes the volume's cache to the virtual disk.
fn flush_volume(letter: char) -> Result<(), XtaskError> {
    powershell(&format!(
        "$ErrorActionPreference = 'Stop'; Write-VolumeCache -DriveLetter {letter}"
    ))?;
    Ok(())
} // End of fn flush_volume.

/// Attaches the VHDX read-only and copies its partition into a new raw image.
fn copy_partition(vhdx: &Path, partition: &Partition, raw: &Path) -> Result<(), XtaskError> {
    let attached = AttachedImage::attach(vhdx, Access::ReadOnly)?;
    let disk: u32 = attached.disk_number()?;
    let device: PathBuf = PathBuf::from(format!(r"\\.\PhysicalDrive{disk}"));
    let mut source: File = File::open(&device).map_err(|source| io_error(&device, source))?;
    let mut target: File = create_new(raw)?;

    source
        .seek(SeekFrom::Start(partition.offset))
        .map_err(|source| io_error(&device, source))?;
    copy_bytes(&mut source, &mut target, partition.size, &device)?;
    target.sync_all().map_err(|source| io_error(raw, source))?;
    drop(attached);
    Ok(())
} // End of fn copy_partition.

/// Copies `length` bytes in sector-multiple chunks.
fn copy_bytes(
    source: &mut File,
    target: &mut File,
    length: u64,
    device: &Path,
) -> Result<(), XtaskError> {
    let mut buffer: Vec<u8> = vec![0; usize::try_from(COPY_CHUNK_BYTES).unwrap_or(1 << 20)];
    let mut remaining: u64 = length;

    while has_bytes_left(remaining) {
        let chunk: u64 = remaining.min(COPY_CHUNK_BYTES);
        let chunk_len: usize = usize::try_from(chunk).unwrap_or(buffer.len());
        let part: &mut [u8] = buffer.get_mut(..chunk_len).unwrap_or_default();

        source
            .read_exact(part)
            .map_err(|source| io_error(device, source))?;
        target
            .write_all(part)
            .map_err(|source| io_error(device, source))?;
        remaining -= chunk;
    } // End of while has_bytes_left.

    Ok(())
} // End of fn copy_bytes.

/// True while bytes remain to be copied.
fn has_bytes_left(remaining: u64) -> bool {
    remaining > 0
} // End of fn has_bytes_left.

/// Where clusters start in a raw volume image, read from its boot sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClusterMap {
    /// The image byte of LCN 0 as `fsutil` counts it.
    base: u64,
    /// Bytes per cluster.
    cluster_bytes: u64,
} // End of struct ClusterMap.

/// The cluster map of a boot sector: NTFS counts from the volume start; FAT32 and exFAT
/// count LCNs from the first data cluster (cluster 2), so LCN 0 is the data area start.
fn cluster_map(boot: &[u8], file_system: ImageFs) -> Option<ClusterMap> {
    match file_system {
        ImageFs::Ntfs => ntfs_cluster_map(boot),
        ImageFs::Fat32 => fat32_cluster_map(boot),
        ImageFs::Exfat => exfat_cluster_map(boot),
    } // End of match file_system.
} // End of fn cluster_map.

/// NTFS: bytes per sector at 11, sectors per cluster at 13 (a value above 128 is a negative
/// power of two).
fn ntfs_cluster_map(boot: &[u8]) -> Option<ClusterMap> {
    let sector: u64 = u64::from(le_u16(boot, 11)?);
    let code: u8 = *boot.get(13)?;
    let is_shift = code > 128;
    let sectors: u64 = if is_shift {
        1_u64.checked_shl(u32::from(code.wrapping_neg()))?
    } else {
        u64::from(code)
    }; // End of if is_shift.

    Some(ClusterMap {
        base: 0,
        cluster_bytes: sector.checked_mul(sectors)?,
    })
} // End of fn ntfs_cluster_map.

/// FAT32: the data area follows the reserved sectors and the FATs.
fn fat32_cluster_map(boot: &[u8]) -> Option<ClusterMap> {
    let sector: u64 = u64::from(le_u16(boot, 11)?);
    let sectors_per_cluster: u64 = u64::from(*boot.get(13)?);
    let reserved: u64 = u64::from(le_u16(boot, 14)?);
    let fats: u64 = u64::from(*boot.get(16)?);
    let fat_sectors: u64 = u64::from(le_u32(boot, 36)?);
    let data_sectors: u64 = fats.checked_mul(fat_sectors)?.checked_add(reserved)?;

    Some(ClusterMap {
        base: data_sectors.checked_mul(sector)?,
        cluster_bytes: sector.checked_mul(sectors_per_cluster)?,
    })
} // End of fn fat32_cluster_map.

/// exFAT: the cluster heap offset (sectors) at 88, the sector and cluster shifts at 108-109.
fn exfat_cluster_map(boot: &[u8]) -> Option<ClusterMap> {
    let heap_sectors: u64 = u64::from(le_u32(boot, 88)?);
    let sector_shift: u32 = u32::from(*boot.get(108)?);
    let cluster_shift: u32 = u32::from(*boot.get(109)?);
    let sector: u64 = 1_u64.checked_shl(sector_shift)?;
    let cluster_bytes: u64 = 1_u64.checked_shl(sector_shift.checked_add(cluster_shift)?)?;

    Some(ClusterMap {
        base: heap_sectors.checked_mul(sector)?,
        cluster_bytes,
    })
} // End of fn exfat_cluster_map.

/// A little-endian `u16` at `at`.
fn le_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let pair: [u8; 2] = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;

    Some(u16::from_le_bytes(pair))
} // End of fn le_u16.

/// A little-endian `u32` at `at`.
fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let quad: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;

    Some(u32::from_le_bytes(quad))
} // End of fn le_u32.

/// A file's extents in image bytes, the last one cut to the file's size.
fn byte_extents(runs: &[(u64, u64)], map: ClusterMap, size: u64) -> Option<Vec<(u64, u64)>> {
    let mut extents: Vec<(u64, u64)> = Vec::with_capacity(runs.len());
    let mut left: u64 = size;

    for (lcn, clusters) in runs {
        let offset: u64 = lcn.checked_mul(map.cluster_bytes)?.checked_add(map.base)?;
        let length: u64 = clusters.checked_mul(map.cluster_bytes)?.min(left);
        let is_used = length > 0;

        if is_used {
            extents.push((offset, length));
        } // End of if is_used.

        left -= length;
    } // End of for run.

    Some(extents)
} // End of fn byte_extents.

/// How the image bytes at a file's extents compare with the original.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteMatch {
    /// Every byte matches.
    All,
    /// Some clusters match, others do not.
    Some,
    /// Nothing matches and every byte is zero (trimmed or zeroed).
    Zero,
    /// Nothing matches.
    None,
} // End of enum ByteMatch.

/// Compares the image bytes at `extents` with `content`, cluster by cluster.
fn compare_extents(
    image: &mut File,
    extents: &[(u64, u64)],
    content: &[u8],
    cluster_bytes: u64,
    path: &Path,
) -> Result<ByteMatch, XtaskError> {
    let mut matching: u64 = 0;
    let mut differing: u64 = 0;
    let mut all_zero = true;
    let mut position: usize = 0;

    for (offset, length) in extents {
        let bytes: Vec<u8> = read_range(image, *offset, *length, path)?;
        let end: usize = position.saturating_add(bytes.len()).min(content.len());
        let original: &[u8] = content.get(position..end).unwrap_or_default();
        let chunk: usize = usize::try_from(cluster_bytes).unwrap_or(usize::MAX).max(1);

        for (found, expected) in bytes.chunks(chunk).zip(original.chunks(chunk)) {
            let is_same = found == expected;

            if is_same {
                matching += 1;
            } else {
                differing += 1;
            } // End of if is_same.
        } // End of for cluster.

        all_zero = all_zero && bytes.iter().all(|byte| *byte == 0);
        position = end;
    } // End of for extent.

    Ok(classify_match(matching, differing, all_zero))
} // End of fn compare_extents.

/// The match class of counted clusters.
fn classify_match(matching: u64, differing: u64, all_zero: bool) -> ByteMatch {
    let is_all = differing == 0 && matching > 0;
    let is_some = matching > 0;

    if is_all {
        ByteMatch::All
    } else if is_some {
        ByteMatch::Some
    } else if all_zero {
        ByteMatch::Zero
    } else {
        ByteMatch::None
    } // End of if is_all.
} // End of fn classify_match.

/// The outcome the truth states for one file.
fn expected_outcome(file: &PlannedFile, file_system: ImageFs, found: ByteMatch) -> &'static str {
    let is_fat_family = file_system != ImageFs::Ntfs;

    match (file.disposal, file.scenario, found) {
        (Disposal::Live, _, _) => "intact",
        (Disposal::Recycled, _, _) => "in-recycle-bin",
        (Disposal::Deleted, Scenario::S7, _) => "not-in-recycle-bin",
        (Disposal::Deleted, Scenario::S6, ByteMatch::All) => "carving-only",
        (Disposal::Deleted, Scenario::S3, ByteMatch::All) if is_fat_family => "structure-invalid",
        (Disposal::Deleted, _, ByteMatch::All) => "intact",
        (Disposal::Deleted, _, ByteMatch::Some) => "partially-overwritten",
        (Disposal::Deleted, _, ByteMatch::Zero | ByteMatch::None) => "unrecoverable",
    } // End of match disposal, scenario and found.
} // End of fn expected_outcome.

/// The ground truth of a built image, checked against its live control file.
fn ground_truth(
    paths: &ImagePaths,
    file_system: ImageFs,
    files: &[PlannedFile],
) -> Result<Value, XtaskError> {
    let mut image: File = File::open(&paths.raw).map_err(|source| io_error(&paths.raw, source))?;
    let boot: Vec<u8> = read_range(&mut image, 0, 512, &paths.raw)?;
    let map: ClusterMap = cluster_map(&boot, file_system).ok_or_else(|| XtaskError::Check {
        check: "images (boot sector)",
        violations: vec![format!("{}: unreadable boot sector", paths.raw.display())],
    })?;
    let image_bytes: Vec<u8> =
        std::fs::read(&paths.raw).map_err(|source| io_error(&paths.raw, source))?;
    let mut entries: Vec<Value> = Vec::with_capacity(files.len());

    for file in files {
        let entry: Value = truth_entry(&mut image, &image_bytes, map, file_system, file, paths)?;

        entries.push(entry);
    } // End of for file.

    Ok(json!({
        "image": format!("{}.img", paths.name),
        "file_system": file_system.truth_name(),
        "synthetic": false,
        "files": entries,
    }))
} // End of fn ground_truth.

/// One file's truth entry; a live control whose bytes do not match fails the run.
fn truth_entry(
    image: &mut File,
    image_bytes: &[u8],
    map: ClusterMap,
    file_system: ImageFs,
    file: &PlannedFile,
    paths: &ImagePaths,
) -> Result<Value, XtaskError> {
    let size: u64 = u64::try_from(file.content.len()).unwrap_or(u64::MAX);
    let extents: Vec<(u64, u64)> =
        byte_extents(&file.runs, map, size).ok_or_else(|| mapping_error(paths, &file.path))?;
    let is_resident = extents.is_empty();
    let found: ByteMatch = if is_resident {
        search_content(image_bytes, &file.content)
    } else {
        compare_extents(
            image,
            &extents,
            &file.content,
            map.cluster_bytes,
            &paths.raw,
        )?
    }; // End of if is_resident.
    let is_broken_control = file.scenario == Scenario::Control && found != ByteMatch::All;

    if is_broken_control {
        return Err(mapping_error(paths, &file.path));
    } // End of if is_broken_control.

    let extent_values: Vec<Value> = extents
        .iter()
        .map(|(offset, length)| json!({ "offset": offset, "length": length }))
        .collect();
    let kind: ImageKind = image_kind(&paths.name);

    Ok(json!({
        "path": file.path,
        "size": size,
        "sha256": file.sha256,
        "extents": extent_values,
        "scenario": file.scenario.truth_name(kind),
        "expected": expected_outcome(file, file_system, found),
        "deleted": file.disposal != Disposal::Live,
    }))
} // End of fn truth_entry.

/// The kind named at the end of an image name.
fn image_kind(name: &str) -> ImageKind {
    ImageKind::ALL
        .into_iter()
        .find(|kind| name.ends_with(kind.name()))
        .unwrap_or(ImageKind::Main)
} // End of fn image_kind.

/// A resident file: whole content found anywhere in the image, or not.
fn search_content(image_bytes: &[u8], content: &[u8]) -> ByteMatch {
    let is_found = !content.is_empty()
        && image_bytes
            .windows(content.len())
            .any(|window| window == content);

    if is_found {
        ByteMatch::All
    } else {
        ByteMatch::None
    } // End of if is_found.
} // End of fn search_content.

/// The error of a cluster mapping that does not match the bytes.
fn mapping_error(paths: &ImagePaths, file: &str) -> XtaskError {
    XtaskError::Check {
        check: "images (cluster mapping)",
        violations: vec![format!(
            "{}: the bytes at the recorded clusters of {file} do not match",
            paths.raw.display()
        )],
    }
} // End of fn mapping_error.

/// Reads `length` bytes at `offset`.
fn read_range(
    file: &mut File,
    offset: u64,
    length: u64,
    path: &Path,
) -> Result<Vec<u8>, XtaskError> {
    let length: usize = usize::try_from(length)
        .map_err(|_| XtaskError::Usage(format!("range of {length} bytes is too large")))?;
    let mut bytes: Vec<u8> = vec![0; length];

    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut bytes))
        .map_err(|source| io_error(path, source))?;
    Ok(bytes)
} // End of fn read_range.

/// A stored (uncompressed) ZIP of about `size` bytes holding one member of deterministic
/// bytes seeded by `seed_text`: a carving-checkable file whose CRC covers every byte.
fn scenario_zip(seed_text: &str, size: usize) -> Vec<u8> {
    let overhead: usize =
        ZIP_LOCAL_HEADER_BYTES + ZIP_CENTRAL_ENTRY_BYTES + ZIP_END_BYTES + 2 * ZIP_MEMBER.len();
    let data: Vec<u8> = pseudo_random(seed_text, size.saturating_sub(overhead));

    stored_zip(ZIP_MEMBER, &data)
} // End of fn scenario_zip.

/// Deterministic bytes (xorshift64) seeded by the FNV-1a hash of `seed_text`.
fn pseudo_random(seed_text: &str, length: usize) -> Vec<u8> {
    let seed: u64 = seed_text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    }); // End of closure fnv.
    let mut state: u64 = seed | 1;
    let mut bytes: Vec<u8> = Vec::with_capacity(length);

    while bytes.len() < length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    } // End of while short.

    bytes.truncate(length);
    bytes
} // End of fn pseudo_random.

/// A one-member stored ZIP (APPNOTE 4.3: local header, data, central entry, end record).
fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
    let crc: u32 = crc32(data);
    let size: u32 = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let name_len: u16 = u16::try_from(name.len()).unwrap_or(u16::MAX);
    let mut zip: Vec<u8> = Vec::with_capacity(data.len() + 160);

    // Local file header: signature, version 10, flags, method 0 (stored), time, date.
    zip.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
    push_u16s(&mut zip, &[10, 0, 0, 0, 0x21]);
    push_u32s(&mut zip, &[crc, size, size]);
    push_u16s(&mut zip, &[name_len, 0]);
    zip.extend_from_slice(name.as_bytes());
    zip.extend_from_slice(data);

    let central_offset: u32 = u32::try_from(zip.len()).unwrap_or(u32::MAX);

    // Central directory entry: signature, made by, needed, flags, method, time, date.
    zip.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
    push_u16s(&mut zip, &[20, 10, 0, 0, 0, 0x21]);
    push_u32s(&mut zip, &[crc, size, size]);
    push_u16s(&mut zip, &[name_len, 0, 0, 0, 0]);
    push_u32s(&mut zip, &[0, 0]);
    zip.extend_from_slice(name.as_bytes());

    let central_size: u32 = u32::try_from(zip.len()).unwrap_or(u32::MAX) - central_offset;

    // End of central directory: one entry on disk 0.
    zip.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    push_u16s(&mut zip, &[0, 0, 1, 1]);
    push_u32s(&mut zip, &[central_size, central_offset]);
    push_u16s(&mut zip, &[0]);
    zip
} // End of fn stored_zip.

/// Appends little-endian `u16` values.
fn push_u16s(bytes: &mut Vec<u8>, values: &[u16]) {
    for value in values {
        bytes.extend_from_slice(&value.to_le_bytes());
    } // End of for value.
} // End of fn push_u16s.

/// Appends little-endian `u32` values.
fn push_u32s(bytes: &mut Vec<u8>, values: &[u32]) {
    for value in values {
        bytes.extend_from_slice(&value.to_le_bytes());
    } // End of for value.
} // End of fn push_u32s.

/// The CRC-32 (IEEE, reflected) of `bytes`.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;

    for byte in bytes {
        crc ^= u32::from(*byte);

        for _ in 0..8 {
            let mask: u32 = (crc & 1).wrapping_neg();

            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        } // End of for bit.
    } // End of for byte.

    !crc
} // End of fn crc32.

/// Creates `path` new and writes `bytes` (never overwrites).
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), XtaskError> {
    let parent: Option<&Path> = path.parent();

    if let Some(parent) = parent {
        std::fs::create_dir_all(parent).map_err(|source| io_error(parent, source))?;
    } // End of if let parent.

    let mut file: File = create_new(path)?;

    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| io_error(path, source))
} // End of fn write_new.

/// Opens a new file for writing; fails when it exists.
fn create_new(path: &Path) -> Result<File, XtaskError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| io_error(path, source))
} // End of fn create_new.

/// A path as text for a command line (non-Unicode paths are refused, never converted lossily).
fn path_text(path: &Path) -> Result<&str, XtaskError> {
    path.to_str().ok_or_else(|| {
        XtaskError::Usage(format!("the path {} is not valid Unicode", path.display()))
    })
} // End of fn path_text.

/// A PowerShell single-quoted literal.
fn ps_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
} // End of fn ps_quote.

/// Runs a Windows PowerShell script and returns its output.
fn powershell(script: &str) -> Result<String, XtaskError> {
    capture(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
    )
} // End of fn powershell.

/// An I/O error on `path`.
fn io_error(path: &Path, source: std::io::Error) -> XtaskError {
    XtaskError::Io {
        path: path.to_path_buf(),
        source,
    }
} // End of fn io_error.

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    fn planned(scenario: Scenario, disposal: Disposal) -> PlannedFile {
        PlannedFile {
            path: "x.zip".to_owned(),
            content: Vec::new(),
            scenario,
            disposal,
            runs: Vec::new(),
            sha256: String::new(),
        }
    }

    #[test]
    fn refuses_without_the_opt_in_variable() {
        assert!(matches!(
            ensure_opted_in(None),
            Err(XtaskError::Limitation { .. })
        ));
        assert!(matches!(
            ensure_opted_in(Some(OsStr::new("0"))),
            Err(XtaskError::Limitation { .. })
        ));
        assert!(matches!(
            ensure_opted_in(Some(OsStr::new("true"))),
            Err(XtaskError::Limitation { .. })
        ));
        assert!(ensure_opted_in(Some(OsStr::new("1"))).is_ok());
    }

    #[test]
    fn run_refuses_before_any_command_without_the_opt_in() {
        // The test process never sets the variable, so `run` must stop at the first check.
        let is_set = std::env::var_os(OPT_IN_VARIABLE).is_some();

        if !is_set {
            assert!(matches!(run(&[]), Err(XtaskError::Limitation { .. })));
        }
    }

    #[test]
    fn arguments_select_file_systems_and_output() {
        let options = parse_args(&["--fs".to_owned(), "exfat".to_owned()]).unwrap();
        assert_eq!(options.file_systems, vec![ImageFs::Exfat]);

        let options = parse_args(&[
            "--out".to_owned(),
            r"D:\x".to_owned(),
            "--fs".to_owned(),
            "all".to_owned(),
        ])
        .unwrap();
        assert_eq!(options.out, PathBuf::from(r"D:\x"));
        assert_eq!(options.file_systems, ImageFs::ALL.to_vec());

        assert!(parse_args(&["--fs".to_owned(), "ext4".to_owned()]).is_err());
        assert!(parse_args(&["--out".to_owned()]).is_err());
        assert!(parse_args(&["--bogus".to_owned(), "1".to_owned()]).is_err());
    }

    #[test]
    fn crc32_matches_the_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn scenario_zip_is_a_valid_stored_zip_of_the_asked_size() {
        let zip = scenario_zip("s2/contiguous.zip", 4096);

        assert_eq!(zip.len(), 4096);
        assert_eq!(&zip[..4], b"PK\x03\x04");
        assert_eq!(&zip[zip.len() - 22..zip.len() - 18], b"PK\x05\x06");
        assert_eq!(
            candor_like_zip_check(&zip),
            Some(4096 - 114),
            "member size read back from the end record"
        );
        assert_ne!(scenario_zip("a", 4096), scenario_zip("b", 4096));
        assert_eq!(scenario_zip("a", 4096), scenario_zip("a", 4096));
    }

    /// Reads the member size back through the end record and the central entry, and checks
    /// the stored CRC.
    fn candor_like_zip_check(zip: &[u8]) -> Option<usize> {
        let end = zip.len() - 22;
        let central = le_u32(zip, end + 16)? as usize;
        let size = le_u32(zip, central + 24)? as usize;
        let crc = le_u32(zip, central + 16)?;
        let data_start = 30 + ZIP_MEMBER.len();
        let data = zip.get(data_start..data_start + size)?;

        (crc32(data) == crc).then_some(size)
    }

    #[test]
    fn extents_are_parsed_from_fsutil_output() {
        let output = "VCN: 0x0        Clusters: 0x10       LCN: 0x2c4a3\r\n\
                      VCN: 0x10       Clusters: 0x4        LCN: 0xffffffffffffffff\r\n\
                      VCN: 0x14       Clusters: 0x8        LCN: 0x100\r\n";

        assert_eq!(parse_extents(output), vec![(0x2c4a3, 0x10), (0x100, 0x8)]);
        assert_eq!(parse_extents("The file is resident."), Vec::new());
    }

    #[test]
    fn partition_answer_is_parsed_and_checked() {
        assert_eq!(
            parse_partition("noise\r\nF|1048576|66060288\r\n").unwrap(),
            Partition {
                letter: 'F',
                offset: 1_048_576,
                size: 66_060_288
            }
        );
        assert!(parse_partition("F|1|2|3").is_err());
        assert!(parse_partition("|1|2").is_err());
        assert!(parse_partition("F|x|2").is_err());
    }

    #[test]
    fn cluster_maps_follow_each_boot_sector() {
        let mut ntfs = vec![0_u8; 512];
        ntfs[11..13].copy_from_slice(&512_u16.to_le_bytes());
        ntfs[13] = 8;
        assert_eq!(
            cluster_map(&ntfs, ImageFs::Ntfs),
            Some(ClusterMap {
                base: 0,
                cluster_bytes: 4096
            })
        );
        ntfs[13] = 0xF4; // 2^12 sectors per cluster.
        assert_eq!(
            cluster_map(&ntfs, ImageFs::Ntfs).map(|map| map.cluster_bytes),
            Some(512 * 4096)
        );

        let mut fat = vec![0_u8; 512];
        fat[11..13].copy_from_slice(&512_u16.to_le_bytes());
        fat[13] = 1;
        fat[14..16].copy_from_slice(&32_u16.to_le_bytes());
        fat[16] = 2;
        fat[36..40].copy_from_slice(&1000_u32.to_le_bytes());
        assert_eq!(
            cluster_map(&fat, ImageFs::Fat32),
            Some(ClusterMap {
                base: (32 + 2 * 1000) * 512,
                cluster_bytes: 512
            })
        );

        let mut exfat = vec![0_u8; 512];
        exfat[88..92].copy_from_slice(&2048_u32.to_le_bytes());
        exfat[108] = 9;
        exfat[109] = 3;
        assert_eq!(
            cluster_map(&exfat, ImageFs::Exfat),
            Some(ClusterMap {
                base: 2048 * 512,
                cluster_bytes: 4096
            })
        );
        assert_eq!(cluster_map(&[0; 20], ImageFs::Exfat), None);
    }

    #[test]
    fn byte_extents_are_cut_to_the_file_size() {
        let map = ClusterMap {
            base: 1000,
            cluster_bytes: 100,
        };

        assert_eq!(
            byte_extents(&[(2, 3), (10, 2)], map, 420),
            Some(vec![(1200, 300), (2000, 120)])
        );
        assert_eq!(byte_extents(&[(u64::MAX, 2)], map, 10), None);
    }

    #[test]
    fn matches_are_classified() {
        assert_eq!(classify_match(3, 0, false), ByteMatch::All);
        assert_eq!(classify_match(1, 2, false), ByteMatch::Some);
        assert_eq!(classify_match(0, 3, true), ByteMatch::Zero);
        assert_eq!(classify_match(0, 3, false), ByteMatch::None);
        assert_eq!(classify_match(0, 0, true), ByteMatch::Zero);
    }

    #[test]
    fn expected_outcomes_follow_the_scenario_table() {
        let fs = ImageFs::Fat32;

        assert_eq!(
            expected_outcome(
                &planned(Scenario::S2, Disposal::Deleted),
                fs,
                ByteMatch::All
            ),
            "intact"
        );
        assert_eq!(
            expected_outcome(
                &planned(Scenario::S3, Disposal::Deleted),
                fs,
                ByteMatch::All
            ),
            "structure-invalid"
        );
        assert_eq!(
            expected_outcome(
                &planned(Scenario::S3, Disposal::Deleted),
                ImageFs::Ntfs,
                ByteMatch::All
            ),
            "intact"
        );
        assert_eq!(
            expected_outcome(
                &planned(Scenario::S4, Disposal::Deleted),
                fs,
                ByteMatch::Some
            ),
            "partially-overwritten"
        );
        assert_eq!(
            expected_outcome(
                &planned(Scenario::S5, Disposal::Deleted),
                fs,
                ByteMatch::Zero
            ),
            "unrecoverable"
        );
        assert_eq!(
            expected_outcome(
                &planned(Scenario::S6, Disposal::Deleted),
                fs,
                ByteMatch::All
            ),
            "carving-only"
        );
        assert_eq!(
            expected_outcome(
                &planned(Scenario::S7, Disposal::Recycled),
                fs,
                ByteMatch::All
            ),
            "in-recycle-bin"
        );
        assert_eq!(
            expected_outcome(
                &planned(Scenario::S7, Disposal::Deleted),
                fs,
                ByteMatch::All
            ),
            "not-in-recycle-bin"
        );
        assert_eq!(
            expected_outcome(
                &planned(Scenario::Control, Disposal::Live),
                fs,
                ByteMatch::All
            ),
            "intact"
        );
    }

    #[test]
    fn compare_reads_the_image_cluster_by_cluster() {
        let dir = std::env::temp_dir().join(format!("candor-xtask-images-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("image.img");
        let content: Vec<u8> = (0..=255).collect();
        let mut image_bytes = vec![0_u8; 1024];
        image_bytes[512..768].copy_from_slice(&content);
        image_bytes[512..576].fill(0xFF);
        std::fs::write(&path, &image_bytes).unwrap();
        let mut image = File::open(&path).unwrap();

        let some = compare_extents(&mut image, &[(512, 256)], &content, 64, &path).unwrap();
        let zero = compare_extents(&mut image, &[(0, 256)], &content, 64, &path).unwrap();

        drop(image);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(some, ByteMatch::Some);
        assert_eq!(zero, ByteMatch::Zero);
    }

    #[test]
    fn resident_content_is_found_by_search() {
        assert_eq!(search_content(b"xxabcxx", b"abc"), ByteMatch::All);
        assert_eq!(search_content(b"xxabxcx", b"abc"), ByteMatch::None);
        assert_eq!(search_content(b"abc", b""), ByteMatch::None);
    }

    #[test]
    fn powershell_literals_double_single_quotes() {
        assert_eq!(ps_quote(r"D:\it's"), r"'D:\it''s'");
    }

    #[test]
    fn scenario_names_follow_the_truth_shape() {
        assert_eq!(Scenario::S3.truth_name(ImageKind::Main), "s3");
        assert_eq!(Scenario::Control.truth_name(ImageKind::Trim), "s5");
        assert_eq!(image_kind("ntfs-format"), ImageKind::Format);
        assert_eq!(
            volume_path(Path::new(r"F:\"), "s3/a.zip"),
            PathBuf::from(r"F:\s3\a.zip")
        );
    }
}
