//! Last use from UserAssist (PLAN.md E.1 "Last use (honest view)"): value names are ROT13
//! paths, some starting with a known-folder GUID; a program is "seen used" when a decoded path
//! lies inside its install location (or names its AppX family). The result is approximate
//! and never a reason to uninstall on its own.

use candor_fs_parsers::userassist::{UserAssistRecord, parse_value, rot13};
use candor_os::{FileTime, KnownFolders, UserAssistValue};

use super::model::{InstalledProgram, LastUse, ProgramSource};
use super::text::{expand_env, fold_path, is_within_folded, os_units};

/// Known-folder GUID prefixes UserAssist writes, and the environment variable each stands for.
const KNOWN_FOLDER_PREFIXES: [(&str, &str); 3] = [
    ("{6D809377-6AF0-444B-8957-A3773F02200E}", "ProgramFiles"),
    (
        "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}",
        "ProgramFiles(x86)",
    ),
    ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", "SystemRoot"),
];

/// `!`, which separates an AppX family name from its application id.
const BANG: u16 = 0x21;

/// One decoded UserAssist entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SeenEntry {
    /// The decoded name, folded for comparison.
    folded_name: Vec<u16>,
    /// The decoded record.
    record: UserAssistRecord,
} // End of struct SeenEntry.

/// Decodes every value; values whose data cannot be parsed are counted in the second number.
pub(crate) fn decode_entries(
    values: &[UserAssistValue],
    env: &dyn KnownFolders,
) -> (Vec<SeenEntry>, u64) {
    let mut entries: Vec<SeenEntry> = Vec::with_capacity(values.len());
    let mut unreadable: u64 = 0;

    for value in values {
        match parse_value(&value.data) {
            Ok(record) => {
                let decoded: Vec<u16> = rot13(value.encoded_name.units());
                let resolved: Vec<u16> = resolve_known_folder(&decoded, env);

                entries.push(SeenEntry {
                    folded_name: fold_path(&resolved),
                    record,
                });
            }
            Err(_) => unreadable += 1,
        } // End of match parse_value.
    } // End of for value.

    (entries, unreadable)
} // End of fn decode_entries.

/// Replaces a known-folder GUID prefix with the folder path; other names are kept.
fn resolve_known_folder(decoded: &[u16], env: &dyn KnownFolders) -> Vec<u16> {
    let folded: Vec<u16> = fold_path(decoded);

    for (guid, variable) in KNOWN_FOLDER_PREFIXES {
        let guid_units: Vec<u16> = fold_path(&guid.encode_utf16().collect::<Vec<u16>>());
        let is_match = is_within_folded(&folded, &guid_units);

        if is_match {
            let rest: &[u16] = decoded.get(guid_units.len()..).unwrap_or_default();
            let variable_units: Vec<u16> = format!("%{variable}%").encode_utf16().collect();
            let Some(mut base) = expand_env(&variable_units, env) else {
                return decoded.to_vec();
            }; // End of let-else base.

            base.extend_from_slice(rest);
            return base;
        } // End of if is_match.
    } // End of for guid.

    decoded.to_vec()
} // End of fn resolve_known_folder.

/// The last use of `program` from `entries`.
pub(crate) fn last_use_of(program: &InstalledProgram, entries: &[SeenEntry]) -> LastUse {
    let matcher: Option<Matcher> = Matcher::of(program);
    let mut newest: Option<u64> = None;
    let mut run_count: u32 = 0;

    if let Some(matcher) = matcher {
        for entry in entries.iter().filter(|entry| matcher.matches(entry)) {
            newest = newest.max(entry.record.last_run);
            run_count = run_count.saturating_add(entry.record.run_count);
        } // End of for entry.
    } // End of if let matcher.

    match newest {
        Some(ticks) => LastUse::Approximate {
            last_run: FileTime(ticks),
            run_count,
        },
        None => LastUse::Unknown,
    } // End of match newest.
} // End of fn last_use_of.

/// How a program's entries are recognized.
enum Matcher {
    /// Paths inside the folded install location.
    Folder(Vec<u16>),
    /// `family!app` ids of an AppX family (folded family name).
    Family(Vec<u16>),
} // End of enum Matcher.

impl Matcher {
    /// The matcher of a program; `None` when it has neither location nor family.
    fn of(program: &InstalledProgram) -> Option<Self> {
        match (&program.source, &program.install_location) {
            (ProgramSource::Appx { family_name, .. }, _) => {
                Some(Self::Family(fold_path(family_name.units())))
            }
            (_, Some(location)) => {
                let folded: Vec<u16> = fold_path(&os_units(location.0.as_os_str()));
                let is_usable = folded.len() > 3;

                is_usable.then_some(Self::Folder(folded))
            }
            (_, None) => None,
        } // End of match source and location.
    } // End of fn of.

    /// True when `entry` belongs to the program.
    fn matches(&self, entry: &SeenEntry) -> bool {
        match self {
            Self::Folder(folder) => is_within_folded(&entry.folded_name, folder),
            Self::Family(family) => entry
                .folded_name
                .strip_prefix(family.as_slice())
                .is_some_and(|rest| rest.first() == Some(&BANG)),
        } // End of match self.
    } // End of fn matches.
} // End of impl Matcher.
