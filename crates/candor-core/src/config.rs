//! `config.toml` in the data folder (PLAN.md "Configuration"): `schema_version`, unknown keys
//! are errors, older versions migrate after a backup, newer versions are refused. Phase 5
//! stores the `[schedule]` table here.
//!
//! [`load_config`] reads the file (a missing file gives the defaults and writes nothing);
//! [`save_config`] replaces it atomically: the text goes to a temporary file in the same
//! folder, is flushed to disk, and is then renamed over the old file, so a crash leaves either
//! the old or the new file, never a torn one. Before an older schema is migrated, its exact
//! text is copied to `config.toml.v<version>.bak` (flushed) and only then replaced.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use candor_os::{Message, ToMessage};
use serde::{Deserialize, Serialize};

use crate::schedule::ScheduleConfig;

/// The file name inside the data folder.
pub const CONFIG_FILE: &str = "config.toml";

/// The schema version this build reads and writes.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// The largest `config.toml` read (1 MiB); a larger file is refused before it is read.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// How many backup names (`.bak`, `.1.bak` ... ) are tried before giving up.
const MAX_BACKUP_NAMES: u32 = 100;

/// The key holding the schema version.
const VERSION_KEY: &str = "schema_version";

/// One schema step: turns a version-`from` table into a version-`from + 1` table.
struct Migration {
    /// The version the step reads.
    from: u32,
    /// Rewrites the table in place (the version key is set by the caller).
    apply: fn(&mut toml::Table) -> Result<(), ConfigError>,
} // End of struct Migration.

/// The schema steps of this build, oldest first. Version 1 is the first schema, so there is
/// none yet; the next schema adds its step here.
const MIGRATIONS: &[Migration] = &[];

/// The whole configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    /// The file's schema version.
    pub schema_version: u32,
    /// Scheduled scans and scheduled cleaning.
    #[serde(default)]
    pub schedule: ScheduleConfig,
} // End of struct AppConfig.

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            schedule: ScheduleConfig::default(),
        }
    } // End of fn default.
} // End of impl Default for AppConfig.

/// Where a loaded configuration came from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigSource {
    /// There was no file: the defaults, nothing written.
    Missing,
    /// The file has the current schema; nothing written.
    Current,
    /// The file has an older schema; it was migrated in memory only and left unchanged
    /// (only [`read_config`] returns this).
    Older {
        /// The version found.
        from: u32,
    },
    /// The file had an older schema: its text was backed up, then it was migrated and saved.
    Migrated {
        /// The version found.
        from: u32,
        /// The backup copy of the old file.
        backup: PathBuf,
    },
} // End of enum ConfigSource.

/// The result of [`load_config`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedConfig {
    /// The configuration.
    pub config: AppConfig,
    /// Where it came from.
    pub source: ConfigSource,
} // End of struct LoadedConfig.

/// The file step that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigIoStep {
    /// Reading `config.toml`.
    Read,
    /// Writing the temporary file or renaming it over `config.toml`.
    Write,
    /// Writing the backup of an older file.
    Backup,
} // End of enum ConfigIoStep.

/// Why the configuration could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The text is not valid TOML for [`AppConfig`] (unknown keys included).
    #[error("config.toml is not valid: {0}")]
    Invalid(String),
    /// The file was written by a newer Candor.
    #[error("config.toml schema version {found} is newer than {CONFIG_SCHEMA_VERSION}")]
    TooNew {
        /// The version found.
        found: u32,
    },
    /// The file has a version older than any this build can migrate.
    #[error("config.toml schema version {found} is too old to migrate")]
    TooOld {
        /// The version found.
        found: u32,
    },
    /// The file is larger than [`MAX_CONFIG_BYTES`].
    #[error("config.toml has {bytes} bytes, more than {MAX_CONFIG_BYTES}")]
    TooLarge {
        /// The file length.
        bytes: u64,
    },
    /// Encoding failed.
    #[error("config.toml could not be encoded: {0}")]
    Encode(String),
    /// A file step failed.
    #[error("config file step {step:?} failed on {path:?}: {kind:?}")]
    Io {
        /// The step.
        step: ConfigIoStep,
        /// The file the step worked on.
        path: PathBuf,
        /// The I/O error kind.
        kind: ErrorKind,
    },
} // End of enum ConfigError.

impl ToMessage for ConfigError {
    fn to_message(&self) -> Message {
        match self {
            Self::Invalid(_) => Message::new("schedule-error-config-invalid"),
            Self::TooNew { found } => {
                Message::new("schedule-error-config-too-new").with_arg("version", u64::from(*found))
            }
            Self::TooOld { found } => {
                Message::new("schedule-error-config-too-old").with_arg("version", u64::from(*found))
            }
            Self::TooLarge { bytes } => {
                Message::new("schedule-error-config-too-large").with_arg("bytes", *bytes)
            }
            Self::Encode(_) => Message::new("schedule-error-config-encode"),
            Self::Io { step, path, .. } => {
                Message::new(io_message_id(*step)).with_arg("path", path.display().to_string())
            }
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for ConfigError.

/// A parsed file: the configuration at the current schema and the version the text had.
struct Parsed {
    /// The configuration, migrated when the text was older.
    config: AppConfig,
    /// The version the text had.
    found: u32,
} // End of struct Parsed.

/// The path of `config.toml` inside `data_dir`.
#[must_use]
pub fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONFIG_FILE)
} // End of fn config_path.

/// Parses `config.toml` text; an older schema is migrated in memory.
///
/// # Errors
///
/// [`ConfigError::Invalid`] for bad TOML, a missing or non-integer `schema_version` or unknown
/// keys, [`ConfigError::TooNew`] for a newer schema version and [`ConfigError::TooOld`] for a
/// version no migration starts from.
pub fn parse_config(text: &str) -> Result<AppConfig, ConfigError> {
    let parsed: Parsed = parse_with(text, MIGRATIONS)?;

    Ok(parsed.config)
} // End of fn parse_config.

/// Encodes `config` as `config.toml` text.
///
/// # Errors
///
/// [`ConfigError::Encode`] when encoding fails.
pub fn config_to_toml(config: &AppConfig) -> Result<String, ConfigError> {
    toml::to_string_pretty(config).map_err(|failure| ConfigError::Encode(failure.to_string()))
} // End of fn config_to_toml.

/// Reads the configuration at `path`: the defaults when the file is missing (nothing is
/// written); an older schema is backed up, migrated and saved.
///
/// # Errors
///
/// Every [`ConfigError`] of [`parse_config`], [`ConfigError::TooLarge`], and
/// [`ConfigError::Io`] when reading, the backup or the save fails (a failed backup leaves the
/// old file untouched).
pub fn load_config(path: &Path) -> Result<LoadedConfig, ConfigError> {
    load_with(path, MIGRATIONS)
} // End of fn load_config.

/// Reads the configuration at `path` WITHOUT writing anything: the defaults when the file is
/// missing, and an older schema migrated in memory only ([`ConfigSource::Older`]). For
/// commands that only show or preview (`schedule show`, `--dry-run`).
///
/// # Errors
///
/// Every [`ConfigError`] of [`parse_config`], [`ConfigError::TooLarge`], and
/// [`ConfigError::Io`] when reading fails.
pub fn read_config(path: &Path) -> Result<LoadedConfig, ConfigError> {
    'done: {
        let Some(text) = read_config_text(path)? else {
            break 'done Ok(LoadedConfig {
                config: AppConfig::default(),
                source: ConfigSource::Missing,
            });
        }; // End of let-else text.
        let parsed: Parsed = parse_with(&text, MIGRATIONS)?;
        let is_current = parsed.found == CONFIG_SCHEMA_VERSION;
        let source: ConfigSource = if is_current {
            ConfigSource::Current
        } else {
            ConfigSource::Older { from: parsed.found }
        }; // End of if is_current.

        Ok(LoadedConfig {
            config: parsed.config,
            source,
        })
    } // End of block 'done.
} // End of fn read_config.

/// Writes `config` to `path` atomically with the current schema version, creating the
/// folder when needed.
///
/// # Errors
///
/// [`ConfigError::Encode`] when encoding fails, [`ConfigError::Io`] when writing or renaming
/// fails (the old file then stays as it was).
pub fn save_config(path: &Path, config: &AppConfig) -> Result<(), ConfigError> {
    let current = AppConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        schedule: config.schedule.clone(),
    };
    let text: String = config_to_toml(&current)?;

    write_atomically(path, text.as_bytes())
} // End of fn save_config.

/// [`load_config`] with an explicit migration list.
fn load_with(path: &Path, migrations: &[Migration]) -> Result<LoadedConfig, ConfigError> {
    'done: {
        let Some(text) = read_config_text(path)? else {
            break 'done Ok(LoadedConfig {
                config: AppConfig::default(),
                source: ConfigSource::Missing,
            });
        }; // End of let-else text.
        let parsed: Parsed = parse_with(&text, migrations)?;
        let is_current = parsed.found == CONFIG_SCHEMA_VERSION;

        if is_current {
            break 'done Ok(LoadedConfig {
                config: parsed.config,
                source: ConfigSource::Current,
            });
        } // End of if is_current.

        let backup: PathBuf = write_backup(path, text.as_bytes(), parsed.found)?;

        save_config(path, &parsed.config)?;

        let source = ConfigSource::Migrated {
            from: parsed.found,
            backup,
        };

        Ok(LoadedConfig {
            config: parsed.config,
            source,
        })
    } // End of block 'done.
} // End of fn load_with.

/// Parses `text`, migrating an older table through `migrations`.
fn parse_with(text: &str, migrations: &[Migration]) -> Result<Parsed, ConfigError> {
    let mut table: toml::Table = toml::from_str(text).map_err(invalid)?;
    let found: u32 = schema_version_of(&table)?;
    let oldest: u32 = oldest_version(migrations);
    let is_too_new = found > CONFIG_SCHEMA_VERSION;
    let is_too_old = found < oldest;

    if is_too_new {
        return Err(ConfigError::TooNew { found });
    } // End of if is_too_new.

    if is_too_old {
        return Err(ConfigError::TooOld { found });
    } // End of if is_too_old.

    migrate(&mut table, found, migrations)?;

    let config: AppConfig = table.try_into().map_err(invalid)?;

    Ok(Parsed { config, found })
} // End of fn parse_with.

/// The `schema_version` of a table.
fn schema_version_of(table: &toml::Table) -> Result<u32, ConfigError> {
    let Some(value) = table.get(VERSION_KEY) else {
        return Err(ConfigError::Invalid(format!("{VERSION_KEY} is missing")));
    }; // End of let-else value.
    let Some(number) = value.as_integer() else {
        return Err(ConfigError::Invalid(format!(
            "{VERSION_KEY} is not an integer"
        )));
    }; // End of let-else number.
    let is_negative = number < 0;

    if is_negative {
        return Err(ConfigError::Invalid(format!("{VERSION_KEY} is negative")));
    } // End of if is_negative.

    // A version above u32::MAX is newer than any build: report it as the largest u32.
    let version: u32 = u32::try_from(number).unwrap_or(u32::MAX);

    Ok(version)
} // End of fn schema_version_of.

/// The oldest version `migrations` can bring to [`CONFIG_SCHEMA_VERSION`].
fn oldest_version(migrations: &[Migration]) -> u32 {
    let steps: u32 = u32::try_from(migrations.len()).unwrap_or(u32::MAX);

    CONFIG_SCHEMA_VERSION.saturating_sub(steps)
} // End of fn oldest_version.

/// Applies every step from `found` up, then writes the current version into the table.
fn migrate(
    table: &mut toml::Table,
    found: u32,
    migrations: &[Migration],
) -> Result<(), ConfigError> {
    let is_current = found == CONFIG_SCHEMA_VERSION;

    if is_current {
        return Ok(());
    } // End of if is_current.

    for step in migrations {
        let applies = step.from >= found;

        if applies {
            (step.apply)(table)?;
        } // End of if applies.
    } // End of for step.

    let version = toml::Value::Integer(i64::from(CONFIG_SCHEMA_VERSION));

    table.insert(VERSION_KEY.to_owned(), version);
    Ok(())
} // End of fn migrate.

/// The text of `path`, or `None` when the file does not exist.
fn read_config_text(path: &Path) -> Result<Option<String>, ConfigError> {
    'done: {
        let file: File = match File::open(path) {
            Ok(opened) => opened,
            Err(error) if error.kind() == ErrorKind::NotFound => break 'done Ok(None),
            Err(error) => break 'done Err(io_error(ConfigIoStep::Read, path, &error)),
        }; // End of match open.
        let bytes: u64 = file
            .metadata()
            .map_err(|error| io_error(ConfigIoStep::Read, path, &error))?
            .len();
        let is_too_large = bytes > MAX_CONFIG_BYTES;

        if is_too_large {
            break 'done Err(ConfigError::TooLarge { bytes });
        } // End of if is_too_large.

        let text: String = read_capped(file, path)?;

        Ok(Some(text))
    } // End of block 'done.
} // End of fn read_config_text.

/// Reads at most [`MAX_CONFIG_BYTES`] + 1 bytes (the file may grow after the size check) and
/// decodes them as UTF-8.
fn read_capped(file: File, path: &Path) -> Result<String, ConfigError> {
    let mut bytes: Vec<u8> = Vec::new();
    let limit: u64 = MAX_CONFIG_BYTES.saturating_add(1);

    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(ConfigIoStep::Read, path, &error))?;

    let read: u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let is_too_large = read > MAX_CONFIG_BYTES;

    if is_too_large {
        return Err(ConfigError::TooLarge { bytes: read });
    } // End of if is_too_large.

    String::from_utf8(bytes).map_err(|_| ConfigError::Invalid("the file is not UTF-8".to_owned()))
} // End of fn read_capped.

/// Copies the old text to the first free backup name beside `path` and flushes it.
fn write_backup(path: &Path, text: &[u8], found: u32) -> Result<PathBuf, ConfigError> {
    let mut attempt: u32 = 0;

    loop {
        let candidate: PathBuf = backup_path(path, found, attempt);
        let created = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate);

        match created {
            Ok(file) => {
                write_and_sync(file, text)
                    .map_err(|error| io_error(ConfigIoStep::Backup, &candidate, &error))?;
                break Ok(candidate);
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                attempt = attempt.saturating_add(1);

                let is_exhausted = attempt >= MAX_BACKUP_NAMES;

                if is_exhausted {
                    break Err(io_error(ConfigIoStep::Backup, &candidate, &error));
                } // End of if is_exhausted.
            }
            Err(error) => break Err(io_error(ConfigIoStep::Backup, &candidate, &error)),
        } // End of match created.
    } // End of loop attempt.
} // End of fn write_backup.

/// `config.toml.v1.bak` for attempt 0, then `config.toml.v1.<attempt>.bak`.
fn backup_path(path: &Path, found: u32, attempt: u32) -> PathBuf {
    let suffix: String = if attempt == 0 {
        format!(".v{found}.bak")
    } else {
        format!(".v{found}.{attempt}.bak")
    }; // End of if attempt.

    sibling_with_suffix(path, &suffix)
} // End of fn backup_path.

/// `path` with `suffix` appended to its file name (kept as OS text, never re-decoded).
fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name: OsString = path
        .file_name()
        .map_or_else(|| OsString::from(CONFIG_FILE), OsString::from);

    name.push(suffix);
    path.with_file_name(name)
} // End of fn sibling_with_suffix.

/// Writes `bytes` to a temporary file beside `path`, flushes it, and renames it over `path`.
fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let folder: &Path = path.parent().unwrap_or_else(|| Path::new("."));
    let has_folder = !folder.as_os_str().is_empty();

    if has_folder {
        fs::create_dir_all(folder)
            .map_err(|error| io_error(ConfigIoStep::Write, folder, &error))?;
    } // End of if has_folder.

    let suffix: String = format!(".tmp-{}", std::process::id());
    let temporary: PathBuf = sibling_with_suffix(path, &suffix);
    let written = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temporary)
        .and_then(|file| write_and_sync(file, bytes))
        .and_then(|()| fs::rename(&temporary, path));

    match written {
        Ok(()) => Ok(()),
        Err(error) => {
            // The temporary file is only a leftover now; failing to remove it changes
            // nothing about the result, which is already the write error.
            let _removed: std::io::Result<()> = fs::remove_file(&temporary);

            Err(io_error(ConfigIoStep::Write, path, &error))
        }
    } // End of match written.
} // End of fn write_atomically.

/// Writes `bytes` and flushes them to disk before the file is closed.
fn write_and_sync(mut file: File, bytes: &[u8]) -> std::io::Result<()> {
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()
} // End of fn write_and_sync.

/// [`ConfigError::Invalid`] from a TOML error.
fn invalid(failure: impl std::fmt::Display) -> ConfigError {
    ConfigError::Invalid(failure.to_string())
} // End of fn invalid.

/// [`ConfigError::Io`] for `step` on `path`.
fn io_error(step: ConfigIoStep, path: &Path, error: &std::io::Error) -> ConfigError {
    ConfigError::Io {
        step,
        path: path.to_path_buf(),
        kind: error.kind(),
    }
} // End of fn io_error.

/// The message id of a failed file step.
fn io_message_id(step: ConfigIoStep) -> &'static str {
    match step {
        ConfigIoStep::Read => "schedule-error-config-read",
        ConfigIoStep::Write => "schedule-error-config-write",
        ConfigIoStep::Backup => "schedule-error-config-backup",
    } // End of match step.
} // End of fn io_message_id.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_testkit::Sandbox;

    /// A version-0 schema used only here: it named the table `[schedules]`.
    fn rename_schedules(table: &mut toml::Table) -> Result<(), ConfigError> {
        if let Some(value) = table.remove("schedules") {
            table.insert("schedule".to_owned(), value);
        } // End of if let schedules.

        Ok(())
    } // End of fn rename_schedules.

    /// The test migration list (0 -> 1).
    const TEST_MIGRATIONS: &[Migration] = &[Migration {
        from: 0,
        apply: rename_schedules,
    }];

    /// A sandbox, or `None` (test skipped) when `CANDOR_TEST_ROOT` is not set.
    fn sandbox(name: &str) -> Option<Sandbox> {
        match Sandbox::new(name) {
            Ok(created) => Some(created),
            Err(candor_testkit::SandboxError::RootNotSet) => None,
            Err(other) => panic!("cannot create sandbox {name}: {other}"),
        } // End of match Sandbox::new.
    } // End of fn sandbox.

    #[test]
    fn default_round_trips() {
        let text = config_to_toml(&AppConfig::default()).unwrap();

        assert_eq!(parse_config(&text).unwrap(), AppConfig::default());
    } // End of fn default_round_trips.

    #[test]
    fn unknown_key_is_refused() {
        let error = parse_config("schema_version = 1\nsurprise = true\n").unwrap_err();

        assert!(matches!(error, ConfigError::Invalid(_)));
    } // End of fn unknown_key_is_refused.

    #[test]
    fn unknown_nested_key_is_refused() {
        let text = "schema_version = 1\n[schedule.clean]\nenabled = false\nsurprise = 1\n";

        assert!(matches!(parse_config(text), Err(ConfigError::Invalid(_))));
    } // End of fn unknown_nested_key_is_refused.

    #[test]
    fn newer_version_is_refused() {
        let error = parse_config("schema_version = 2\n").unwrap_err();

        assert_eq!(error, ConfigError::TooNew { found: 2 });
    } // End of fn newer_version_is_refused.

    #[test]
    fn huge_version_is_newer_not_a_wrap() {
        let error = parse_config("schema_version = 99999999999\n").unwrap_err();

        assert_eq!(error, ConfigError::TooNew { found: u32::MAX });
    } // End of fn huge_version_is_newer_not_a_wrap.

    #[test]
    fn missing_negative_or_text_version_is_invalid() {
        for text in ["", "schema_version = -1\n", "schema_version = \"1\"\n"] {
            assert!(
                matches!(parse_config(text), Err(ConfigError::Invalid(_))),
                "{text}"
            );
        } // End of for text.
    } // End of fn missing_negative_or_text_version_is_invalid.

    #[test]
    fn version_below_every_migration_is_too_old() {
        assert_eq!(
            parse_config("schema_version = 0\n").unwrap_err(),
            ConfigError::TooOld { found: 0 }
        );
    } // End of fn version_below_every_migration_is_too_old.

    #[test]
    fn older_text_migrates_in_memory() {
        let text = "schema_version = 0\n[schedules.clean]\nenabled = false\n";
        let parsed: Parsed = parse_with(text, TEST_MIGRATIONS).unwrap();

        assert_eq!(parsed.found, 0);
        assert_eq!(parsed.config, AppConfig::default());
    } // End of fn older_text_migrates_in_memory.

    #[test]
    fn every_error_has_a_schedule_message() {
        let errors: Vec<ConfigError> = vec![
            ConfigError::Invalid(String::new()),
            ConfigError::TooNew { found: 2 },
            ConfigError::TooOld { found: 0 },
            ConfigError::TooLarge { bytes: 1 },
            ConfigError::Encode(String::new()),
            ConfigError::Io {
                step: ConfigIoStep::Read,
                path: PathBuf::from("x"),
                kind: ErrorKind::Other,
            },
            ConfigError::Io {
                step: ConfigIoStep::Write,
                path: PathBuf::from("x"),
                kind: ErrorKind::Other,
            },
            ConfigError::Io {
                step: ConfigIoStep::Backup,
                path: PathBuf::from("x"),
                kind: ErrorKind::Other,
            },
        ];

        for error in errors {
            assert!(
                error
                    .to_message()
                    .id()
                    .starts_with("schedule-error-config-")
            );
        } // End of for error.
    } // End of fn every_error_has_a_schedule_message.

    #[test]
    fn missing_file_gives_defaults_and_writes_nothing() {
        let Some(sandbox) = sandbox("config_missing") else {
            return;
        }; // End of let-else sandbox.
        let path: PathBuf = config_path(sandbox.path());
        let loaded: LoadedConfig = load_config(&path).unwrap();

        assert_eq!(loaded.source, ConfigSource::Missing);
        assert_eq!(loaded.config, AppConfig::default());
        assert!(!path.exists());
    } // End of fn missing_file_gives_defaults_and_writes_nothing.

    #[test]
    fn save_then_load_round_trips_and_leaves_no_temporary_file() {
        let Some(sandbox) = sandbox("config_save") else {
            return;
        }; // End of let-else sandbox.
        let path: PathBuf = sandbox.path().join("nested").join(CONFIG_FILE);
        let mut config = AppConfig::default();

        config.schedule.clean.rules = vec!["test.temp".to_owned()];
        save_config(&path, &config).unwrap();
        save_config(&path, &config).unwrap();

        let loaded: LoadedConfig = load_config(&path).unwrap();
        let names: Vec<OsString> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();

        assert_eq!(loaded.source, ConfigSource::Current);
        assert_eq!(loaded.config, config);
        assert_eq!(names, vec![OsString::from(CONFIG_FILE)]);
    } // End of fn save_then_load_round_trips_and_leaves_no_temporary_file.

    #[test]
    fn newer_file_is_refused_and_left_unchanged() {
        let Some(sandbox) = sandbox("config_newer") else {
            return;
        }; // End of let-else sandbox.
        let path: PathBuf = config_path(sandbox.path());
        let text = "schema_version = 7\nfuture = true\n";

        fs::write(&path, text).unwrap();

        assert_eq!(
            load_config(&path).unwrap_err(),
            ConfigError::TooNew { found: 7 }
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    } // End of fn newer_file_is_refused_and_left_unchanged.

    #[test]
    fn older_file_is_backed_up_before_it_is_migrated() {
        let Some(sandbox) = sandbox("config_migrate") else {
            return;
        }; // End of let-else sandbox.
        let path: PathBuf = config_path(sandbox.path());
        let old_text = "schema_version = 0\n[schedules.clean]\nenabled = false\n";

        fs::write(&path, old_text).unwrap();
        fs::write(backup_path(&path, 0, 0), "an older backup").unwrap();

        let loaded: LoadedConfig = load_with(&path, TEST_MIGRATIONS).unwrap();
        let expected_backup: PathBuf = backup_path(&path, 0, 1);

        assert_eq!(
            loaded.source,
            ConfigSource::Migrated {
                from: 0,
                backup: expected_backup.clone()
            }
        );
        assert_eq!(fs::read_to_string(&expected_backup).unwrap(), old_text);
        assert_eq!(
            fs::read_to_string(backup_path(&path, 0, 0)).unwrap(),
            "an older backup"
        );
        assert_eq!(
            parse_config(&fs::read_to_string(&path).unwrap()).unwrap(),
            AppConfig::default()
        );
    } // End of fn older_file_is_backed_up_before_it_is_migrated.

    #[test]
    fn oversized_file_is_refused_before_parsing() {
        let Some(sandbox) = sandbox("config_large") else {
            return;
        }; // End of let-else sandbox.
        let path: PathBuf = config_path(sandbox.path());
        let size: usize = usize::try_from(MAX_CONFIG_BYTES).unwrap() + 1;

        fs::write(&path, vec![b'#'; size]).unwrap();

        assert!(matches!(
            load_config(&path),
            Err(ConfigError::TooLarge { .. })
        ));
    } // End of fn oversized_file_is_refused_before_parsing.
} // End of mod tests.
