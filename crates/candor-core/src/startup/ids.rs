//! Fluent message ids of the startup module; every one is defined in
//! `i18n/en-US/startup.ftl`.

/// "Run (registry)".
pub(crate) const KIND_RUN: &str = "startup-kind-run";
/// "RunOnce (registry)".
pub(crate) const KIND_RUN_ONCE: &str = "startup-kind-run-once";
/// "Startup folder".
pub(crate) const KIND_STARTUP_FOLDER: &str = "startup-kind-startup-folder";
/// "Scheduled task".
pub(crate) const KIND_TASK: &str = "startup-kind-task";
/// "Service".
pub(crate) const KIND_SERVICE: &str = "startup-kind-service";
/// "Browser extension".
pub(crate) const KIND_BROWSER_EXTENSION: &str = "startup-kind-browser-extension";

/// "Signed by { $signer } (revocation not checked)".
pub(crate) const PUBLISHER_SIGNED: &str = "startup-publisher-signed";
/// "Signed (revocation not checked)".
pub(crate) const PUBLISHER_SIGNED_UNNAMED: &str = "startup-publisher-signed-unnamed";
/// "Not signed".
pub(crate) const PUBLISHER_NOT_SIGNED: &str = "startup-publisher-not-signed";
/// "Signature not trusted by Windows (code { $code })".
pub(crate) const PUBLISHER_NOT_TRUSTED: &str = "startup-publisher-not-trusted";
/// "Signature not checked".
pub(crate) const PUBLISHER_NOT_CHECKED: &str = "startup-publisher-not-checked";
/// "No program of its own".
pub(crate) const PUBLISHER_NOT_APPLICABLE: &str = "startup-publisher-not-applicable";
/// Why: the program path is relative or could not be found.
pub(crate) const PUBLISHER_REASON_NO_PATH: &str = "startup-publisher-reason-no-path";
/// Why: the program is on a network share (opening it would use the network).
pub(crate) const PUBLISHER_REASON_NETWORK: &str = "startup-publisher-reason-network";

/// Reason of a disable item: "Stop { $name } from starting with Windows."
pub(crate) const REASON_DISABLE: &str = "startup-reason-disable";
/// Reason of an enable item: "Let { $name } start with Windows again."
pub(crate) const REASON_ENABLE: &str = "startup-reason-enable";
/// Reason of an undo item: "Put back the setting Candor changed for { $name }."
pub(crate) const REASON_UNDO: &str = "startup-reason-undo";

/// Report-only: machine-scope entry (StartupApproved is not an OS interface for it).
pub(crate) const REPORT_ONLY_MACHINE_SCOPE: &str = "startup-report-only-machine-scope";
/// How: open Settings > Apps > Startup (`ms-settings:startupapps`).
pub(crate) const HOW_SETTINGS_STARTUP_APPS: &str = "startup-how-settings-startup-apps";
/// Report-only: RunOnce entries have no approval value.
pub(crate) const REPORT_ONLY_RUN_ONCE: &str = "startup-report-only-run-once";
/// Report-only: the approval value has an unknown format.
pub(crate) const REPORT_ONLY_UNKNOWN_STATE: &str = "startup-report-only-unknown-state";
/// Report-only: no approval location is known for the entry.
pub(crate) const REPORT_ONLY_NO_SLOT: &str = "startup-report-only-no-slot";
/// Report-only: boot and system drivers are never changed.
pub(crate) const REPORT_ONLY_DRIVER: &str = "startup-report-only-driver";
/// Report-only: browser extensions change only in the browser.
pub(crate) const REPORT_ONLY_EXTENSION: &str = "startup-report-only-extension";
/// How: Chrome's extensions page.
pub(crate) const HOW_EXTENSION_CHROME: &str = "startup-how-extension-chrome";
/// How: Edge's extensions page.
pub(crate) const HOW_EXTENSION_EDGE: &str = "startup-how-extension-edge";
/// How: Firefox's add-ons page.
pub(crate) const HOW_EXTENSION_FIREFOX: &str = "startup-how-extension-firefox";

/// Note: the task is marked hidden.
pub(crate) const NOTE_HIDDEN_TASK: &str = "startup-note-hidden-task";
/// Note: the command could not be split into program and arguments.
pub(crate) const NOTE_COMMAND_UNPARSED: &str = "startup-note-command-unparsed";
/// Note: the shortcut could not be read.
pub(crate) const NOTE_SHORTCUT_UNREADABLE: &str = "startup-note-shortcut-unreadable";

/// Limitation what: a startup source could not be read (`$source`).
pub(crate) const LIMIT_SOURCE_UNREADABLE: &str = "startup-limit-source-unreadable";
/// Limitation what: no Run, RunOnce or Startup-folder entry could be read.
pub(crate) const LIMIT_ENTRIES_UNREADABLE: &str = "startup-limit-entries-unreadable";
/// Limitation what: the service list could not be read.
pub(crate) const LIMIT_SERVICES_UNREADABLE: &str = "startup-limit-services-unreadable";
/// Limitation what: the service list may be incomplete.
pub(crate) const LIST_MAY_BE_INCOMPLETE: &str = "startup-list-may-be-incomplete";
/// Limitation why: services refusing status queries are left out by Windows.
pub(crate) const LIST_INCOMPLETE_WHY: &str = "startup-list-incomplete-why";
/// Limitation what: `$count` services' start settings could not be read.
pub(crate) const LIMIT_SERVICE_CONFIG: &str = "startup-limit-service-config";
/// Limitation why: Windows refused the query.
pub(crate) const LIMIT_REFUSED_WHY: &str = "startup-limit-refused-why";
/// Limitation what: the task list could not be read.
pub(crate) const LIMIT_TASKS_UNREADABLE: &str = "startup-limit-tasks-unreadable";
/// Limitation what: `$count` task folders could not be read.
pub(crate) const LIMIT_TASK_FOLDERS: &str = "startup-limit-task-folders";
/// Limitation what: browser profiles could not be listed.
pub(crate) const LIMIT_EXTENSIONS_UNREADABLE: &str = "startup-limit-extensions-unreadable";
/// Limitation what: a browser profile file could not be understood (`$browser`).
pub(crate) const LIMIT_BROWSER_FILE: &str = "startup-limit-browser-file";
/// Limitation why: the file's format was not as expected.
pub(crate) const LIMIT_BROWSER_FILE_WHY: &str = "startup-limit-browser-file-why";
/// Limitation what: boot-time history (needs administrator rights).
pub(crate) const LIMIT_BOOT_EVENTS: &str = "startup-limit-boot-events";

/// Plan limitation what: `$item` is not in the inventory.
pub(crate) const PLAN_UNKNOWN_ITEM: &str = "startup-plan-unknown-item";
/// Plan limitation why: the list changed since it was read.
pub(crate) const PLAN_UNKNOWN_ITEM_WHY: &str = "startup-plan-unknown-item-why";
/// Plan limitation what: `$name` is reported only.
pub(crate) const PLAN_REPORT_ONLY: &str = "startup-plan-report-only";
/// Plan limitation what: `$name` is already in the requested state.
pub(crate) const PLAN_ALREADY: &str = "startup-plan-already";
/// Plan limitation why: nothing to change.
pub(crate) const PLAN_ALREADY_WHY: &str = "startup-plan-already-why";

/// Undo limitation what: `$name` changed since Candor wrote it.
pub(crate) const UNDO_DRIFTED: &str = "startup-undo-drifted";
/// Undo limitation why: Candor never overwrites a value someone else changed.
pub(crate) const UNDO_DRIFTED_WHY: &str = "startup-undo-drifted-why";
/// Undo limitation what: `$name` cannot be undone by Candor.
pub(crate) const UNDO_NOT_REVERSIBLE: &str = "startup-undo-not-reversible";
/// Undo limitation why: uninstalls and maintenance runs have no previous value.
pub(crate) const UNDO_NOT_REVERSIBLE_WHY: &str = "startup-undo-not-reversible-why";
/// Undo limitation what: an older change of `$name` is covered by a newer one.
pub(crate) const UNDO_SUPERSEDED: &str = "startup-undo-superseded";
/// Undo limitation why: only the newest change of a setting is undone.
pub(crate) const UNDO_SUPERSEDED_WHY: &str = "startup-undo-superseded-why";
/// Undo limitation what: the current value of `$name` could not be read.
pub(crate) const UNDO_READ_FAILED: &str = "startup-undo-read-failed";
/// Undo limitation what: `$name` is an every-user value Candor never writes.
pub(crate) const UNDO_MACHINE_SCOPE: &str = "startup-undo-machine-scope";
/// An undo left out because the change is not applied (its status is named).
pub(crate) const UNDO_NOT_APPLIED: &str = "startup-undo-not-applied";
/// Why a change that is not applied has nothing to undo.
pub(crate) const UNDO_NOT_APPLIED_WHY: &str = "startup-undo-not-applied-why";

/// Boot comparison: too few boots on one side.
pub(crate) const BOOT_NOT_ENOUGH: &str = "startup-boot-not-enough";
/// Boot comparison: no measurable change.
pub(crate) const BOOT_NO_CHANGE: &str = "startup-boot-no-change";
/// Boot comparison: a measured change.
pub(crate) const BOOT_CHANGED: &str = "startup-boot-changed";
