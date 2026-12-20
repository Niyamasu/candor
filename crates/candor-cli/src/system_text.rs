//! The text renderings of the Phase 3 reports (startup, software, disks), of a care plan
//! (its dry run and code) and of a care run. Every word comes from the Fluent files: enum
//! values are passed as their stable JSON names to Fluent selectors, never as English text.

use candor_core::care::{CarePlan, CarePlanKind, CareSummary, dry_run};
use candor_core::cleaning::PlanHash;
use candor_core::disks::{
    BatteryHealth, BatteryReport, BatteryWear, BitLockerStatus, DiskReport, DriveReport,
    FreeSpaceTrend, HealthAnswer, NvmeHealthReport, VolumeReport,
};
use candor_core::execute::VolumeMeasurement;
use candor_core::software::{
    InstallDateValue, InstalledProgram, LastUse, MeasuredSize, SoftwareReport,
};
use candor_core::startup::{ApprovalState, ItemState, ReportItem, StartupReport};
use candor_os::{Limitation, Message, QueryAnswer, ServiceRunState, TaskState, ToMessage};
use serde::Serialize;

use crate::error::CliError;
use crate::i18n::{LimitationText, Localizer};
use crate::plan_text::risk_id;
use crate::text::{line, render};
use crate::units::{format_bytes, format_count, format_date, format_percent};

/// The selector value meaning "no value" in `cli.ftl`.
const NONE: &str = "none";

/// The startup report as text.
///
/// # Errors
///
/// [`CliError::I18n`] when a limitation cannot be rendered.
pub fn render_startup(report: &StartupReport, localizer: &Localizer) -> Result<String, CliError> {
    let mut out: Vec<String> = Vec::with_capacity(report.items.len().saturating_mul(3) + 4);
    let count: u64 = u64::try_from(report.items.len()).unwrap_or(u64::MAX);

    out.push(line(
        localizer,
        "cli-startup-heading",
        &[("count", format_count(count))],
    ));

    for item in &report.items {
        push_startup_item(&mut out, item, localizer);
    } // End of for item.

    if let Some(history) = &report.boot_history {
        let boots: u64 = u64::try_from(history.boots.len()).unwrap_or(u64::MAX);
        let latest: String = history
            .boots
            .iter()
            .max_by_key(|boot| boot.time)
            .map(|boot| boot.boot_time_ms.to_string())
            .unwrap_or_default();

        out.push(line(
            localizer,
            "cli-startup-boot-history",
            &[("count", format_count(boots)), ("latest", latest)],
        ));
    } // End of if let history.

    if let Some(comparison) = &report.boot_comparison {
        out.push(render(localizer, &comparison.message()));
    } // End of if let comparison.

    push_limitations(&mut out, &report.limitations, localizer)?;
    Ok(out.join("\n"))
} // End of fn render_startup.

/// One startup item: risk, id, kind, name, state, publisher, and why it is report-only.
fn push_startup_item(out: &mut Vec<String>, item: &ReportItem, localizer: &Localizer) {
    let risk: String = localizer.text(risk_id(item.risk));
    let kind: String = render(localizer, &item.kind.label());
    let publisher: String = render(localizer, &item.publisher.label());

    out.push(line(
        localizer,
        "cli-startup-item",
        &[
            ("risk", risk),
            ("id", item.id.0.clone()),
            ("kind", kind),
            ("name", item.name.clone()),
        ],
    ));
    out.push(line(
        localizer,
        "cli-startup-item-detail",
        &[
            ("state", state_text(&item.state, localizer)),
            ("publisher", publisher),
        ],
    ));

    if let Some(target) = &item.target {
        out.push(line(
            localizer,
            "cli-startup-item-target",
            &[("target", target.clone())],
        ));
    } // End of if let target.

    if let Some(why) = &item.report_only_reason {
        out.push(line(
            localizer,
            "cli-startup-item-report-only",
            &[("why", render(localizer, why))],
        ));
    } // End of if let why.

    if let Some(how) = &item.how_to_change {
        out.push(line(
            localizer,
            "cli-startup-item-how",
            &[("how", render(localizer, how))],
        ));
    } // End of if let how.

    for note in &item.notes {
        out.push(line(
            localizer,
            "cli-startup-item-note",
            &[("note", render(localizer, note))],
        ));
    } // End of for note.
} // End of fn push_startup_item.

/// An item's state as text.
fn state_text(state: &ItemState, localizer: &Localizer) -> String {
    match state {
        ItemState::Approval { approval } => {
            let (name, since): (&str, String) = match approval {
                ApprovalState::Enabled => ("enabled", String::new()),
                ApprovalState::Disabled { disabled_at } => (
                    "disabled",
                    disabled_at
                        .and_then(format_date)
                        .unwrap_or_else(|| NONE.to_owned()),
                ),
                ApprovalState::NotSet => ("not-set", String::new()),
                ApprovalState::Unknown => ("unknown", String::new()),
            }; // End of match approval.

            line(
                localizer,
                "cli-startup-state-approval",
                &[("state", name.to_owned()), ("since", since)],
            )
        }
        ItemState::NoApprovalValue => line(localizer, "cli-startup-state-run-once", &[]),
        ItemState::Service { start, running } => {
            let running_name: &str = match running {
                ServiceRunState::Running => "running",
                ServiceRunState::Stopped => "stopped",
                ServiceRunState::Other => "other",
            }; // End of match running.

            line(
                localizer,
                "cli-startup-state-service",
                &[
                    ("start", start.start_type.raw().to_string()),
                    ("delayed", start.delayed_auto_start.to_string()),
                    ("running", running_name.to_owned()),
                ],
            )
        }
        ItemState::Task { task_state, hidden } => {
            let state_name: &str = match task_state {
                TaskState::Enabled => "enabled",
                TaskState::Disabled => "disabled",
            }; // End of match task_state.

            line(
                localizer,
                "cli-startup-state-task",
                &[
                    ("state", state_name.to_owned()),
                    ("hidden", hidden.to_string()),
                ],
            )
        }
        ItemState::Extension { enabled } => {
            let enabled_name: &str = match enabled {
                Some(true) => "enabled",
                Some(false) => "disabled",
                None => "unknown",
            }; // End of match enabled.

            line(
                localizer,
                "cli-startup-state-extension",
                &[("state", enabled_name.to_owned())],
            )
        }
    } // End of match state.
} // End of fn state_text.

/// The software report as text.
///
/// # Errors
///
/// [`CliError::I18n`] when a limitation cannot be rendered.
pub fn render_software(report: &SoftwareReport, localizer: &Localizer) -> Result<String, CliError> {
    let mut out: Vec<String> = Vec::with_capacity(report.programs.len().saturating_mul(2) + 6);

    out.push(line(
        localizer,
        "cli-software-heading",
        &[
            ("count", format_count(report.program_count)),
            ("reported", format_bytes(report.reported_total_bytes)),
            ("measured", format_bytes(report.measured_total_bytes)),
            ("unmeasured", format_count(report.unmeasured_count)),
        ],
    ));
    out.push(line(
        localizer,
        "cli-software-hidden",
        &[
            ("system", format_count(report.hidden.system_components)),
            ("children", format_count(report.hidden.child_entries)),
            ("unnamed", format_count(report.hidden.unnamed)),
            ("frameworks", format_count(report.hidden.frameworks)),
        ],
    ));

    for program in &report.programs {
        push_program(&mut out, program, localizer);
    } // End of for program.

    out.push(render(localizer, &report.last_use_note));
    push_limitations(&mut out, &report.limitations, localizer)?;
    Ok(out.join("\n"))
} // End of fn render_software.

/// One program: id, name, version, publisher, sizes, install date, last use, uninstall route.
fn push_program(out: &mut Vec<String>, program: &InstalledProgram, localizer: &Localizer) {
    let publisher: String = program
        .publisher
        .as_ref()
        .map_or_else(|| NONE.to_owned(), candor_os::WideText::to_string_lossy);
    let version: String = program
        .version
        .as_ref()
        .map_or_else(|| NONE.to_owned(), candor_os::WideText::to_string_lossy);
    let reported: String = bytes_or_none(program.reported_size.bytes());
    let measured: String = match &program.measured_size {
        MeasuredSize::Measured {
            allocated_bytes, ..
        } => format_bytes(*allocated_bytes),
        MeasuredSize::Unknown { .. } => NONE.to_owned(),
    }; // End of match measured_size.

    out.push(line(
        localizer,
        "cli-software-program",
        &[
            ("id", program.id.0.clone()),
            ("name", program.name.to_string_lossy()),
            ("version", version),
            ("publisher", publisher),
        ],
    ));
    out.push(line(
        localizer,
        "cli-software-program-detail",
        &[
            ("reported", reported),
            ("measured", measured),
            ("installed", install_date_text(&program.install_date)),
            ("lastuse", last_use_text(&program.last_use)),
            ("uninstall", json_name(&program.uninstall, "route")),
        ],
    ));
} // End of fn push_program.

/// The install date as `YYYY-MM-DD`, the raw text, or the `none` selector.
fn install_date_text(date: &InstallDateValue) -> String {
    match date {
        InstallDateValue::Date {
            year, month, day, ..
        } => format!("{year:04}-{month:02}-{day:02}"),
        InstallDateValue::Unparsed { raw } => raw.clone(),
        InstallDateValue::NotRecorded => NONE.to_owned(),
    } // End of match date.
} // End of fn install_date_text.

/// The last-use date (approximate), or empty for Unknown.
fn last_use_text(last_use: &LastUse) -> String {
    match last_use {
        LastUse::Approximate { last_run, .. } => format_date(*last_run).unwrap_or_default(),
        LastUse::Unknown => NONE.to_owned(),
    } // End of match last_use.
} // End of fn last_use_text.

/// The disk report as text.
///
/// # Errors
///
/// [`CliError::I18n`] when a limitation cannot be rendered.
pub fn render_disks(report: &DiskReport, localizer: &Localizer) -> Result<String, CliError> {
    let mut out: Vec<String> = Vec::new();

    for drive in &report.drives {
        push_drive(&mut out, drive, localizer);
    } // End of for drive.

    for volume in &report.volumes {
        push_volume(&mut out, volume, localizer);
    } // End of for volume.

    out.push(line(
        localizer,
        "cli-disks-os-trim",
        &[
            ("ntfs", json_name(&report.os_trim.setting.ntfs, "")),
            ("refs", json_name(&report.os_trim.setting.refs, "")),
        ],
    ));

    if let Some(note) = &report.os_trim.note {
        out.push(render(localizer, note));
    } // End of if let note.

    push_battery(&mut out, report.battery.as_ref(), localizer);
    push_bitlocker(&mut out, &report.bitlocker, localizer);
    push_limitations(&mut out, &report.limitations, localizer)?;
    Ok(out.join("\n"))
} // End of fn render_disks.

/// One physical drive with its health answers.
fn push_drive(out: &mut Vec<String>, drive: &DriveReport, localizer: &Localizer) {
    let media: String = match &drive.media {
        QueryAnswer::Answered(media) => json_name(media, ""),
        QueryAnswer::NotSupported { .. } => "unknown".to_owned(),
    }; // End of match media.
    let trim: String = match &drive.trim_supported {
        QueryAnswer::Answered(supported) => supported.to_string(),
        QueryAnswer::NotSupported { .. } => "unknown".to_owned(),
    }; // End of match trim_supported.

    out.push(line(
        localizer,
        "cli-disks-drive",
        &[
            ("drive", drive.drive.to_string()),
            (
                "model",
                drive.model.clone().unwrap_or_else(|| NONE.to_owned()),
            ),
            ("bus", json_name(&drive.bus, "bus")),
            ("media", media),
            ("trim", trim),
            ("size", bytes_or_none(drive.size_bytes)),
            ("letters", letters_or_none(&drive.volume_letters)),
        ],
    ));

    match &drive.nvme {
        HealthAnswer::Available(health) => push_nvme(out, health, localizer),
        other => out.push(health_answer_text(other, "nvme", localizer)),
    } // End of match nvme.
} // End of fn push_drive.

/// The NVMe health log fields (raw values explained; no invented health percentage).
fn push_nvme(out: &mut Vec<String>, health: &NvmeHealthReport, localizer: &Localizer) {
    let temperature: String = health
        .composite_temperature_celsius
        .map(|celsius| celsius.to_string())
        .unwrap_or_default();

    out.push(line(
        localizer,
        "cli-disks-nvme",
        &[
            ("used", health.percentage_used.to_string()),
            ("spare", health.available_spare_percent.to_string()),
            (
                "threshold",
                health.available_spare_threshold_percent.to_string(),
            ),
            ("media", format_count(health.media_errors)),
            ("warning", health.critical_warning_raw.to_string()),
            ("temperature", temperature),
            ("hours", format_count(health.power_on_hours)),
        ],
    ));
} // End of fn push_nvme.

/// A health answer that holds no value: not available, needs admin, unreadable, n/a.
fn health_answer_text<T>(answer: &HealthAnswer<T>, what: &str, localizer: &Localizer) -> String {
    let (state, code): (&str, String) = match answer {
        HealthAnswer::Available(_) => ("available", String::new()),
        HealthAnswer::NotAvailable { os_code } => ("not-available", number_or_none(*os_code)),
        HealthAnswer::NeedsAdmin => ("needs-admin", String::new()),
        HealthAnswer::Unreadable => ("unreadable", String::new()),
        HealthAnswer::NotApplicable => ("not-applicable", String::new()),
    }; // End of match answer.

    line(
        localizer,
        "cli-disks-health-answer",
        &[
            ("what", what.to_owned()),
            ("state", state.to_owned()),
            ("code", code),
        ],
    )
} // End of fn health_answer_text.

/// One volume with its free space and trend.
fn push_volume(out: &mut Vec<String>, volume: &VolumeReport, localizer: &Localizer) {
    let name: String = volume
        .letter
        .map(|letter| format!("{letter}:"))
        .unwrap_or_else(|| volume.volume_id.clone());
    let percent_free: f64 = percent_of(volume.free_bytes, volume.total_bytes);
    let (trend, days): (String, String) = match &volume.trend {
        FreeSpaceTrend::DaysUntilFull { days, .. } => {
            ("days-until-full".to_owned(), format!("{days:.0}"))
        }
        other => (json_name(other, "state"), String::new()),
    }; // End of match trend.

    out.push(line(
        localizer,
        "cli-disks-volume",
        &[
            ("volume", name),
            ("fs", volume.file_system.clone()),
            ("free", format_bytes(volume.free_bytes)),
            ("total", format_bytes(volume.total_bytes)),
            ("percent", format_percent(percent_free)),
            ("trend", trend),
            ("days", days),
        ],
    ));
} // End of fn push_volume.

/// `part / whole` in percent (0 for an empty whole).
#[expect(
    clippy::cast_precision_loss,
    reason = "a display percentage; byte counts far above 2^52 only lose digits never shown"
)]
fn percent_of(part: u64, whole: u64) -> f64 {
    let is_empty = whole == 0;

    if is_empty {
        0.0
    } else {
        part as f64 * 100.0 / whole as f64
    } // End of if is_empty.
} // End of fn percent_of.

/// Battery health, "no battery", or not readable.
fn push_battery(out: &mut Vec<String>, battery: Option<&BatteryHealth>, localizer: &Localizer) {
    match battery {
        None => out.push(line(localizer, "cli-disks-battery-unreadable", &[])),
        Some(BatteryHealth::NoBattery { .. }) => {
            out.push(render(localizer, &Message::new("disks-no-battery")));
        }
        Some(BatteryHealth::Batteries { batteries, .. }) => {
            for battery in batteries {
                out.push(battery_text(battery, localizer));
            } // End of for battery.
        }
    } // End of match battery.
} // End of fn push_battery.

/// One battery: capacities, cycles and wear (or why wear is unknown).
fn battery_text(battery: &BatteryReport, localizer: &Localizer) -> String {
    let wear: String = match &battery.wear {
        BatteryWear::Known { percent } => format!("{percent:.1}"),
        BatteryWear::Unknown { .. } => NONE.to_owned(),
    }; // End of match wear.

    line(
        localizer,
        "cli-disks-battery",
        &[
            ("index", battery.index.to_string()),
            ("designed", number_or_none(battery.designed_capacity)),
            ("full", number_or_none(battery.full_charged_capacity)),
            ("relative", battery.relative_units.to_string()),
            ("cycles", number_or_none(battery.cycle_count)),
            ("wear", wear),
        ],
    )
} // End of fn battery_text.

/// BitLocker per volume (report only), or why it is unknown.
fn push_bitlocker(out: &mut Vec<String>, status: &BitLockerStatus, localizer: &Localizer) {
    match status {
        BitLockerStatus::Volumes { volumes } => {
            for volume in volumes {
                out.push(line(
                    localizer,
                    "cli-disks-bitlocker-volume",
                    &[
                        ("volume", volume.volume.clone()),
                        ("protection", json_name(&volume.protection, "")),
                        (
                            "encrypted",
                            volume.percentage_encrypted.clone().unwrap_or_default(),
                        ),
                    ],
                ));
            } // End of for volume.
        }
        BitLockerStatus::Unknown { reason, exit_code } => out.push(line(
            localizer,
            "cli-disks-bitlocker-unknown",
            &[
                ("reason", json_name(reason, "")),
                (
                    "code",
                    exit_code.map(|code| code.to_string()).unwrap_or_default(),
                ),
            ],
        )),
    } // End of match status.
} // End of fn push_bitlocker.

/// A care plan: its limitations, the dry run (every item with its previous and new value,
/// the restore-point offer) and how to run it.
///
/// # Errors
///
/// [`CliError::I18n`] when a limitation cannot be rendered.
pub fn render_care_plan(
    plan: &CarePlan,
    hash: &PlanHash,
    localizer: &Localizer,
) -> Result<String, CliError> {
    let mut out: Vec<String> = Vec::with_capacity(plan.items.len().saturating_mul(2) + 6);
    let lines: Vec<Message> = dry_run(plan);
    let area: &str = area_of(plan.kind);

    out.push(render_messages(&lines, localizer));
    push_limitations(&mut out, &plan.limitations, localizer)?;
    out.push(line(
        localizer,
        "cli-system-plan-saved",
        &[
            ("id", plan.id.0.clone()),
            ("code", hash.to_string()),
            ("area", area.to_owned()),
        ],
    ));
    Ok(out.join("\n"))
} // End of fn render_care_plan.

/// A care run: one line per item with its outcome, the restore point and the totals.
///
/// # Errors
///
/// [`CliError::I18n`] when a limitation cannot be rendered.
pub fn render_care_summary(
    summary: &CareSummary,
    localizer: &Localizer,
) -> Result<String, CliError> {
    let mut out: Vec<String> = Vec::with_capacity(summary.items.len() + 4);

    for result in &summary.items {
        out.push(line(
            localizer,
            "cli-system-run-item",
            &[
                ("item", result.item.0.to_string()),
                ("risk", localizer.text(risk_id(result.risk))),
                ("title", result.title.clone()),
                ("outcome", render(localizer, &result.outcome.to_message())),
            ],
        ));
    } // End of for result.

    out.push(render(localizer, &summary.restore_point.to_message()));

    for measurement in &summary.measurements {
        out.push(free_space_line(measurement, localizer));
    } // End of for measurement.

    out.push(render(localizer, &summary.to_message()));

    if let Some(id) = summary.history_id {
        out.push(line(
            localizer,
            "cli-system-run-history",
            &[("id", id.to_string())],
        ));
    } // End of if let id.

    push_limitations(&mut out, &summary.limitations, localizer)?;
    Ok(out.join("\n"))
} // End of fn render_care_summary.

/// The command word of a plan's area (`candor <area> run`).
fn area_of(kind: CarePlanKind) -> &'static str {
    match kind {
        CarePlanKind::Startup | CarePlanKind::Undo => "startup",
        CarePlanKind::Software => "software",
        CarePlanKind::Maintenance => "disks",
    } // End of match kind.
} // End of fn area_of.

/// One volume's free space before and after a run, with the bytes freed when it grew.
fn free_space_line(measurement: &VolumeMeasurement, localizer: &Localizer) -> String {
    let before: u64 = measurement.before.free_bytes;
    let after: Option<u64> = measurement.after.as_ref().map(|reading| reading.free_bytes);
    let freed: Option<u64> = after
        .and_then(|value| value.checked_sub(before))
        .filter(|bytes| *bytes > 0);

    line(
        localizer,
        "cli-system-run-free-space",
        &[
            (
                "volume",
                measurement.before.volume_root.display().to_string(),
            ),
            ("before", format_bytes(before)),
            ("after", bytes_or_none(after)),
            ("freed", bytes_or_none(freed)),
        ],
    )
} // End of fn free_space_line.

/// `bytes` formatted, or the `none` selector.
fn bytes_or_none(bytes: Option<u64>) -> String {
    bytes.map_or_else(|| NONE.to_owned(), format_bytes)
} // End of fn bytes_or_none.

/// The drive letters joined, or the `none` selector.
fn letters_or_none(letters: &[String]) -> String {
    let has_letters = !letters.is_empty();

    if has_letters {
        letters.join(", ")
    } else {
        NONE.to_owned()
    } // End of if has_letters.
} // End of fn letters_or_none.

/// A number as text, or the `none` selector.
fn number_or_none<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| NONE.to_owned(), |known| known.to_string())
} // End of fn number_or_none.

/// Messages rendered one per line.
#[must_use]
pub fn render_messages(messages: &[Message], localizer: &Localizer) -> String {
    let lines: Vec<String> = messages
        .iter()
        .map(|message| render(localizer, message))
        .collect();

    lines.join("\n")
} // End of fn render_messages.

/// The limitations, as what / why / how.
fn push_limitations(
    out: &mut Vec<String>,
    limitations: &[Limitation],
    localizer: &Localizer,
) -> Result<(), CliError> {
    for limitation in limitations {
        let text: LimitationText = localizer.format_limitation(limitation)?;

        out.push(line(
            localizer,
            "cli-limitation-what",
            &[("text", text.what)],
        ));
        out.push(format!(
            "  {}",
            line(localizer, "cli-limitation-why", &[("text", text.why)])
        ));

        if let Some(how) = text.how_to_enable {
            out.push(format!(
                "  {}",
                line(localizer, "cli-limitation-how", &[("text", how)])
            ));
        } // End of if let how.
    } // End of for limitation.

    Ok(())
} // End of fn push_limitations.

/// The stable JSON name of an enum value, for a Fluent selector: the string itself for a
/// unit variant, else the value of `tag` (an internally tagged enum), else empty.
fn json_name<T: Serialize>(value: &T, tag: &str) -> String {
    let json: Option<serde_json::Value> = serde_json::to_value(value).ok();

    match json {
        Some(serde_json::Value::String(name)) => name,
        Some(serde_json::Value::Object(fields)) => fields
            .get(tag)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .unwrap_or_default(),
        _ => String::new(),
    } // End of match json.
} // End of fn json_name.
