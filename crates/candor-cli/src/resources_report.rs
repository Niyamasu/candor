//! The `candor resources` report: memory reconciliation, applications, "keeps growing" flags,
//! Candor's own cost and the limitations, as a serializable model.

use std::collections::HashMap;

use candor_core::resources::explain::{
    group_reason, line_explanation, line_label, reconcile_error_message, reconciliation_notes,
    shared_host_note, trend_message,
};
use candor_core::resources::grouping::{AppGroup, group_processes};
use candor_core::resources::reconcile::{Reconciliation, reconcile};
use candor_core::resources::sampler::{ProcessHistory, Sampler};
use candor_core::resources::trend::{TrendAssessment, TrendConfig};
use candor_os::{Limitation, ProcessAccess, ProcessKey, ProcessSample, ServiceInfo, SystemTotals};
use serde::Serialize;

use crate::SCHEMA_VERSION;
use crate::error::CliError;
use crate::i18n::Localizer;
use crate::scan_report::{LimitationRow, render_limitations};

/// Applications listed per report.
pub const TOP_GROUPS: usize = 15;

/// The whole `candor resources` report for one sample.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResourcesReport {
    /// [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Always `"resources"`.
    pub kind: &'static str,
    /// The number of this sample, from 1.
    pub sample: u32,
    /// Samples planned; `None` when watching until Ctrl+C.
    pub samples_planned: Option<u32>,
    /// Milliseconds between two samples.
    pub interval_millis: u64,
    /// True when Ctrl+C stopped the sampling before the plan was done.
    pub cancelled: bool,
    /// System memory and its reconciliation.
    pub memory: MemorySection,
    /// Process counts.
    pub processes: ProcessCounts,
    /// The applications using the most private memory.
    pub applications: Vec<ApplicationRow>,
    /// Processes whose memory kept growing.
    pub growing: Vec<GrowthRow>,
    /// Shown while there are too few samples for the growth test.
    pub growth_note: Option<String>,
    /// Candor's own cost, with `--self-cost`.
    pub self_cost: Option<SelfCostRow>,
    /// What this result cannot show, and why.
    pub limitations: Vec<LimitationRow>,
} // End of struct ResourcesReport.

/// System memory totals and the reconciliation of physical memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemorySection {
    /// Installed memory visible to Windows.
    pub physical_total: u64,
    /// Available memory.
    pub physical_available: u64,
    /// Committed memory.
    pub commit_total: u64,
    /// The commit limit (memory plus page files).
    pub commit_limit: u64,
    /// The reconciliation lines; empty when it failed.
    pub lines: Vec<MemoryLine>,
    /// True when the lines add up exactly to `physical_total`.
    pub lines_sum_to_total: bool,
    /// Notes under the lines (why sums differ, gaps).
    pub notes: Vec<String>,
    /// Why the reconciliation failed, when it did (localized text).
    pub error: Option<String>,
    /// A stable code for the failure (`overflow`, `over_attributed`), when it failed.
    pub error_code: Option<&'static str>,
} // End of struct MemorySection.

/// One reconciliation line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryLine {
    /// The line kind (stable name).
    pub kind: String,
    /// Its label.
    pub label: String,
    /// What it means.
    pub explanation: String,
    /// Its size.
    pub bytes: u64,
} // End of struct MemoryLine.

/// Process counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProcessCounts {
    /// Processes listed.
    pub listed: u64,
    /// Processes that could not be opened at all.
    pub denied: u64,
    /// Processes listed with a read problem.
    pub with_issue: u64,
} // End of struct ProcessCounts.

/// One application (a group of processes).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ApplicationRow {
    /// Its name.
    pub label: String,
    /// Why its processes belong together.
    pub reason: String,
    /// Member processes.
    pub processes: u64,
    /// Sum of private working sets.
    pub private_working_set: u64,
    /// Sum of private commit.
    pub private_commit: u64,
    /// Sum of working sets (shared pages counted in each process).
    pub working_set: u64,
    /// CPU use over the sampled window, as a share of all processors.
    pub cpu_percent: Option<f64>,
    /// A note for shared service hosts.
    pub note: Option<String>,
} // End of struct ApplicationRow.

/// One process whose memory kept growing.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GrowthRow {
    /// Process id.
    pub pid: u32,
    /// Executable name.
    pub image: String,
    /// The estimated growth over the window, in bytes.
    pub growth_bytes: f64,
    /// The verdict, in words.
    pub message: String,
} // End of struct GrowthRow.

/// Candor's own cost, read through the same probe as every other process.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SelfCostRow {
    /// Candor's process id.
    pub pid: u32,
    /// Working set.
    pub working_set: u64,
    /// Peak working set.
    pub peak_working_set: u64,
    /// Private commit.
    pub private_commit: u64,
    /// Kernel plus user CPU time, in seconds.
    pub cpu_seconds: f64,
    /// CPU use over the sampled window, as a share of all processors.
    pub cpu_percent: Option<f64>,
} // End of struct SelfCostRow.

/// What one report is built from.
#[derive(Debug)]
pub struct ResourcesSnapshot<'a> {
    /// The sampler after the latest sample.
    pub sampler: &'a Sampler,
    /// The latest process samples.
    pub samples: &'a [ProcessSample],
    /// The services, read once.
    pub services: &'a [ServiceInfo],
    /// Where this sample sits in the plan.
    pub position: SamplePosition,
    /// Candor's own process id, with `--self-cost`.
    pub self_pid: Option<u32>,
    /// Limitations known before sampling (capabilities, unreadable services).
    pub limitations: &'a [Limitation],
} // End of struct ResourcesSnapshot.

/// Where a sample sits in the sampling plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamplePosition {
    /// The number of this sample, from 1.
    pub sample: u32,
    /// Samples planned; `None` when watching until Ctrl+C.
    pub planned: Option<u32>,
    /// Milliseconds between two samples.
    pub interval_millis: u64,
    /// True when Ctrl+C stopped the sampling.
    pub cancelled: bool,
} // End of struct SamplePosition.

/// Builds the report for the latest sample.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn build_resources_report(
    snapshot: &ResourcesSnapshot<'_>,
    localizer: &Localizer,
) -> Result<ResourcesReport, CliError> {
    let totals: SystemTotals = snapshot
        .sampler
        .latest_totals()
        .copied()
        .unwrap_or_default();
    let processors: u32 = totals.logical_processors;
    let trend_config = TrendConfig::default();
    let mut limitations: Vec<&Limitation> = snapshot.limitations.iter().collect();
    let self_cost: Option<SelfCostRow> = snapshot
        .self_pid
        .and_then(|pid| self_cost_row(snapshot, pid, processors));
    let self_cost_limitation: Limitation = self_cost_missing();
    let is_self_cost_missing = snapshot.self_pid.is_some() && self_cost.is_none();

    if is_self_cost_missing {
        limitations.push(&self_cost_limitation);
    } // End of if is_self_cost_missing.

    Ok(ResourcesReport {
        schema_version: SCHEMA_VERSION,
        kind: "resources",
        sample: snapshot.position.sample,
        samples_planned: snapshot.position.planned,
        interval_millis: snapshot.position.interval_millis,
        cancelled: snapshot.position.cancelled,
        memory: memory_section(&totals, snapshot.samples, localizer)?,
        processes: process_counts(snapshot.samples),
        applications: application_rows(snapshot, processors, localizer)?,
        growing: growth_rows(snapshot, &trend_config, localizer)?,
        growth_note: growth_note(snapshot.sampler, &trend_config, localizer)?,
        self_cost,
        limitations: render_limitations(localizer, limitations)?,
    })
} // End of fn build_resources_report.

/// The memory totals and the reconciliation.
fn memory_section(
    totals: &SystemTotals,
    samples: &[ProcessSample],
    localizer: &Localizer,
) -> Result<MemorySection, CliError> {
    let mut section = MemorySection {
        physical_total: totals.physical_total,
        physical_available: totals.physical_available,
        commit_total: totals.commit_total,
        commit_limit: totals.commit_limit,
        lines: Vec::new(),
        lines_sum_to_total: false,
        notes: Vec::new(),
        error: None,
        error_code: None,
    };

    match reconcile(totals, samples) {
        Ok(reconciliation) => fill_reconciliation(&mut section, &reconciliation, localizer)?,
        Err(error) => {
            let text: String = localizer.format(&reconcile_error_message(&error))?;

            section.error = Some(text);
            section.error_code = Some(error.code());
        }
    } // End of match reconcile.

    Ok(section)
} // End of fn memory_section.

/// Adds the lines and notes of a reconciliation.
fn fill_reconciliation(
    section: &mut MemorySection,
    reconciliation: &Reconciliation,
    localizer: &Localizer,
) -> Result<(), CliError> {
    for line in &reconciliation.lines {
        section.lines.push(MemoryLine {
            kind: line.kind.as_str().to_owned(),
            label: localizer.format(&line_label(line.kind))?,
            explanation: localizer.format(&line_explanation(line.kind))?,
            bytes: line.bytes,
        });
    } // End of for line.

    for note in reconciliation_notes(reconciliation) {
        section.notes.push(localizer.format(&note)?);
    } // End of for note.

    section.lines_sum_to_total = reconciliation.lines_sum() == Some(reconciliation.physical_total);
    Ok(())
} // End of fn fill_reconciliation.

/// Counts listed, denied and partly read processes.
fn process_counts(samples: &[ProcessSample]) -> ProcessCounts {
    let denied: usize = samples
        .iter()
        .filter(|sample| sample.info.access == ProcessAccess::Denied)
        .count();
    let with_issue: usize = samples
        .iter()
        .filter(|sample| sample.issue.is_some())
        .count();

    ProcessCounts {
        listed: to_u64(samples.len()),
        denied: to_u64(denied),
        with_issue: to_u64(with_issue),
    }
} // End of fn process_counts.

/// The applications with the most private working set (private commit breaks ties).
fn application_rows(
    snapshot: &ResourcesSnapshot<'_>,
    processors: u32,
    localizer: &Localizer,
) -> Result<Vec<ApplicationRow>, CliError> {
    let grouping = group_processes(snapshot.samples, snapshot.services);
    let mut groups: Vec<&AppGroup> = grouping.groups().iter().collect();

    groups.sort_by(|left, right| {
        right
            .totals
            .private_working_set
            .cmp(&left.totals.private_working_set)
            .then(right.totals.private_commit.cmp(&left.totals.private_commit))
            .then(left.label.cmp(&right.label))
    });

    groups
        .into_iter()
        .take(TOP_GROUPS)
        .map(|group| application_row(snapshot.sampler, group, processors, localizer))
        .collect()
} // End of fn application_rows.

/// One application's row.
fn application_row(
    sampler: &Sampler,
    group: &AppGroup,
    processors: u32,
    localizer: &Localizer,
) -> Result<ApplicationRow, CliError> {
    let note: Option<String> = shared_host_note(group)
        .map(|message| localizer.format(&message))
        .transpose()?;

    Ok(ApplicationRow {
        label: group.label.clone(),
        reason: localizer.format(&group_reason(group))?,
        processes: to_u64(group.members.len()),
        private_working_set: group.totals.private_working_set,
        private_commit: group.totals.private_commit,
        working_set: group.totals.working_set,
        cpu_percent: group_cpu_percent(sampler, &group.members, processors),
        note,
    })
} // End of fn application_row.

/// The summed CPU share of `members`; `None` when no member has two CPU samples.
fn group_cpu_percent(sampler: &Sampler, members: &[ProcessKey], processors: u32) -> Option<f64> {
    members
        .iter()
        .filter_map(|key| sampler.history(key))
        .filter_map(|history| history.cpu_percent(processors))
        .fold(None, |sum: Option<f64>, percent| {
            Some(sum.unwrap_or(0.0) + percent)
        })
} // End of fn group_cpu_percent.

/// The processes whose memory kept growing, fastest first.
fn growth_rows(
    snapshot: &ResourcesSnapshot<'_>,
    config: &TrendConfig,
    localizer: &Localizer,
) -> Result<Vec<GrowthRow>, CliError> {
    let images: HashMap<ProcessKey, &str> = snapshot
        .samples
        .iter()
        .map(|sample| (sample.info.key, sample.info.image_name.as_str()))
        .collect();
    let mut rows: Vec<GrowthRow> = Vec::new();

    for (key, history) in snapshot.sampler.histories() {
        let Some(assessment) = growing_assessment(history, config) else {
            continue;
        }; // End of let-else assessment.
        let message: String =
            localizer.format(&trend_message(&assessment, config.min_samples()))?;

        rows.push(GrowthRow {
            pid: key.pid,
            image: images.get(key).copied().unwrap_or_default().to_owned(),
            growth_bytes: assessment.growth_bytes,
            message,
        });
    } // End of for history.

    rows.sort_by(|left, right| {
        right
            .growth_bytes
            .total_cmp(&left.growth_bytes)
            .then(left.pid.cmp(&right.pid))
    });
    Ok(rows)
} // End of fn growth_rows.

/// The assessment of one history when it says "keeps growing".
fn growing_assessment(history: &ProcessHistory, config: &TrendConfig) -> Option<TrendAssessment> {
    history
        .assess_growth(config)
        .ok()
        .filter(TrendAssessment::keeps_growing)
} // End of fn growing_assessment.

/// Says how many samples the growth test still needs, while it needs more.
fn growth_note(
    sampler: &Sampler,
    config: &TrendConfig,
    localizer: &Localizer,
) -> Result<Option<String>, CliError> {
    let taken: usize = sampler.system().len();
    let needed: usize = config.min_samples();
    let needs_more = taken < needed;

    if needs_more {
        let message = candor_os::Message::new("cli-resources-growth-waiting")
            .with_arg("samples", to_u64(taken))
            .with_arg("needed", to_u64(needed));

        Ok(Some(localizer.format(&message)?))
    } else {
        Ok(None)
    } // End of if needs_more.
} // End of fn growth_note.

/// Candor's own row, when its process is in the samples with memory counters.
fn self_cost_row(
    snapshot: &ResourcesSnapshot<'_>,
    pid: u32,
    processors: u32,
) -> Option<SelfCostRow> {
    let sample: &ProcessSample = snapshot
        .samples
        .iter()
        .find(|sample| sample.info.key.pid == pid)?;
    let memory = sample.memory?;
    let cpu_seconds: f64 = sample
        .cpu
        .map_or(0.0, |cpu| (cpu.kernel + cpu.user).as_secs_f64());
    let cpu_percent: Option<f64> = snapshot
        .sampler
        .history(&sample.info.key)
        .and_then(|history| history.cpu_percent(processors));

    Some(SelfCostRow {
        pid,
        working_set: memory.working_set,
        peak_working_set: memory.peak_working_set,
        private_commit: memory.private_commit,
        cpu_seconds,
        cpu_percent,
    })
} // End of fn self_cost_row.

/// The limitation shown when Candor's own process could not be read.
fn self_cost_missing() -> Limitation {
    Limitation::new(
        candor_os::Message::new("cli-limitation-self-cost-what"),
        candor_os::Message::new("cli-limitation-self-cost-why"),
        candor_os::LimitationSeverity::Partial,
    )
} // End of fn self_cost_missing.

/// A count as `u64` (saturating; `usize` is never wider on supported targets).
fn to_u64(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
} // End of fn to_u64.
