//! The plan builder: rules, a read-only walk and every safety check, turned into a
//! [`CleanupPlan`].
//!
//! For each rule (file order) the roots are resolved (a root reached through a link is refused),
//! walked by [`super::matcher`], and every candidate is checked in this order: exclusion list
//! (path, file key, rule id), protected-path policy, what the walk found (reparse point, cloud
//! placeholder, unreadable content), required-closed processes and files in use. Then hard
//! links are checked across the plan (a file with more links than plan lines is skipped), an
//! item already covered by an earlier line is dropped, the sync root is looked up per folder
//! (rule 7: never Safe, never pre-selected) and the totals are added up (rule 6: same-volume
//! quarantine frees nothing until purge). Nothing is opened for content or changed.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use candor_os::{
    CancelToken, FileKey, FileTime, InUseProbe, KnownFolder, KnownFolders, Limitation,
    LimitationSeverity, Message, OsCommand, OsError, OsErrorKind, ProcessSample, ResourceProbe,
    SyncProvider, SyncRootProbe, SystemProgram, ToMessage, VolumeSource,
};
use candor_rules::{DetectKind, RiskLevel, Rule, RuleAction, RuleProgram, RuleSet};

use super::error::PlanError;
use super::exclusions::{ExclusionList, ExclusionQuery};
use super::matcher::{Candidate, MatchSpec, TICKS_PER_DAY, match_root};
use super::path_compare::ComparablePath;
use super::plan::{
    CleanupPlan, ItemId, ItemKind, PLAN_SCHEMA_VERSION, PlanAction, PlanId, PlanItem, PlanSkip,
    PlanTotals, RuleRef, SkipReason, risk_index,
};
use super::protected::ProtectedPaths;
use super::roots::{ResolvedRoot, join_suffix, resolve_rule_roots};

/// Message id: a root goes through a link or is not a folder (what).
const ROOT_THROUGH_LINK: &str = "plan-limitation-root-through-link";
/// Message id: why a root reached through a link is not walked.
const ROOT_THROUGH_LINK_WHY: &str = "plan-limitation-root-through-link-why";
/// Message id: a root could not be checked (what).
const ROOT_UNCHECKED: &str = "plan-limitation-root-unchecked";
/// Message id: whether a folder is synced is unknown (what).
const SYNC_UNKNOWN: &str = "plan-limitation-sync-unknown";
/// Message id: the files-in-use check failed for an item (what).
const IN_USE_UNKNOWN: &str = "plan-limitation-in-use-unknown";
/// Message id: the running processes could not be listed (what).
const PROCESSES_UNKNOWN: &str = "plan-limitation-processes-unknown";
/// Message id: an item overlapped an earlier line and was left out (what).
const OVERLAP: &str = "plan-limitation-overlap";
/// Message id: why an overlapping item is left out.
const OVERLAP_WHY: &str = "plan-limitation-overlap-why";
/// Message id: the mechanism program's folder could not be resolved (what).
const PROGRAM_UNRESOLVED: &str = "plan-limitation-program-unresolved";

/// Everything the builder reads; all of it is read-only.
pub struct PlanInputs<'a> {
    /// The directory walker.
    pub volume: &'a dyn VolumeSource,
    /// Known folders and environment variables.
    pub folders: &'a dyn KnownFolders,
    /// The cloud sync-root probe (asked once per folder).
    pub sync_roots: &'a dyn SyncRootProbe,
    /// The files-in-use probe.
    pub in_use: &'a dyn InUseProbe,
    /// The process listing, for `processes_not_running`.
    pub processes: &'a dyn ResourceProbe,
    /// The loaded rule set.
    pub rules: &'a RuleSet,
    /// The user's exclusion list.
    pub exclusions: &'a ExclusionList,
    /// The protected-path policy.
    pub protected: &'a ProtectedPaths,
    /// The one quarantine store folder every item goes to, when the store volume is fixed (an
    /// override); `None` when each item goes to the store on its own volume, so every
    /// quarantine line frees nothing until purge (rule 6).
    pub quarantine_root: Option<&'a Path>,
    /// The Windows build number, when known (rules with a higher `min_build` are left out).
    pub os_build: Option<u32>,
    /// The time the plan is built at (ages are measured from it).
    pub now: FileTime,
    /// The new plan's id.
    pub id: PlanId,
    /// Stops the build between entries.
    pub cancel: &'a CancelToken,
} // End of struct PlanInputs.

/// A plan line before ids, hard-link and overlap checks.
#[derive(Debug)]
struct Draft<'r> {
    rule: &'r Rule,
    candidate: Candidate,
    action: PlanAction,
    is_report_only: bool,
} // End of struct Draft.

/// Whether an item is under a cloud sync root.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SyncStatus {
    /// Not synced.
    Local,
    /// Synced by this provider.
    Synced(SyncProvider),
    /// The probe failed: treated like a synced item, without a provider name.
    Unknown,
} // End of enum SyncStatus.

/// The running state of one build.
struct Planner<'a> {
    inputs: &'a PlanInputs<'a>,
    drafts: Vec<Draft<'a>>,
    skipped: Vec<PlanSkip>,
    limitations: Vec<Limitation>,
    sync_cache: HashMap<PathBuf, SyncStatus>,
    running: Option<Option<HashSet<String>>>,
} // End of struct Planner.

/// Builds the read-only plan (the dry-run output).
///
/// # Errors
///
/// [`PlanError::Cancelled`] when `inputs.cancel` fires, [`PlanError::Glob`] for a rule glob
/// that does not compile. Per-folder and per-item OS failures become limitations or skips.
pub fn build_plan(inputs: &PlanInputs<'_>) -> Result<CleanupPlan, PlanError> {
    let mut planner = Planner {
        inputs,
        drafts: Vec::new(),
        skipped: Vec::new(),
        limitations: Vec::new(),
        sync_cache: HashMap::new(),
        running: None,
    };

    for rule in inputs.rules.rules() {
        check_cancel(inputs.cancel)?;
        planner.plan_rule(rule)?;
    } // End of for rule.

    planner.finish()
} // End of fn build_plan.

impl<'a> Planner<'a> {
    /// Adds the drafts and skips of one rule.
    fn plan_rule(&mut self, rule: &'a Rule) -> Result<(), PlanError> {
        let is_applicable = applies_here(rule, self.inputs.os_build);

        if !is_applicable {
            return Ok(());
        } // End of if not is_applicable.

        let candidates: Vec<Candidate> = self.walk_rule(rule)?;

        match &rule.action {
            RuleAction::OsCommand { .. } => self.add_mechanism(rule, &candidates),
            RuleAction::ReportOnly => {
                for candidate in candidates {
                    self.add_report_only(rule, candidate);
                } // End of for candidate.

                Ok(())
            }
            RuleAction::Quarantine | RuleAction::Recycle => {
                for candidate in candidates {
                    check_cancel(self.inputs.cancel)?;
                    self.add_file_action(rule, candidate)?;
                } // End of for candidate.

                Ok(())
            }
        } // End of match rule.action.
    } // End of fn plan_rule.

    /// Resolves and walks every root of `rule`.
    fn walk_rule(&mut self, rule: &Rule) -> Result<Vec<Candidate>, PlanError> {
        let spec: MatchSpec = MatchSpec::from_rule(rule, self.inputs.now)?;
        let (roots, unresolved): (Vec<ResolvedRoot>, Vec<Limitation>) =
            resolve_rule_roots(rule, self.inputs.folders);
        let mut candidates: Vec<Candidate> = Vec::new();

        self.limitations.extend(unresolved);

        for root in roots {
            let is_walkable = self.root_is_walkable(rule, &root)?;

            if is_walkable {
                let outcome =
                    match_root(self.inputs.volume, &root.path, &spec, self.inputs.cancel)?;

                candidates.extend(outcome.candidates);
                self.limitations.extend(outcome.limitations);
            } // End of if is_walkable.
        } // End of for root.

        Ok(candidates)
    } // End of fn walk_rule.

    /// True when the root and every folder from its base down to it are plain folders; a root
    /// reached through a junction or link is refused, a missing one is skipped silently.
    fn root_is_walkable(&mut self, rule: &Rule, root: &ResolvedRoot) -> Result<bool, PlanError> {
        'done: {
            for folder in root_chain(root) {
                let checked = self.inputs.volume.metadata(&folder);

                match checked {
                    Ok(metadata) if metadata.kind() == candor_os::EntryKind::Directory => {}
                    Ok(_) => {
                        self.limitations.push(root_limitation(
                            ROOT_THROUGH_LINK,
                            rule,
                            &folder,
                            Message::new(ROOT_THROUGH_LINK_WHY),
                        ));
                        break 'done Ok(false);
                    }
                    Err(error) if error.is_cancelled() => break 'done Err(PlanError::Cancelled),
                    Err(error) if error.kind() == OsErrorKind::NotFound => break 'done Ok(false),
                    Err(error) => {
                        self.limitations.push(root_limitation(
                            ROOT_UNCHECKED,
                            rule,
                            &folder,
                            error.to_message(),
                        ));
                        break 'done Ok(false);
                    }
                } // End of match checked.
            } // End of for folder.

            Ok(true)
        } // End of block 'done.
    } // End of fn root_is_walkable.

    /// Adds one OS-mechanism line for the rule, sized by what its roots matched.
    fn add_mechanism(&mut self, rule: &'a Rule, candidates: &[Candidate]) -> Result<(), PlanError> {
        let RuleAction::OsCommand {
            program,
            args,
            dry_run_args,
            needs_admin,
        } = &rule.action
        else {
            return Ok(());
        }; // End of let-else os command.
        let system_program: SystemProgram = system_program_of(*program);
        let Some(path) = self.program_path(rule, system_program) else {
            return Ok(());
        }; // End of let-else path.
        let excluded = self.inputs.exclusions.excludes(&ExclusionQuery {
            path: &path,
            file_key: None,
            rule_id: &rule.id,
        });

        if excluded {
            self.skip(path, rule, SkipReason::Excluded);
            return Ok(());
        } // End of if excluded.

        let action = PlanAction::OsMechanism {
            command: os_command(system_program, args),
            dry_run: (!dry_run_args.is_empty()).then(|| os_command(system_program, dry_run_args)),
            needs_admin: *needs_admin,
        };
        let (logical, allocated): (u64, u64) = measured_bytes(candidates);
        let candidate = Candidate {
            path,
            kind: ItemKind::Directory,
            file_key: None,
            logical_size: logical,
            allocated_size: allocated,
            last_write: None,
            link_count: Some(0),
            marker: None,
            files: Vec::new(),
            blocked: None,
        };

        self.drafts.push(Draft {
            rule,
            candidate,
            action,
            is_report_only: false,
        });
        Ok(())
    } // End of fn add_mechanism.

    /// The absolute path of a system program, or `None` with a limitation.
    fn program_path(&mut self, rule: &Rule, program: SystemProgram) -> Option<PathBuf> {
        match self.inputs.folders.path(KnownFolder::Windows) {
            Ok(windows) => Some(join_suffix(&windows, program.relative_path())),
            Err(error) => {
                let what: Message =
                    Message::new(PROGRAM_UNRESOLVED).with_arg("rule", rule.id.clone());

                self.limitations.push(Limitation::new(
                    what,
                    error.to_message(),
                    LimitationSeverity::Partial,
                ));
                None
            }
        } // End of match windows folder.
    } // End of fn program_path.

    /// Adds a report-only line: never acted on, so only exclusions and the walk's blockers
    /// apply (no in-use or protected check is needed to look).
    fn add_report_only(&mut self, rule: &'a Rule, candidate: Candidate) {
        let excluded = self.is_excluded(rule, &candidate);

        if excluded {
            self.skip(candidate.path, rule, SkipReason::Excluded);
        } else if let Some(reason) = candidate.blocked {
            self.skip(candidate.path, rule, reason);
        } else {
            self.drafts.push(Draft {
                rule,
                candidate,
                action: PlanAction::ReportOnly,
                is_report_only: true,
            });
        } // End of if excluded.
    } // End of fn add_report_only.

    /// Adds a Recycle or Quarantine line after every per-item check, or a skip.
    fn add_file_action(&mut self, rule: &'a Rule, candidate: Candidate) -> Result<(), PlanError> {
        let blocker: Option<SkipReason> = self.first_blocker(rule, &candidate)?;
        let action: PlanAction = match rule.action {
            RuleAction::Recycle => PlanAction::Recycle,
            _ => PlanAction::Quarantine,
        }; // End of match rule.action.

        match blocker {
            Some(reason) => self.skip(candidate.path, rule, reason),
            None => self.drafts.push(Draft {
                rule,
                candidate,
                action,
                is_report_only: false,
            }),
        } // End of match blocker.

        Ok(())
    } // End of fn add_file_action.

    /// The first reason a file-action candidate cannot be planned, in the documented order.
    fn first_blocker(
        &mut self,
        rule: &Rule,
        candidate: &Candidate,
    ) -> Result<Option<SkipReason>, PlanError> {
        let excluded = self.is_excluded(rule, candidate);
        let is_protected = self.is_protected(rule, &candidate.path);

        let reason: Option<SkipReason> = if excluded {
            Some(SkipReason::Excluded)
        } else if is_protected {
            Some(SkipReason::Protected)
        } else if candidate.blocked.is_some() {
            candidate.blocked
        } else if self.required_process_runs(rule)? {
            Some(SkipReason::ProcessRunning)
        } else if rule.preconditions.not_in_use {
            self.in_use_blocker(candidate)?
        } else {
            None
        }; // End of if excluded.

        Ok(reason)
    } // End of fn first_blocker.

    /// True when the exclusion list covers the candidate.
    fn is_excluded(&self, rule: &Rule, candidate: &Candidate) -> bool {
        self.inputs.exclusions.excludes(&ExclusionQuery {
            path: &candidate.path,
            file_key: candidate.file_key,
            rule_id: &rule.id,
        })
    } // End of fn is_excluded.

    /// True when the protected policy refuses `path`, or a build folder lies where installed
    /// programs keep folders they need (`%APPDATA%`, `%LOCALAPPDATA%\Programs`).
    fn is_protected(&self, rule: &Rule, path: &Path) -> bool {
        let is_policy_refused = self.inputs.protected.check(path).is_err();
        let is_build_folder = rule.detect.kind == DetectKind::ProjectArtifact;

        is_policy_refused || (is_build_folder && self.is_in_program_folders(path))
    } // End of fn is_protected.

    /// True when `path` lies under `%APPDATA%` or `%LOCALAPPDATA%\Programs` (or either cannot
    /// be resolved, the safe answer).
    fn is_in_program_folders(&self, path: &Path) -> bool {
        let candidate = ComparablePath::new(path);
        let folders: [KnownFolder; 2] = [KnownFolder::RoamingAppData, KnownFolder::UserPrograms];

        folders.iter().any(|folder| {
            self.inputs.folders.path(*folder).map_or(true, |root| {
                candidate.is_within(&ComparablePath::new(&root))
            })
        })
    } // End of fn is_in_program_folders.

    /// True when a process the rule needs closed is running (or the listing failed).
    fn required_process_runs(&mut self, rule: &Rule) -> Result<bool, PlanError> {
        let names: &[String] = &rule.preconditions.processes_not_running;

        if names.is_empty() {
            return Ok(false);
        } // End of if no names.

        let running: Option<&HashSet<String>> = self.running_processes()?;
        let is_running =
            running.is_none_or(|set| names.iter().any(|name| set.contains(&name.to_lowercase())));

        Ok(is_running)
    } // End of fn required_process_runs.

    /// The lowercase image names of the running processes, listed once; `None` when the
    /// listing failed (a limitation is recorded).
    fn running_processes(&mut self) -> Result<Option<&HashSet<String>>, PlanError> {
        if self.running.is_none() {
            let listed: Option<HashSet<String>> = self.list_processes()?;

            self.running = Some(listed);
        } // End of if not listed yet.

        Ok(self.running.as_ref().and_then(Option::as_ref))
    } // End of fn running_processes.

    /// Lists the running processes' image names.
    fn list_processes(&mut self) -> Result<Option<HashSet<String>>, PlanError> {
        match self.inputs.processes.processes(self.inputs.cancel) {
            Ok(samples) => Ok(Some(image_names(&samples))),
            Err(error) if error.is_cancelled() => Err(PlanError::Cancelled),
            Err(error) => {
                self.limitations.push(Limitation::new(
                    Message::new(PROCESSES_UNKNOWN),
                    error.to_message(),
                    LimitationSeverity::Partial,
                ));
                Ok(None)
            }
        } // End of match processes.
    } // End of fn list_processes.

    /// [`SkipReason::InUse`] when another process holds any of the candidate's files open,
    /// [`SkipReason::Unreadable`] when that cannot be found out.
    fn in_use_blocker(&mut self, candidate: &Candidate) -> Result<Option<SkipReason>, PlanError> {
        for file in &candidate.files {
            check_cancel(self.inputs.cancel)?;

            match self.inputs.in_use.users_of(file, self.inputs.cancel) {
                Ok(users) if users.is_empty() => {}
                Ok(_) => return Ok(Some(SkipReason::InUse)),
                Err(error) if error.is_cancelled() => return Err(PlanError::Cancelled),
                Err(error) => {
                    self.note_in_use_failure(file, &error);
                    return Ok(Some(SkipReason::Unreadable));
                }
            } // End of match users_of.
        } // End of for file.

        Ok(None)
    } // End of fn in_use_blocker.

    /// Records a failed files-in-use query.
    fn note_in_use_failure(&mut self, file: &Path, error: &OsError) {
        let what: Message =
            Message::new(IN_USE_UNKNOWN).with_arg("path", file.display().to_string());

        self.limitations.push(Limitation::new(
            what,
            error.to_message(),
            LimitationSeverity::Partial,
        ));
    } // End of fn note_in_use_failure.

    /// Records a skip.
    fn skip(&mut self, path: PathBuf, rule: &Rule, reason: SkipReason) {
        self.skipped.push(PlanSkip {
            path,
            rule_id: rule.id.clone(),
            reason,
        });
    } // End of fn skip.

    /// Runs the plan-wide checks and assembles the plan.
    fn finish(mut self) -> Result<CleanupPlan, PlanError> {
        let drafts: Vec<Draft<'a>> = std::mem::take(&mut self.drafts);
        let linked: Vec<Draft<'a>> = self.drop_extra_hard_links(drafts);
        let kept: Vec<Draft<'a>> = self.drop_overlaps(linked);
        let mut items: Vec<PlanItem> = Vec::with_capacity(kept.len());

        for (index, draft) in kept.into_iter().enumerate() {
            check_cancel(self.inputs.cancel)?;

            let id = ItemId(u32::try_from(index).unwrap_or(u32::MAX));
            let item: PlanItem = self.make_item(id, draft);

            items.push(item);
        } // End of for draft.

        let totals: PlanTotals = totals(&items, self.inputs.quarantine_root);

        Ok(CleanupPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            id: self.inputs.id.clone(),
            created_at: self.inputs.now,
            items,
            skipped: self.skipped,
            totals,
            limitations: self.limitations,
        })
    } // End of fn finish.

    /// Skips every file whose hard-link count exceeds its plan lines (all links must be in the
    /// plan, or the space is not freed and another name still reaches the data).
    fn drop_extra_hard_links(&mut self, drafts: Vec<Draft<'a>>) -> Vec<Draft<'a>> {
        let lines_per_key: BTreeMap<FileKey, u32> = count_lines_per_key(&drafts);
        let mut kept: Vec<Draft<'a>> = Vec::with_capacity(drafts.len());

        for draft in drafts {
            let is_short = has_unplanned_links(&draft, &lines_per_key);

            if is_short {
                self.skip(draft.candidate.path, draft.rule, SkipReason::ExtraHardLinks);
            } else {
                kept.push(draft);
            } // End of if is_short.
        } // End of for draft.

        kept
    } // End of fn drop_extra_hard_links.

    /// Drops a line equal to, inside or containing an earlier line (the earlier rule wins), so
    /// no item is acted on twice; each drop is recorded as a limitation.
    fn drop_overlaps(&mut self, drafts: Vec<Draft<'a>>) -> Vec<Draft<'a>> {
        let mut taken: HashSet<ComparablePath> = HashSet::new();
        let mut taken_ancestors: HashSet<ComparablePath> = HashSet::new();
        let mut kept: Vec<Draft<'a>> = Vec::with_capacity(drafts.len());

        for draft in drafts {
            let path = ComparablePath::new(&draft.candidate.path);
            let is_mechanism = matches!(draft.action, PlanAction::OsMechanism { .. });
            let overlaps =
                !is_mechanism && (taken_ancestors.contains(&path) || is_covered(&path, &taken));

            if overlaps {
                self.note_overlap(&draft);
                continue;
            } // End of if overlaps.

            if !is_mechanism {
                record_taken(path, &mut taken, &mut taken_ancestors);
            } // End of if not is_mechanism.

            kept.push(draft);
        } // End of for draft.

        kept
    } // End of fn drop_overlaps.

    /// Records an overlapping line that was left out.
    fn note_overlap(&mut self, draft: &Draft<'_>) {
        let what: Message = Message::new(OVERLAP)
            .with_arg("rule", draft.rule.id.clone())
            .with_arg("path", draft.candidate.path.display().to_string());

        self.limitations.push(Limitation::new(
            what,
            Message::new(OVERLAP_WHY),
            LimitationSeverity::Info,
        ));
    } // End of fn note_overlap.

    /// Turns a checked draft into its plan line.
    fn make_item(&mut self, id: ItemId, draft: Draft<'a>) -> PlanItem {
        let is_mechanism = matches!(draft.action, PlanAction::OsMechanism { .. });
        let sync: SyncStatus = if is_mechanism {
            SyncStatus::Local
        } else {
            self.sync_status(&draft.candidate.path)
        }; // End of if is_mechanism.
        let risk: RiskLevel = effective_risk(draft.rule.risk, &sync);
        let is_actionable = matches!(draft.action, PlanAction::Recycle | PlanAction::Quarantine);
        let preselected = risk == RiskLevel::Safe && is_actionable && sync == SyncStatus::Local;
        let reason: Message = reason_message(&draft, self.inputs.now);
        let kind: ItemKind = if is_mechanism {
            ItemKind::Mechanism
        } else {
            draft.candidate.kind
        }; // End of if is_mechanism.
        let cloud_warning: Option<SyncProvider> = match sync {
            SyncStatus::Synced(provider) => Some(provider),
            SyncStatus::Local | SyncStatus::Unknown => None,
        }; // End of match sync.

        PlanItem {
            id,
            path: draft.candidate.path,
            file_key: draft.candidate.file_key,
            kind,
            logical_size: draft.candidate.logical_size,
            allocated_size: draft.candidate.allocated_size,
            last_write: draft.candidate.last_write,
            link_count: draft.candidate.link_count.unwrap_or(1),
            reason,
            risk,
            action: draft.action,
            rule: rule_ref(self.inputs.rules, draft.rule),
            cloud_warning,
            preselected,
        }
    } // End of fn make_item.

    /// The sync status of the folder holding `path`, asked once per folder.
    fn sync_status(&mut self, path: &Path) -> SyncStatus {
        let folder: PathBuf = path
            .parent()
            .map_or_else(|| path.to_path_buf(), Path::to_path_buf);

        if let Some(known) = self.sync_cache.get(&folder) {
            return known.clone();
        } // End of if cached.

        let status: SyncStatus = match self.inputs.sync_roots.sync_provider(&folder) {
            Ok(Some(provider)) => SyncStatus::Synced(provider),
            Ok(None) => SyncStatus::Local,
            Err(error) => {
                let what: Message =
                    Message::new(SYNC_UNKNOWN).with_arg("path", folder.display().to_string());

                self.limitations.push(Limitation::new(
                    what,
                    error.to_message(),
                    LimitationSeverity::Partial,
                ));
                SyncStatus::Unknown
            }
        }; // End of match sync_provider.

        self.sync_cache.insert(folder, status.clone());
        status
    } // End of fn sync_status.
} // End of impl Planner.

/// True when the rule names this OS and the build is new enough (an unknown build passes).
fn applies_here(rule: &Rule, os_build: Option<u32>) -> bool {
    let names_this_os = rule.os.iter().any(|os| os == std::env::consts::OS);
    let is_new_enough = match (rule.min_build, os_build) {
        (Some(minimum), Some(build)) => build >= minimum,
        _ => true,
    }; // End of match builds.

    names_this_os && is_new_enough
} // End of fn applies_here.

/// The base folder, then each folder of the suffix down to the root.
fn root_chain(root: &ResolvedRoot) -> Vec<PathBuf> {
    let mut chain: Vec<PathBuf> = vec![root.base.clone()];
    let suffix: Option<&Path> = root.path.strip_prefix(&root.base).ok();
    let mut current: PathBuf = root.base.clone();

    for part in suffix.into_iter().flat_map(Path::components) {
        current.push(part);
        chain.push(current.clone());
    } // End of for part.

    chain
} // End of fn root_chain.

/// A limitation about one root folder.
fn root_limitation(id: &'static str, rule: &Rule, folder: &Path, why: Message) -> Limitation {
    let what: Message = Message::new(id)
        .with_arg("rule", rule.id.clone())
        .with_arg("path", folder.display().to_string());

    Limitation::new(what, why, LimitationSeverity::Partial)
} // End of fn root_limitation.

/// The OS program behind a rule's program name.
fn system_program_of(program: RuleProgram) -> SystemProgram {
    match program {
        RuleProgram::Dism => SystemProgram::Dism,
        RuleProgram::Cleanmgr => SystemProgram::Cleanmgr,
        RuleProgram::Vssadmin => SystemProgram::Vssadmin,
        RuleProgram::Powercfg => SystemProgram::Powercfg,
        RuleProgram::WindowsPowershell => SystemProgram::WindowsPowerShell,
    } // End of match program.
} // End of fn system_program_of.

/// The exact command with its arguments, one by one.
fn os_command(program: SystemProgram, args: &[String]) -> OsCommand {
    OsCommand {
        program,
        args: args.iter().map(Into::into).collect(),
    }
} // End of fn os_command.

/// The logical and allocated bytes of the unblocked candidates (a mechanism's estimate).
fn measured_bytes(candidates: &[Candidate]) -> (u64, u64) {
    candidates
        .iter()
        .filter(|candidate| candidate.blocked.is_none())
        .fold((0, 0), |(logical, allocated), candidate| {
            (
                logical.saturating_add(candidate.logical_size),
                allocated.saturating_add(candidate.allocated_size),
            )
        })
} // End of fn measured_bytes.

/// The lowercase image names in a process listing.
fn image_names(samples: &[ProcessSample]) -> HashSet<String> {
    samples
        .iter()
        .map(|sample| sample.info.image_name.to_lowercase())
        .collect()
} // End of fn image_names.

/// How many plan lines name each file key.
fn count_lines_per_key(drafts: &[Draft<'_>]) -> BTreeMap<FileKey, u32> {
    let mut counts: BTreeMap<FileKey, u32> = BTreeMap::new();

    for key in drafts.iter().filter_map(|draft| draft.candidate.file_key) {
        let count: &mut u32 = counts.entry(key).or_insert(0);

        *count = count.saturating_add(1);
    } // End of for key.

    counts
} // End of fn count_lines_per_key.

/// True when a file has more hard links than plan lines (or more than one link and no key).
fn has_unplanned_links(draft: &Draft<'_>, lines_per_key: &BTreeMap<FileKey, u32>) -> bool {
    let links: u32 = draft.candidate.link_count.unwrap_or(1);
    let has_several = links > 1 && draft.candidate.kind == ItemKind::File;
    let planned: u32 = draft
        .candidate
        .file_key
        .and_then(|key| lines_per_key.get(&key).copied())
        .unwrap_or(0);

    has_several && !draft.is_report_only && planned < links
} // End of fn has_unplanned_links.

/// True when `path` or one of its ancestors is already a plan line.
fn is_covered(path: &ComparablePath, taken: &HashSet<ComparablePath>) -> bool {
    let mut current: Option<ComparablePath> = Some(path.clone());

    while let Some(candidate) = current {
        if taken.contains(&candidate) {
            return true;
        } // End of if taken.

        current = candidate.parent();
    } // End of while let candidate.

    false
} // End of fn is_covered.

/// Records a taken line and all its ancestors.
fn record_taken(
    path: ComparablePath,
    taken: &mut HashSet<ComparablePath>,
    ancestors: &mut HashSet<ComparablePath>,
) {
    let mut current: Option<ComparablePath> = path.parent();

    while let Some(ancestor) = current {
        current = ancestor.parent();
        ancestors.insert(ancestor);
    } // End of while let ancestor.

    taken.insert(path);
} // End of fn record_taken.

/// The risk after the sync check: a synced (or unknown) Safe item becomes Review (rule 7).
fn effective_risk(risk: RiskLevel, sync: &SyncStatus) -> RiskLevel {
    let is_local = *sync == SyncStatus::Local;

    match risk {
        RiskLevel::Safe if !is_local => RiskLevel::Review,
        other => other,
    } // End of match risk.
} // End of fn effective_risk.

/// The `plan-reason-...` message of a line.
fn reason_message(draft: &Draft<'_>, now: FileTime) -> Message {
    let rule: &Rule = draft.rule;
    let has_age_rule = rule.preconditions.older_than_days.is_some();
    let id: &'static str = match (&draft.action, rule.detect.kind, has_age_rule) {
        (PlanAction::OsMechanism { .. }, _, _) => "plan-reason-os-mechanism",
        (PlanAction::ReportOnly, _, _) => "plan-reason-report-only",
        (_, DetectKind::ProjectArtifact, _) => "plan-reason-build-folder",
        (_, DetectKind::Dirs, true) => "plan-reason-old-folder",
        (_, DetectKind::Dirs, false) => "plan-reason-folder",
        (_, _, true) => "plan-reason-old-file",
        (_, _, false) => "plan-reason-file",
    }; // End of match line shape.
    let days: u64 = age_days(draft.candidate.last_write, now);
    let marker: String = draft
        .candidate
        .marker
        .as_ref()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();

    Message::new(id)
        .with_arg("rule", rule.id.clone())
        .with_arg("title", rule.title.clone())
        .with_arg("days", days)
        .with_arg("marker", marker)
        .with_arg("bytes", draft.candidate.allocated_size)
} // End of fn reason_message.

/// Whole days between `last_write` and `now` (0 when unknown or in the future).
fn age_days(last_write: Option<FileTime>, now: FileTime) -> u64 {
    last_write
        .and_then(|time| now.0.checked_sub(time.0))
        .map_or(0, |ticks| ticks / TICKS_PER_DAY)
} // End of fn age_days.

/// The rule reference recorded with a line.
fn rule_ref(rules: &RuleSet, rule: &Rule) -> RuleRef {
    RuleRef {
        rule_id: rule.id.clone(),
        rule_version: rule.version.clone(),
        ruleset_id: rules.id().id.clone(),
        ruleset_version: rules.id().version.clone(),
        ruleset_hash: rules.hash(),
    }
} // End of fn rule_ref.

/// Totals over the actionable lines; quarantine lines on the store's volume (every one when
/// each item has a store on its own volume) free nothing until purge (rule 6).
fn totals(items: &[PlanItem], quarantine_root: Option<&Path>) -> PlanTotals {
    let store: Option<ComparablePath> = quarantine_root.map(ComparablePath::new);
    let mut totals = PlanTotals::default();

    for item in items {
        let is_report_only = item.action == PlanAction::ReportOnly;

        if is_report_only {
            continue;
        } // End of if is_report_only.

        let index: usize = risk_index(item.risk);
        let is_same_volume_quarantine = item.action == PlanAction::Quarantine
            && store
                .as_ref()
                .is_none_or(|root| ComparablePath::new(&item.path).same_volume(root));

        if let Some(count) = totals.items.get_mut(index) {
            *count = count.saturating_add(1);
        } // End of if let count.

        if let Some(bytes) = totals.allocated_bytes.get_mut(index) {
            *bytes = bytes.saturating_add(item.allocated_size);
        } // End of if let bytes.

        if is_same_volume_quarantine {
            totals.quarantine_bytes_freed_only_after_purge = totals
                .quarantine_bytes_freed_only_after_purge
                .saturating_add(item.allocated_size);
        } // End of if is_same_volume_quarantine.
    } // End of for item.

    totals
} // End of fn totals.

/// Fails with [`PlanError::Cancelled`] once `cancel` fired.
fn check_cancel(cancel: &CancelToken) -> Result<(), PlanError> {
    cancel.check().map_err(|_| PlanError::Cancelled)
} // End of fn check_cancel.
