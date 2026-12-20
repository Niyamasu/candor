//! Grouping processes into applications: services by host process, packaged apps by identity,
//! then the parent tree (a link counts only if the parent started first), else one process per
//! group. Each process belongs to exactly one group and the reason is stored on the group.
//!
//! The rules, first match wins (plan C.5):
//! 1. A process hosting services forms its own group labelled with all its services. A shared
//!    host such as `svchost.exe` is not split per service: no API reports memory per service.
//! 2. Processes with the same packaged-app identity form one group.
//! 3. A process whose parent started before it and runs the same executable (same image path)
//!    joins the parent's group, so a Chromium-style browser and its renderers are one group.
//!    The start-time check guards against PID reuse and makes cycles impossible.
//! 4. Otherwise the process is a group of its own.
//!
//! Groups are values built from one snapshot; parent links are indexes, not references.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use candor_os::{ProcessInfo, ProcessKey, ProcessSample, ServiceInfo};

/// Why processes were grouped together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GroupReason {
    /// The process hosts these services.
    Services {
        /// Service key names, sorted.
        names: Vec<String>,
        /// True when the host is shared by several services (memory is not split per service).
        shared_host: bool,
    },
    /// The processes share a packaged-app identity.
    Package {
        /// The application user model id.
        package_id: String,
    },
    /// A root process and descendants running the same executable.
    ParentTree {
        /// The root process.
        root: ProcessKey,
    },
    /// No rule matched: a single process.
    SingleProcess,
} // End of enum GroupReason.

/// Memory sums over a group's members, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GroupTotals {
    /// The number of member processes.
    pub processes: usize,
    /// Members whose memory counters were unreadable (not included in the sums).
    pub without_counters: usize,
    /// Members whose private working set was unreadable (not included in that sum).
    pub without_private_working_set: usize,
    /// Sum of private working sets.
    pub private_working_set: u64,
    /// Sum of private commit charges.
    pub private_commit: u64,
    /// Sum of working sets (shared pages counted once per member).
    pub working_set: u64,
} // End of struct GroupTotals.

impl GroupTotals {
    /// Adds one member's counters.
    fn add(&mut self, sample: &ProcessSample) {
        self.processes = self.processes.saturating_add(1);

        let Some(memory) = sample.memory else {
            self.without_counters = self.without_counters.saturating_add(1);
            self.without_private_working_set = self.without_private_working_set.saturating_add(1);
            return;
        }; // End of let-else memory.

        match memory.private_working_set {
            Some(bytes) => {
                self.private_working_set = self.private_working_set.saturating_add(bytes)
            }
            None => {
                self.without_private_working_set =
                    self.without_private_working_set.saturating_add(1);
            }
        } // End of match private_working_set.

        self.private_commit = self.private_commit.saturating_add(memory.private_commit);
        self.working_set = self.working_set.saturating_add(memory.working_set);
    } // End of fn add.
} // End of impl GroupTotals.

/// One application: a set of processes and why they belong together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppGroup {
    /// A display label: the package id for packaged apps, else the root's image name.
    pub label: String,
    /// Why the members are grouped.
    pub reason: GroupReason,
    /// The members, in snapshot order.
    pub members: Vec<ProcessKey>,
    /// Memory sums over the members.
    pub totals: GroupTotals,
} // End of struct AppGroup.

/// Every process of one snapshot, each in exactly one group.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Grouping {
    /// The groups: service hosts first, then packaged apps, then the rest, in snapshot order.
    groups: Vec<AppGroup>,
    /// The group index of each process key.
    index: HashMap<ProcessKey, usize>,
} // End of struct Grouping.

impl Grouping {
    /// The groups.
    #[must_use]
    pub fn groups(&self) -> &[AppGroup] {
        &self.groups
    } // End of fn groups.

    /// The group a process belongs to.
    #[must_use]
    pub fn group_of(&self, key: &ProcessKey) -> Option<&AppGroup> {
        let index: usize = *self.index.get(key)?;

        self.groups.get(index)
    } // End of fn group_of.
} // End of impl Grouping.

/// Groups the processes of one snapshot into applications.
///
/// A key listed twice in `samples` (a probe defect) keeps its first occurrence only, so every
/// key is still in exactly one group.
#[must_use]
pub fn group_processes(samples: &[ProcessSample], services: &[ServiceInfo]) -> Grouping {
    let mut builder = GroupBuilder::new(samples, services);

    builder.assign_service_hosts();
    builder.assign_packages();
    builder.assign_trees();
    builder.finish()
} // End of fn group_processes.

/// Working state of one grouping pass.
struct GroupBuilder<'a> {
    /// The snapshot.
    samples: &'a [ProcessSample],
    /// Services per hosting process id.
    services_by_pid: HashMap<u32, Vec<&'a ServiceInfo>>,
    /// The first sample index of each process id.
    index_by_pid: HashMap<u32, usize>,
    /// The group index of each sample, once assigned; duplicates stay `None`.
    assignment: Vec<Option<usize>>,
    /// True for samples skipped as duplicate keys.
    is_duplicate: Vec<bool>,
    /// True for samples assigned by the service rule.
    is_service_host: Vec<bool>,
    /// The groups built so far.
    groups: Vec<AppGroup>,
} // End of struct GroupBuilder.

impl<'a> GroupBuilder<'a> {
    /// Indexes the snapshot.
    fn new(samples: &'a [ProcessSample], services: &'a [ServiceInfo]) -> Self {
        let count: usize = samples.len();

        Self {
            samples,
            services_by_pid: services_by_pid(services),
            index_by_pid: first_index_by_pid(samples),
            assignment: vec![None; count],
            is_duplicate: duplicate_keys(samples),
            is_service_host: vec![false; count],
            groups: Vec::new(),
        }
    } // End of fn new.

    /// Rule 1: each process hosting services forms its own group.
    fn assign_service_hosts(&mut self) {
        for (index, sample) in self.samples.iter().enumerate() {
            let hosted: Option<&Vec<&ServiceInfo>> = self.services_by_pid.get(&sample.info.key.pid);
            let is_candidate = self.is_unassigned(index);

            if let Some(hosted) = hosted.filter(|_| is_candidate) {
                let reason: GroupReason = services_reason(hosted);
                let label: String = sample.info.image_name.clone();
                let group: usize = self.new_group(label, reason);

                self.assign(index, group);
                self.mark_service_host(index);
            } // End of if let hosted.
        } // End of for sample.
    } // End of fn assign_service_hosts.

    /// Rule 2: processes sharing a packaged-app identity form one group.
    fn assign_packages(&mut self) {
        let mut group_by_package: HashMap<&'a str, usize> = HashMap::new();

        for (index, sample) in self.samples.iter().enumerate() {
            let package: Option<&'a str> = sample.info.package_id.as_deref();
            let is_candidate = self.is_unassigned(index);

            if let Some(package) = package.filter(|_| is_candidate) {
                let group: usize = match group_by_package.get(package) {
                    Some(existing) => *existing,
                    None => {
                        let reason = GroupReason::Package {
                            package_id: package.to_owned(),
                        };
                        let created: usize = self.new_group(package.to_owned(), reason);

                        group_by_package.insert(package, created);
                        created
                    }
                }; // End of match group_by_package.

                self.assign(index, group);
            } // End of if let package.
        } // End of for sample.
    } // End of fn assign_packages.

    /// Rules 3 and 4: join the tree root's group, or start a group at the root.
    fn assign_trees(&mut self) {
        let mut group_by_root: HashMap<usize, usize> = HashMap::new();

        for index in 0..self.samples.len() {
            let is_candidate = self.is_unassigned(index);

            if is_candidate {
                let root: usize = self.tree_root(index);
                let group: usize = self.root_group(root, &mut group_by_root);

                self.assign(index, group);
            } // End of if is_candidate.
        } // End of for index.
    } // End of fn assign_trees.

    /// The group of a tree root: the root's own group when assigned (a packaged app), else the
    /// group started for that root.
    fn root_group(&mut self, root: usize, group_by_root: &mut HashMap<usize, usize>) -> usize {
        if let Some(group) = self.assignment.get(root).copied().flatten() {
            return group;
        } // End of if let group.

        if let Some(group) = group_by_root.get(&root) {
            return *group;
        } // End of if let group.

        let label: String = self
            .samples
            .get(root)
            .map(|sample| sample.info.image_name.clone())
            .unwrap_or_default();
        let created: usize = self.new_group(label, GroupReason::SingleProcess);

        group_by_root.insert(root, created);
        created
    } // End of fn root_group.

    /// Follows joinable parent links up to the tree root (at most one step per process).
    fn tree_root(&self, start: usize) -> usize {
        let mut current: usize = start;

        for _step in 0..self.samples.len() {
            match self.joinable_parent(current) {
                Some(parent) => current = parent,
                None => break,
            } // End of match joinable_parent.
        } // End of for step.

        current
    } // End of fn tree_root.

    /// The parent a process may join: listed, not a duplicate or service host, started first,
    /// and running the same executable.
    fn joinable_parent(&self, child: usize) -> Option<usize> {
        let child_info: &ProcessInfo = &self.samples.get(child)?.info;
        let parent: usize = *self.index_by_pid.get(&child_info.parent_pid?)?;
        let parent_info: &ProcessInfo = &self.samples.get(parent)?.info;
        let is_other_process = parent != child;
        let is_eligible =
            !self.flag(&self.is_duplicate, parent) && !self.flag(&self.is_service_host, parent);
        let started_first = parent_info.key.start_time < child_info.key.start_time;
        let is_same_image = same_image(child_info, parent_info);
        let can_join = is_other_process && is_eligible && started_first && is_same_image;

        can_join.then_some(parent)
    } // End of fn joinable_parent.

    /// True when sample `index` is neither assigned nor a duplicate.
    fn is_unassigned(&self, index: usize) -> bool {
        let is_assigned = self.assignment.get(index).copied().flatten().is_some();

        !is_assigned && !self.flag(&self.is_duplicate, index)
    } // End of fn is_unassigned.

    /// Reads one flag, false when out of range.
    fn flag(&self, flags: &[bool], index: usize) -> bool {
        flags.get(index).copied().unwrap_or(false)
    } // End of fn flag.

    /// Creates an empty group and returns its index.
    fn new_group(&mut self, label: String, reason: GroupReason) -> usize {
        let index: usize = self.groups.len();

        self.groups.push(AppGroup {
            label,
            reason,
            members: Vec::new(),
            totals: GroupTotals::default(),
        });
        index
    } // End of fn new_group.

    /// Puts sample `index` into `group` and adds its counters.
    fn assign(&mut self, index: usize, group: usize) {
        let (Some(sample), Some(slot), Some(target)) = (
            self.samples.get(index),
            self.assignment.get_mut(index),
            self.groups.get_mut(group),
        ) else {
            return;
        }; // End of let-else sample.

        *slot = Some(group);
        target.members.push(sample.info.key);
        target.totals.add(sample);
    } // End of fn assign.

    /// Marks sample `index` as a service host.
    fn mark_service_host(&mut self, index: usize) {
        if let Some(flag) = self.is_service_host.get_mut(index) {
            *flag = true;
        } // End of if let flag.
    } // End of fn mark_service_host.

    /// Sorts members into snapshot order, names multi-process trees and builds the index.
    fn finish(mut self) -> Grouping {
        let mut index: HashMap<ProcessKey, usize> = HashMap::with_capacity(self.samples.len());

        for (group_index, group) in self.groups.iter_mut().enumerate() {
            promote_tree(group);

            for key in &group.members {
                index.insert(*key, group_index);
            } // End of for key.
        } // End of for group.

        Grouping {
            groups: self.groups,
            index,
        }
    } // End of fn finish.
} // End of impl GroupBuilder.

/// A single-process group that gained members becomes a parent tree rooted at its first
/// member (the root is the earliest-started member, since children start after parents).
fn promote_tree(group: &mut AppGroup) {
    let is_single = group.reason == GroupReason::SingleProcess;
    let has_children = group.members.len() > 1;
    let root: Option<ProcessKey> = group
        .members
        .iter()
        .min_by_key(|key| key.start_time)
        .copied();

    if let Some(root) = root.filter(|_| is_single && has_children) {
        group.reason = GroupReason::ParentTree { root };
    } // End of if let root.
} // End of fn promote_tree.

/// The reason of a service host: sorted, unique service names and whether it is shared.
fn services_reason(hosted: &[&ServiceInfo]) -> GroupReason {
    let mut names: Vec<String> = hosted.iter().map(|service| service.name.clone()).collect();

    names.sort_unstable();
    names.dedup();

    let shared_host = hosted.iter().any(|service| service.shared_process) || names.len() > 1;

    GroupReason::Services { names, shared_host }
} // End of fn services_reason.

/// Services per running host process id (pid 0 means not running).
fn services_by_pid(services: &[ServiceInfo]) -> HashMap<u32, Vec<&ServiceInfo>> {
    let mut by_pid: HashMap<u32, Vec<&ServiceInfo>> = HashMap::new();

    for service in services.iter().filter(|service| service.pid != 0) {
        by_pid.entry(service.pid).or_default().push(service);
    } // End of for service.

    by_pid
} // End of fn services_by_pid.

/// The first sample index of each process id.
fn first_index_by_pid(samples: &[ProcessSample]) -> HashMap<u32, usize> {
    let mut by_pid: HashMap<u32, usize> = HashMap::with_capacity(samples.len());

    for (index, sample) in samples.iter().enumerate() {
        by_pid.entry(sample.info.key.pid).or_insert(index);
    } // End of for sample.

    by_pid
} // End of fn first_index_by_pid.

/// True for every sample whose key appeared earlier in the snapshot.
fn duplicate_keys(samples: &[ProcessSample]) -> Vec<bool> {
    let mut seen: HashSet<ProcessKey> = HashSet::with_capacity(samples.len());

    samples
        .iter()
        .map(|sample| !seen.insert(sample.info.key))
        .collect()
} // End of fn duplicate_keys.

/// True when both image paths are known and equal, ignoring ASCII case (Windows paths).
fn same_image(child: &ProcessInfo, parent: &ProcessInfo) -> bool {
    match (child.image_path.as_deref(), parent.image_path.as_deref()) {
        (Some(child_path), Some(parent_path)) => paths_equal_ignore_case(child_path, parent_path),
        _ => false,
    } // End of match image_path.
} // End of fn same_image.

/// Compares two paths byte-wise, ignoring ASCII case.
fn paths_equal_ignore_case(first: &Path, second: &Path) -> bool {
    let first_bytes: &[u8] = first.as_os_str().as_encoded_bytes();
    let second_bytes: &[u8] = second.as_os_str().as_encoded_bytes();

    first_bytes.eq_ignore_ascii_case(second_bytes)
} // End of fn paths_equal_ignore_case.
