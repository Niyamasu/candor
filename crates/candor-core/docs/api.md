# candor-core API overview

Reader: a developer calling `candor-core` from a front end. This page lists the primary public items per module, with a one-line purpose. It is not exhaustive; see the `TODO(verify)` lines at the end. Back to the [crate README](../README.md).

Module list and re-exports: `src/lib.rs:25-48`.

## Entry points

A consumer usually starts from these:

- `cleaning::build_plan` then `execute::Executor::run` (cleanup).
- `care::CarePlan` then `care::execute` (startup, software, disks care).
- `storage::scan::scan` (storage scan).
- `data_location::locate_data_location` then `config::load_config`, `history::HistoryStore::open`, `audit::FileAuditSink::open`.

## Crate root

| Item | Signature / purpose | Source |
|---|---|---|
| `CoreError` | crate-level error enum | `src/error.rs:26` |
| `Limitation`, `LimitationSeverity`, `Message`, `MessageArg` | re-exported from `candor_os`; every "cannot" is a `Limitation` | `src/limitation.rs:7` |
| `limitation::ids` | module of limitation identifiers | `src/limitation.rs:10` |

## `config`

| Item | Purpose | Source |
|---|---|---|
| `CONFIG_FILE` = `"config.toml"`, `CONFIG_SCHEMA_VERSION: u32 = 1`, `MAX_CONFIG_BYTES` | constants | `src/config.rs:22-28` |
| `AppConfig`, `LoadedConfig`, `ConfigSource`, `ConfigIoStep`, `ConfigError` | config model and errors | `src/config.rs:51-115` |
| `fn config_path(data_dir: &Path) -> PathBuf` | path of the config file | `src/config.rs:183` |
| `fn parse_config(text: &str) -> Result<AppConfig, ConfigError>` | parse TOML text | `src/config.rs:194` |
| `fn config_to_toml(config: &AppConfig) -> Result<String, ConfigError>` | serialize | `src/config.rs:205` |
| `fn load_config(path: &Path) -> Result<LoadedConfig, ConfigError>` | load | `src/config.rs:217` |
| `fn read_config(path: &Path) -> Result<LoadedConfig, ConfigError>` | read | `src/config.rs:229` |
| `fn save_config(path: &Path, config: &AppConfig) -> Result<(), ConfigError>` | save | `src/config.rs:259` |

## `data_location`

| Item | Purpose | Source |
|---|---|---|
| `PORTABLE_MARKER`, `PORTABLE_DATA_DIR`, `PROFILE_DATA_DIR`, `EXCLUSIONS_FILE`, `HISTORY_FILE`, `AUDIT_DIR`, `LOGS_DIR`, `PLANS_DIR`, `REPORTS_DIR` | file and folder names (`portable.marker`, `data`, `Candor`, `exclusions.toml`, `history.sqlite`, `audit`, `logs`, `plans`, `reports`) | `src/data_location.rs:30-54` |
| `DataLocation`, `DataLocationError` | resolved data folder and its errors | `src/data_location.rs:58`, `:126` |
| `fn resolve_data_location(`, `fn portable_marker_path(exe_dir: &Path) -> PathBuf`, `fn has_portable_marker(exe_dir: &Path) -> Result<bool, DataLocationError>`, `fn locate_data_location(` | choose portable or installed folder | `src/data_location.rs:158`, `:172`, `:183`, `:206` |

## `audit`

| Item | Purpose | Source |
|---|---|---|
| `FileAuditSink` (`fn open(dir: &Path) -> Result<Self, AuditError>`, `recovered_torn_bytes`, `dir`) | hash-chained audit log writer | `src/audit/file_sink.rs:31`, `:48`, `:79`, `:85` |
| `AuditProblemKind`, `AuditProblem`, `AuditVerifyReport` | verification findings | `src/audit/verify.rs:23`, `:47`, `:79` |
| `fn verify_dir(dir: &Path) -> Result<AuditVerifyReport, AuditError>`, `fn verify_dir_against(` | verify the chain | `src/audit/verify.rs:143`, `:172` |

## `cleaning`

| Item | Purpose | Source |
|---|---|---|
| `PLAN_SCHEMA_VERSION: u32 = 1` | plan schema version | `src/cleaning/plan.rs:13` |
| `CleanupPlan`, `PlanItem`, `PlanAction`, `ItemKind`, `PlanId`, `ItemId`, `RuleRef`, `PlanSkip`, `SkipReason`, `PlanTotals` | the plan model | `src/cleaning/plan.rs:17-216` |
| `fn held_until_purge<'a>(items: impl IntoIterator<Item = &'a PlanItem>) -> u64`, `fn risk_index(risk: RiskLevel) -> usize` | plan helpers | `src/cleaning/plan.rs:125`, `:206` |
| `PlanInputs<'a>` and `fn build_plan(inputs: &PlanInputs<'_>) -> Result<CleanupPlan, PlanError>` | build a plan | `src/cleaning/builder.rs:54`, `:121` |
| `ConfirmChannel`, `ConfirmedPlan` | confirmation of a plan | `src/cleaning/confirm.rs:19`, `:30` |
| `PlanHash` and `fn plan_hash(plan: &CleanupPlan) -> Result<PlanHash, PlanError>` | plan hash | `src/cleaning/hash.rs:18`, `:35` |
| `PlanError` | error enum | `src/cleaning/error.rs:12` |
| `ExclusionList`, `ExclusionQuery`, `ExclusionScope`, `ExclusionHit`; `ProtectedPaths`, `ProtectedArea` | exclusions and protected areas (re-exports) | `src/cleaning.rs:24`, `:30` |

## `execute`

| Item | Purpose | Source |
|---|---|---|
| `trait ElevationNotice` | caller hook for elevation notices | `src/execute/executor.rs:29` |
| `ExecutorDeps<'a>`; `Executor<'a>` with `fn new(deps: ExecutorDeps<'a>) -> Self` and `fn run(&mut self, plan: &ConfirmedPlan) -> Result<ExecutionSummary, ExecuteError>` | executor of a confirmed plan | `src/execute/executor.rs:38`, `:72`, `:125`, `:148` |
| `ActionOutcome`, `ActionResult`, `ElevationRecord`, `ExecutionSummary` | results | `src/execute/results.rs:13-52` |
| `ExecuteError`, `VolumeMeasurement`, `QuarantineReceipt`, `QuarantineRoute`, `VerifiedItem` | errors, free-space measurement, routes (re-exports) | `src/execute/error.rs:13`, `src/execute.rs:31-33` |

## `quarantine`

| Item | Purpose | Source |
|---|---|---|
| `QuarantineStore<'a>` with `fn open(volume_root: &Path, io: QuarantineIo<'a>) -> Result<Self, QuarantineError>` | the quarantine store | `src/quarantine/store.rs:38`, `:53` |
| `QuarantineEntry`, `SessionId`, `Session`, `STORE_DIR_NAME`, `list_sessions`, `store_root` | entries and layout | `src/quarantine.rs:31`, `:38` |
| `fn restore(`, `fn restore_as_copy(`, `RestoreOutcome`, `RestoreReport`, `RestoredItem` | restore | `src/quarantine/restore.rs:80`, `:111`, `:54`, `:68`, `:24` |
| `PurgePlan`, `ConfirmedPurge::confirm(plan: PurgePlan, presented: &PurgeHash)`, `PurgeSummary`, `fn plan_purge(`, `fn purge(`, `RetentionOffer`, `fn retention_offers(` | purge | `src/quarantine/purge.rs:84`, `:119`, `:139`, `:153`, `:238`, `:352`, `:381` |
| `Clock`, `FixedClock`, `SystemClock`, `QuarantineIo`, `QuarantineError`, `DigestKind`, `FileDigest`, `ItemDigest` | injected I/O and digests (re-exports) | `src/quarantine.rs:30-33` |

## `elevation`

| Item | Purpose | Source |
|---|---|---|
| `ElevatedRequest`, `ElevatedOperation`, `ElevatedResponse`, `ElevatedOutcome`, `RefusalReason`, `ProtocolError`, `BlockServeSource` | one-shot helper protocol | `src/elevation/protocol.rs:41-227` |
| `fn encode_request(request: &ElevatedRequest) -> Result<Vec<u8>, ProtocolError>`, `fn decode_request(bytes: &[u8]) -> Result<ElevatedRequest, ProtocolError>`, `encode_response`, `decode_response` | wire encoding | `src/elevation/protocol.rs:289-321` |
| `fn boot_events_request(max_events: u32) -> ElevatedRequest` | request builder | `src/elevation/protocol.rs:372` |
| `HelperDeps`, `PeerCheck`, `SecurityWriter`, `StateFlagsStore`, `handle_request` | helper side | `src/elevation.rs:16` |
| `DISK_CLEANUP_PROFILE`, `disk_cleanup_handler`, `is_allowed` | allowed-operation catalogue | `src/elevation.rs:15` |

## `care`

| Item | Purpose | Source |
|---|---|---|
| `CarePlan`, `CareItem`, `CareAction`, `CarePlanKind`, `CurrentValue`, `ElevationNeed`, `RestorePointOffer`, `CARE_PLAN_SCHEMA_VERSION` | care plan model | `src/care/plan.rs:21-211` |
| `fn care_plan_hash(plan: &CarePlan) -> Result<PlanHash, CareError>` | hash | `src/care/plan.rs:290` |
| `ConfirmedCarePlan`, `RestorePointChoice` | confirmation | `src/care/confirm.rs:25`, `:16` |
| `ChangeRecord`, `ChangeStatus` | change records | `src/care/record.rs:31`, `:13` |
| `fn dry_run(plan: &CarePlan) -> Vec<Message>` | preview lines | `src/care/executor/messages.rs:18` |
| `fn execute(` (in `CareDeps<'a>`, returns `CareSummary`) | apply a confirmed care plan | `src/care/executor.rs:257`, `:69`, `:222` |
| `fn reconcile_pending(history: &mut HistoryStore, readers: &ValueReaders<'_>, now: FileTime) -> Result<Vec<i64>, CareError>` | settle pending records | `src/care/executor/reconcile.rs:68` |
| `decide_offer`, `create_restore_point`, `restore_point_command() -> OsCommand`, `RestorePointOutcome`, `RESTORE_POINT_INTERVAL_TICKS` | restore-point offer | `src/care/restore_point.rs:20-98` |
| `CareError` | error enum | `src/care/error.rs:12` |

## `history` and `report`

| Item | Purpose | Source |
|---|---|---|
| `HistoryStore` (`open(path: &Path)`, `schema_version`, `insert(&mut self, record: &HistoryRecord) -> Result<i64, HistoryError>`, `list(&self, filter: &HistoryFilter)`, `get(id: i64)`, `backup_path`), `HistoryFilter`, `HISTORY_SCHEMA_VERSION`, `ScanTypeSample` | SQLite history | `src/history/store.rs:18-157`, `src/history.rs:33-35` |
| `report::plan_report::{to_json, to_markdown}` | plan reports | `src/report/plan_report.rs:54`, `:78` |
| `report::execution_report::{to_json, to_markdown, skip_message}` | execution reports | `src/report/execution_report.rs:104`, `:115`, `:447` |
| `report::html_report::{plan_to_html, execution_to_html, markdown_to_html, escape_html}` | HTML output | `src/report/html_report.rs:154-210` |
| `report::trends::{TrendPoint, TypeTrend, type_trends}` | per-type trends | `src/report/trends.rs:17`, `:32`, `:49` |

## `storage`

| Item | Purpose | Source |
|---|---|---|
| `scan::scan<S: VolumeSource + ?Sized>(` , `ScanOptions`, `ScanStatus`, `ScanCounters`, `ScanOutcome` | run a scan | `src/storage/scan.rs:157`, `:51`, `:102`, `:113`, `:134` |
| `tree::{ScanTree, Node, NodeId, NameId, NodeFlags}` | the scan model | `src/storage/tree.rs:428`, `:94`, `:29`, `:63`, `:67` |
| `analyses::largest::{largest_files, largest_folders}(tree: &ScanTree, limit: usize, basis: SizeBasis) -> Vec<RankedNode>` | largest items | `src/storage/analyses/largest.rs:28`, `:34` |
| `analyses::old::old_files(tree: &ScanTree, criteria: &AgeCriteria) -> OldFilesReport` | old files | `src/storage/analyses/old.rs:75` |
| `analyses::duplicates::find_duplicates`, `DuplicateOptions`, `DuplicateGroup`, `DuplicateReport` | duplicates | `src/storage/analyses/duplicates.rs:139`, `:41`, `:87`, `:118` |
| `analyses::empty_folders::{empty_folders, folder_states, EmptyFoldersReport}` | empty folders | `src/storage/analyses/empty_folders.rs:99`, `:49`, `:37` |
| `analyses::broken_shortcuts::{check_shortcuts, ShortcutFinding, ShortcutReport, ShortcutSources}` | broken shortcuts | `src/storage/analyses/broken_shortcuts.rs:135`, `:75`, `:87`, `:106` |

## `resources`

| Item | Purpose | Source |
|---|---|---|
| `grouping::group_processes(samples: &[ProcessSample], services: &[ServiceInfo]) -> Grouping`, `AppGroup`, `Grouping`, `GroupTotals` | group processes into applications | `src/resources/grouping.rs:132`, `:91`, `:104`, `:48` |
| `reconcile::{Reconciliation, ReconciliationLine, AvailableSplit}` | memory reconciliation | `src/resources/reconcile.rs:95`, `:57`, `:66` |
| `gpu_instance::{summarize, parse_engine_instance, parse_memory_instance, GpuSummary, ...}` | GPU readings | `src/resources/gpu_instance.rs:156`, `:116`, `:140`, `:99` |
| `explain::{line_label, line_explanation, group_reason, trend_message, ...}` | user-facing messages | `src/resources/explain.rs:84-238` |

## `schedule`, `privacy`, `software`, `disks`, `logging`

| Item | Purpose | Source |
|---|---|---|
| `ScanSchedule`, `CleanSchedule`, `ScheduleConfig`, `ScheduleTasks`, `ScheduleError` | schedule model | `src/schedule.rs:48-94` |
| `validate_schedule(config: &ScheduleConfig, rules: &RuleSet) -> Result<(), ScheduleError>`, `plan_tasks`, `plan_tasks_in`, `apply_tasks(store: &dyn TaskStore, tasks: &ScheduleTasks)` | build and apply scheduled tasks | `src/schedule.rs:168-269` |
| `privacy::native::{privacy_rule_set, native_rules, cookie_rule_id, browser_of_rule}`, `overwrite::{overwrite_file, OverwriteGuards}` | privacy rules | `src/privacy/native.rs:34-66`, `src/privacy.rs:38` |
| `software::inventory(`, `SoftwareDeps`, `SoftwareReport`, `SoftwareError` | installed software | `src/software.rs:112`, `:62`, `:236`, `:76` |
| `disks::report(deps: &DiskDeps<'_>, now: FileTime) -> Result<DiskReport, DiskError>`, `record_free_space(` | disk report | `src/disks.rs:178`, `:391` |
| `logging::init_file_logging(dir: &Path, retention_files: usize) -> Result<LoggingGuard, LoggingError>` | file logging | `src/logging.rs:155` |

## Not fully enumerated

- `TODO(verify)`: `startup`, `recovery` (scan, plan, restore, verify, report), `storage::aggregate`, `storage::paging`, `storage::issues`, `storage::mft`, `resources::sampler`, `resources::trend`, `history::changes`, `restore_points`, `samples`, `cleaning::matcher`, `roots`, `wide_path`, `path_compare`, `execute::advanced`, `quarantine::journal`, `quarantine::recovery`, `disks` submodules, `privacy` stores and profiles were not enumerated (searched `src/` by `pub` signature grep only for the modules above).
