//! Phase 5 scheduling against the fake task store: scheduled scans only report, scheduled
//! cleaning is off by default, Safe-only and plan-only, refused configurations change nothing,
//! and the configuration round-trips through `config.toml`.

#![cfg(windows)]
#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    reason = "test helpers: a fixture that cannot be built must fail the test"
)]

mod cleaning_support;

use std::path::{Path, PathBuf};

use candor_core::config::{AppConfig, config_to_toml, parse_config};
use candor_core::schedule::{
    CLEAN_TASK_ARGUMENTS, CLEAN_TASK_PATH, CleanSchedule, SCAN_TASK_ARGUMENTS, SCAN_TASK_PATH,
    ScanSchedule, ScheduleConfig, ScheduleError, ScheduleTasks, apply_tasks, plan_tasks,
    plan_tasks_in, validate_schedule,
};
use candor_os::{
    OsErrorKind, OwnTaskSpec, TaskPath, TaskSchedule, TaskStore, TimeOfDay, ToMessage, WeekdaySet,
    WideText,
};
use candor_rules::RuleSet;
use candor_testkit::fakes::FakeTaskStore;
use cleaning_support::{RuleText, rule_set};

/// The absolute program path written into every task.
fn program() -> PathBuf {
    PathBuf::from(r"D:\CandorTestRoot\bin\candor.exe")
}

/// A Safe, a Review and an Advanced rule.
fn rules() -> RuleSet {
    rule_set(&[
        RuleText::default(),
        RuleText {
            id: "test.review",
            risk: "review",
            ..RuleText::default()
        },
        RuleText {
            id: "test.advanced",
            risk: "advanced",
            ..RuleText::default()
        },
    ])
}

/// Daily at 02:30.
fn daily() -> TaskSchedule {
    TaskSchedule::Daily {
        at: TimeOfDay::new(2, 30).unwrap(),
    }
}

/// Sundays at 09:00.
fn sundays() -> TaskSchedule {
    TaskSchedule::Weekly {
        days: WeekdaySet::from_bits(1).unwrap(),
        at: TimeOfDay::new(9, 0).unwrap(),
    }
}

/// A scheduled scan of profile `daily-home` and enabled cleaning of `rule_ids`.
fn full_config(rule_ids: &[&str]) -> ScheduleConfig {
    ScheduleConfig {
        scan: Some(ScanSchedule {
            when: daily(),
            profile: "daily-home".to_owned(),
        }),
        clean: CleanSchedule {
            enabled: true,
            when: Some(sundays()),
            rules: rule_ids.iter().map(|id| (*id).to_owned()).collect(),
        },
    }
}

/// A task path from its text.
fn path(text: &str) -> TaskPath {
    TaskPath(WideText::from(text))
}

/// The own task registered at `text`.
fn registered(store: &FakeTaskStore, text: &str) -> Option<OwnTaskSpec> {
    store
        .own_tasks()
        .into_iter()
        .find(|spec| spec.path == path(text))
}

/// The argument string of a spec.
fn arguments(spec: &OwnTaskSpec) -> String {
    spec.arguments.to_string_lossy()
}

/// Plans `config` and applies it to `store`.
fn plan_and_apply(store: &FakeTaskStore, config: &ScheduleConfig) -> Result<(), ScheduleError> {
    let tasks: ScheduleTasks = plan_tasks(config, &program(), &rules())?;

    apply_tasks(store, &tasks)
}

#[test]
fn default_config_has_no_scan_and_cleaning_off() {
    let config = AppConfig::default();

    assert_eq!(config.schedule.scan, None);
    assert!(!config.schedule.clean.enabled);
    assert!(config.schedule.clean.rules.is_empty());

    let tasks: ScheduleTasks = plan_tasks(&config.schedule, &program(), &rules()).unwrap();

    assert!(tasks.register.is_empty());
    assert_eq!(
        tasks.remove,
        vec![path(SCAN_TASK_PATH), path(CLEAN_TASK_PATH)]
    );
}

#[test]
fn scheduled_scan_registers_a_report_only_task() {
    let store = FakeTaskStore::new();
    let config = ScheduleConfig {
        clean: CleanSchedule::default(),
        ..full_config(&[])
    };

    plan_and_apply(&store, &config).unwrap();

    let scan: OwnTaskSpec = registered(&store, SCAN_TASK_PATH).unwrap();

    assert_eq!(store.own_tasks().len(), 1);
    assert_eq!(scan.program, program());
    assert_eq!(scan.schedule, Some(daily()));
    assert_eq!(
        arguments(&scan),
        format!("{SCAN_TASK_ARGUMENTS} daily-home")
    );
    assert_eq!(arguments(&scan), "scan --report-only --profile daily-home");
    assert!(path(SCAN_TASK_PATH).is_own());
}

#[test]
fn enabled_cleaning_registers_a_plan_only_task_with_safe_rules() {
    let store = FakeTaskStore::new();

    plan_and_apply(&store, &full_config(&["test.temp"])).unwrap();

    let clean: OwnTaskSpec = registered(&store, CLEAN_TASK_PATH).unwrap();
    let text: String = arguments(&clean);

    assert_eq!(store.own_tasks().len(), 2);
    assert_eq!(clean.schedule, Some(sundays()));
    assert_eq!(text, format!("{CLEAN_TASK_ARGUMENTS} --rule test.temp"));
    assert!(text.contains("--plan-only"));
    assert!(!text.contains("--yes"));
    assert!(!text.contains("--permanent"));
}

#[test]
fn review_and_advanced_rules_are_refused_for_cleaning_and_nothing_changes() {
    for rule_id in ["test.review", "test.advanced"] {
        let store = FakeTaskStore::new();
        let error = plan_and_apply(&store, &full_config(&["test.temp", rule_id])).unwrap_err();

        assert!(
            matches!(&error, ScheduleError::RuleNotSafe { rule_id: refused } if refused == rule_id),
            "{error:?}"
        );
        assert_eq!(error.to_message().id(), "schedule-error-rule-not-safe");
        assert!(store.own_tasks().is_empty(), "{rule_id} registered a task");
    } // End of for rule_id.
}

#[test]
fn unknown_and_argument_unsafe_rule_ids_are_refused() {
    let unknown = validate_schedule(&full_config(&["test.missing"]), &rules()).unwrap_err();
    let unsafe_id = validate_schedule(&full_config(&["a --permanent"]), &rules()).unwrap_err();

    assert!(matches!(unknown, ScheduleError::UnknownRule { .. }));
    assert!(matches!(unsafe_id, ScheduleError::InvalidRuleId { .. }));
}

#[test]
fn enabled_cleaning_without_a_time_or_rules_is_refused() {
    let mut without_time = full_config(&["test.temp"]);
    let without_rules = full_config(&[]);

    without_time.clean.when = None;

    let store = FakeTaskStore::new();

    assert!(matches!(
        plan_and_apply(&store, &without_time),
        Err(ScheduleError::CleanWithoutSchedule)
    ));
    assert!(matches!(
        plan_and_apply(&store, &without_rules),
        Err(ScheduleError::CleanWithoutRules)
    ));
    assert!(store.own_tasks().is_empty());
}

#[test]
fn disabled_cleaning_is_not_validated_and_removes_the_clean_task() {
    let store = FakeTaskStore::new();

    plan_and_apply(&store, &full_config(&["test.temp"])).unwrap();
    assert!(registered(&store, CLEAN_TASK_PATH).is_some());

    let mut disabled = full_config(&["test.review"]);

    disabled.clean.enabled = false;
    plan_and_apply(&store, &disabled).unwrap();

    assert!(registered(&store, CLEAN_TASK_PATH).is_none());
    assert!(registered(&store, SCAN_TASK_PATH).is_some());
}

#[test]
fn removing_the_scan_deletes_its_task_and_absent_tasks_count_as_removed() {
    let store = FakeTaskStore::new();
    let none = ScheduleConfig::default();

    plan_and_apply(&store, &none).unwrap();
    plan_and_apply(&store, &full_config(&["test.temp"])).unwrap();
    plan_and_apply(&store, &none).unwrap();

    assert!(store.own_tasks().is_empty());
}

#[test]
fn invalid_profile_names_are_refused() {
    for profile in ["", "two words", "x\"y", "-flag", &"p".repeat(65)] {
        let mut config = full_config(&[]);

        config.clean = CleanSchedule::default();
        config.scan = Some(ScanSchedule {
            when: daily(),
            profile: profile.to_owned(),
        });

        let error = plan_tasks(&config, &program(), &rules()).unwrap_err();

        assert!(
            matches!(error, ScheduleError::InvalidProfile { .. }),
            "{profile}"
        );
    } // End of for profile.
}

#[test]
fn a_relative_program_is_refused() {
    let error = plan_tasks(
        &ScheduleConfig::default(),
        Path::new("candor.exe"),
        &rules(),
    );

    assert!(matches!(error, Err(ScheduleError::RelativeProgram)));
}

#[test]
fn a_refused_store_change_is_an_os_error() {
    /// A store that refuses every registration.
    struct Refusing;

    impl TaskStore for Refusing {
        fn tasks(
            &self,
            _cancel: &candor_os::CancelToken,
        ) -> Result<candor_os::TaskListing, candor_os::OsError> {
            Ok(candor_os::TaskListing {
                tasks: Vec::new(),
                unreadable_folders: Vec::new(),
            })
        }

        fn state(&self, path: &TaskPath) -> Result<candor_os::TaskState, candor_os::OsError> {
            Err(denied(path))
        }

        fn set_state(
            &self,
            path: &TaskPath,
            _state: candor_os::TaskState,
        ) -> Result<(), candor_os::OsError> {
            Err(denied(path))
        }

        fn register_own(&self, spec: &OwnTaskSpec) -> Result<(), candor_os::OsError> {
            Err(denied(&spec.path))
        }

        fn delete_own(&self, path: &TaskPath) -> Result<(), candor_os::OsError> {
            Err(denied(path))
        }
    }

    /// Access denied on `path`.
    fn denied(path: &TaskPath) -> candor_os::OsError {
        candor_os::OsError::new(
            candor_os::OsOperation::RegisterTask,
            candor_os::OsTarget::Task(path.0.to_string_lossy()),
            OsErrorKind::AccessDenied,
        )
    }

    let scan_only = ScheduleConfig {
        clean: CleanSchedule::default(),
        ..full_config(&[])
    };
    let tasks: ScheduleTasks = plan_tasks(&scan_only, &program(), &rules()).unwrap();
    let error = apply_tasks(&Refusing, &tasks).unwrap_err();

    assert!(matches!(error, ScheduleError::Os(_)));
}

#[test]
fn schedule_config_round_trips_through_config_toml() {
    let config = AppConfig {
        schedule: full_config(&["test.temp"]),
        ..AppConfig::default()
    };
    let text: String = config_to_toml(&config).unwrap();

    assert_eq!(parse_config(&text).unwrap(), config);
}

#[test]
fn bad_weekday_bits_and_times_are_invalid_config() {
    let bad_days = "schema_version = 1\n[schedule.clean]\nenabled = true\n\
                    when = { kind = 'weekly', days = 0, at = [1, 0] }\n";
    let bad_time = "schema_version = 1\n[schedule.scan]\nprofile = 'p'\n\
                    when = { kind = 'daily', at = [24, 0] }\n";

    assert!(parse_config(bad_days).is_err());
    assert!(parse_config(bad_time).is_err());
}

#[test]
fn every_registered_task_names_the_data_folder_the_settings_came_from() {
    let config: ScheduleConfig = full_config(&["test.temp"]);
    let data_dir = Path::new(r"D:\CandorTestRoot\data folder");
    let tasks: ScheduleTasks = plan_tasks_in(&config, &program(), data_dir, &rules()).unwrap();

    assert_eq!(tasks.register.len(), 2);
    for spec in &tasks.register {
        assert!(
            arguments(spec).ends_with(r#" --data-dir "D:\CandorTestRoot\data folder""#),
            "{}",
            arguments(spec)
        );
    }
}

#[test]
fn a_drive_root_data_folder_keeps_its_backslash_before_the_quote() {
    let config: ScheduleConfig = full_config(&["test.temp"]);
    let tasks: ScheduleTasks =
        plan_tasks_in(&config, &program(), Path::new(r"D:\"), &rules()).unwrap();

    for spec in &tasks.register {
        assert!(
            arguments(spec).ends_with(r#" --data-dir "D:\\""#),
            "{}",
            arguments(spec)
        );
    }
}

#[test]
fn a_relative_or_quoted_data_folder_is_refused_and_plain_plan_tasks_adds_nothing() {
    let config: ScheduleConfig = full_config(&["test.temp"]);

    for bad in [r"data", r#"D:\a"b"#, "D:\\a\nb"] {
        let error = plan_tasks_in(&config, &program(), Path::new(bad), &rules()).unwrap_err();

        assert!(matches!(error, ScheduleError::InvalidDataDir), "{bad}");
    }

    let plain: ScheduleTasks = plan_tasks(&config, &program(), &rules()).unwrap();

    for spec in &plain.register {
        assert!(!arguments(spec).contains("--data-dir"));
    }
}
