# Text of scheduled scans and scheduled cleaning. Ids start with "schedule-".

schedule-error-invalid-profile = The scan profile name { $name } is not allowed: use 1 to 64 letters, digits, hyphens or underscores, not starting with a hyphen.
schedule-error-relative-program = The scheduled program must be named by its full path.
schedule-error-invalid-data-dir = The data folder cannot be named in a scheduled task: it must be a full path without quotes or control characters. Nothing was scheduled.
schedule-error-clean-without-rules = Scheduled cleaning needs at least one Safe rule.
schedule-error-clean-without-schedule = Scheduled cleaning is enabled but has no time set.
schedule-error-unknown-rule = The rule { $rule } does not exist.
schedule-error-rule-not-safe = The rule { $rule } is not a Safe rule, so it cannot run on a schedule.
schedule-error-invalid-rule-id = The rule id { $rule } cannot be used in a scheduled task: use letters, digits, dots, hyphens or underscores, not starting with a hyphen.
schedule-error-config-invalid = The settings file config.toml in the data folder is not valid (a TOML syntax error, an unknown key or a value of the wrong type); Candor left it unchanged. Fix or delete the file, then run the command again.
schedule-error-config-too-new = The settings file was written by a newer Candor (version { $version }); Candor left it unchanged.
schedule-error-config-too-old = The settings file uses version { $version }, which this Candor cannot convert; Candor left it unchanged.
schedule-error-config-too-large = The settings file config.toml is too large ({ $bytes } bytes); Candor left it unchanged.
schedule-error-config-encode = The settings could not be saved.
schedule-error-config-read = The settings file { $path } could not be read.
schedule-error-config-write = The settings file { $path } could not be written; the previous file was kept.
schedule-error-config-backup = The backup copy { $path } of the older settings file could not be written, so the file was not converted.
