# History, audit log and report text. Ids start with "records-".

records-audit-error-io = The audit log { $path } could not be read or written, so Candor stopped before changing anything else.
records-audit-error-encode = An audit record could not be written, so Candor stopped before changing anything else.
records-audit-error-chain-broken = The audit log { $path } was changed after it was written (first bad record: { $seq }).
records-audit-verify-ok = The audit log is intact ({ $records } records checked).
records-audit-verify-broken = The audit log was changed after it was written: { $problems } problems in { $records } records.
records-audit-problem-unparsable = { $path }, line { $line }: the record cannot be read (it was edited or damaged).
records-audit-problem-sequence = { $path }, line { $line }: record { $found } is where record { $expected } should be (a record was deleted, inserted or moved).
records-audit-problem-hash = { $path }, line { $line }: record { $seq } does not match the record before it (that record was edited).
records-audit-problem-torn = { $path }, line { $line }: the last record was cut off while it was being written.
records-audit-problem-head = { $path }: the newest record is not the one history and reports remember (the end of the log was edited or removed).
records-history-error-sqlite = The history database could not be read or written.
records-history-error-newer-schema = The history database comes from a newer Candor (version { $found }; this one reads up to { $supported }).
records-history-error-corrupt = History entry { $id } cannot be read.
records-history-error-no-measurement = A cleanup cannot be recorded without the free space measured before and after it.
records-history-error-missing-after = A cleanup cannot be recorded: the free space of { $volume } was not measured after it.
records-history-error-backup = The history database was not upgraded because its backup copy { $path } could not be written.
records-history-error-encode = A history entry could not be saved: the value of { $field } cannot be stored.
records-logging-error-create-dir = The log folder { $path } could not be created.
records-logging-error-appender = The log file in { $path } could not be opened.
records-logging-error-already-initialized = Logging was already started.
records-report-error-text = The report text { $id } is missing.
records-report-error-encode = The report could not be written out.
records-report-html-title = Candor report
