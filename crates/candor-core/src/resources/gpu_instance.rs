//! A pure, bounds-checked parser of PDH GPU counter instance names, such as
//! `pid_1234_luid_0x00000000_0x0000D1A5_phys_0_eng_3_engtype_3D`. The format is undocumented,
//! so unknown shapes are rejected, never guessed.
//!
//! "GPU Engine" rows name one engine of one adapter used by one process; "GPU Process Memory"
//! rows stop after `phys_N`. [`summarize`] turns the raw rows into one value per process: the
//! busiest engine (the number Task Manager shows) and the dedicated and shared memory.

use std::collections::{BTreeMap, HashMap};

use candor_os::{GpuEngineReading, GpuMemoryReading, GpuReadings};

/// The longest instance name accepted, in bytes; longer names are rejected before parsing.
pub const MAX_INSTANCE_NAME_LEN: usize = 256;

/// The longest engine type accepted, in bytes.
pub const MAX_ENGINE_TYPE_LEN: usize = 64;

/// The most decimal digits a `u32` field may have.
const MAX_DECIMAL_DIGITS: usize = 10;

/// The most hexadecimal digits a `u32` field may have.
const MAX_HEX_DIGITS: usize = 8;

/// Why an instance name was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GpuInstanceError {
    /// The name is longer than [`MAX_INSTANCE_NAME_LEN`].
    #[error("gpu instance name is {len} bytes, longer than the {max} accepted")]
    TooLong {
        /// The name's length in bytes.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// A field is missing or not in the expected form.
    #[error("gpu instance name has a malformed {field} field at byte {offset}")]
    Malformed {
        /// The field that failed, such as `pid` or `luid`.
        field: &'static str,
        /// The byte offset where parsing stopped.
        offset: usize,
    },
    /// Text follows the last expected field.
    #[error("gpu instance name has unexpected text at byte {offset}")]
    TrailingText {
        /// The byte offset of the unexpected text.
        offset: usize,
    },
} // End of enum GpuInstanceError.

/// A locally unique adapter id, as its high and low parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Luid {
    /// The high 32 bits.
    pub high: u32,
    /// The low 32 bits.
    pub low: u32,
} // End of struct Luid.

/// The adapter part every GPU instance name starts with: `pid_N_luid_0xH_0xL_phys_P`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GpuAdapterInstance {
    /// The process id.
    pub pid: u32,
    /// The adapter id.
    pub luid: Luid,
    /// The physical adapter index.
    pub phys: u32,
} // End of struct GpuAdapterInstance.

/// A parsed "GPU Engine" instance name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GpuEngineInstance<'a> {
    /// The process, adapter and physical adapter.
    pub adapter: GpuAdapterInstance,
    /// The engine index on the adapter.
    pub engine: u32,
    /// The engine type, such as `3D`, `Copy` or `VideoDecode`.
    pub engine_type: &'a str,
} // End of struct GpuEngineInstance.

/// The GPU numbers of one process.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ProcessGpu {
    /// Utilization of the process's busiest engine, in percent (Task Manager's GPU column).
    pub busiest_engine_percent: f64,
    /// The type of that engine, when the process has engine rows.
    pub busiest_engine_type: Option<String>,
    /// Dedicated GPU memory over all adapters, in bytes.
    pub dedicated_bytes: u64,
    /// Shared GPU memory over all adapters, in bytes.
    pub shared_bytes: u64,
} // End of struct ProcessGpu.

/// GPU numbers per process id, plus the rows that could not be used.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GpuSummary {
    /// One entry per process id that has at least one usable row.
    pub per_process: BTreeMap<u32, ProcessGpu>,
    /// Rows whose instance name was rejected or whose value was not a finite, non-negative
    /// number; they are counted, never guessed.
    pub unparsed_rows: usize,
} // End of struct GpuSummary.

/// One engine of one adapter of one process: the key engine rows are summed by.
type EngineKey = (GpuAdapterInstance, u32);

/// Parses a "GPU Engine" instance name.
///
/// # Errors
///
/// [`GpuInstanceError`] when the name is too long, a field is missing or malformed, the engine
/// type is empty, too long or has unexpected characters, or text follows it.
pub fn parse_engine_instance(name: &str) -> Result<GpuEngineInstance<'_>, GpuInstanceError> {
    check_length(name)?;

    let mut cursor = Cursor::new(name);
    let adapter: GpuAdapterInstance = parse_adapter(&mut cursor)?;

    cursor.literal("_eng_", "eng")?;
    let engine: u32 = cursor.decimal_u32("eng")?;
    cursor.literal("_engtype_", "engtype")?;
    let engine_type: &str = cursor.engine_type()?;

    Ok(GpuEngineInstance {
        adapter,
        engine,
        engine_type,
    })
} // End of fn parse_engine_instance.

/// Parses a "GPU Process Memory" instance name (`pid_N_luid_0xH_0xL_phys_P`).
///
/// # Errors
///
/// [`GpuInstanceError`] when the name is too long, a field is missing or malformed, or text
/// follows the physical adapter index.
pub fn parse_memory_instance(name: &str) -> Result<GpuAdapterInstance, GpuInstanceError> {
    check_length(name)?;

    let mut cursor = Cursor::new(name);
    let adapter: GpuAdapterInstance = parse_adapter(&mut cursor)?;

    cursor.finish()?;
    Ok(adapter)
} // End of fn parse_memory_instance.

/// Turns raw GPU counter rows into one value per process.
///
/// Engine rows are summed per engine, then each process keeps its busiest engine, as Task
/// Manager does. Memory rows are summed over adapters. Rejected rows are counted in
/// [`GpuSummary::unparsed_rows`].
#[must_use]
pub fn summarize(readings: &GpuReadings) -> GpuSummary {
    let mut summary = GpuSummary::default();
    let engine_totals: HashMap<EngineKey, (f64, &str)> =
        sum_engine_rows(&readings.engines, &mut summary.unparsed_rows);

    keep_busiest_engines(&engine_totals, &mut summary.per_process);
    add_memory_rows(&readings.memory, &mut summary);
    summary
} // End of fn summarize.

/// Refuses names longer than [`MAX_INSTANCE_NAME_LEN`].
fn check_length(name: &str) -> Result<(), GpuInstanceError> {
    let len: usize = name.len();
    let is_too_long = len > MAX_INSTANCE_NAME_LEN;

    if is_too_long {
        return Err(GpuInstanceError::TooLong {
            len,
            max: MAX_INSTANCE_NAME_LEN,
        });
    } // End of if is_too_long.

    Ok(())
} // End of fn check_length.

/// Parses `pid_N_luid_0xH_0xL_phys_P`.
fn parse_adapter(cursor: &mut Cursor<'_>) -> Result<GpuAdapterInstance, GpuInstanceError> {
    cursor.literal("pid_", "pid")?;
    let pid: u32 = cursor.decimal_u32("pid")?;
    cursor.literal("_luid_", "luid")?;
    let high: u32 = cursor.hex_u32("luid")?;
    cursor.literal("_", "luid")?;
    let low: u32 = cursor.hex_u32("luid")?;
    cursor.literal("_phys_", "phys")?;
    let phys: u32 = cursor.decimal_u32("phys")?;
    let luid = Luid { high, low };

    Ok(GpuAdapterInstance { pid, luid, phys })
} // End of fn parse_adapter.

/// Sums utilization per engine; rejected rows are counted in `unparsed`.
fn sum_engine_rows<'a>(
    rows: &'a [GpuEngineReading],
    unparsed: &mut usize,
) -> HashMap<EngineKey, (f64, &'a str)> {
    let mut totals: HashMap<EngineKey, (f64, &'a str)> = HashMap::with_capacity(rows.len());

    for row in rows {
        let parsed = parse_engine_instance(&row.instance_name);
        let is_usable_value = is_usable_percent(row.utilization_percent);

        match parsed {
            Ok(instance) if is_usable_value => {
                let key: EngineKey = (instance.adapter, instance.engine);
                let entry = totals.entry(key).or_insert((0.0, instance.engine_type));

                entry.0 += row.utilization_percent;
            }
            Ok(_) | Err(_) => {
                *unparsed = unparsed.saturating_add(1);
            }
        } // End of match parsed.
    } // End of for row.

    totals
} // End of fn sum_engine_rows.

/// True for a finite, non-negative utilization.
fn is_usable_percent(value: f64) -> bool {
    value.is_finite() && value >= 0.0
} // End of fn is_usable_percent.

/// Keeps, per process, the engine with the highest summed utilization.
fn keep_busiest_engines(
    engine_totals: &HashMap<EngineKey, (f64, &str)>,
    per_process: &mut BTreeMap<u32, ProcessGpu>,
) {
    for ((adapter, _engine), (percent, engine_type)) in engine_totals {
        let entry: &mut ProcessGpu = per_process.entry(adapter.pid).or_default();
        let is_busier =
            entry.busiest_engine_type.is_none() || *percent > entry.busiest_engine_percent;

        if is_busier {
            entry.busiest_engine_percent = *percent;
            entry.busiest_engine_type = Some((*engine_type).to_owned());
        } // End of if is_busier.
    } // End of for engine_totals.
} // End of fn keep_busiest_engines.

/// Adds the memory rows to each process; rejected rows are counted.
fn add_memory_rows(rows: &[GpuMemoryReading], summary: &mut GpuSummary) {
    for row in rows {
        match parse_memory_instance(&row.instance_name) {
            Ok(adapter) => {
                let entry: &mut ProcessGpu = summary.per_process.entry(adapter.pid).or_default();

                entry.dedicated_bytes = entry.dedicated_bytes.saturating_add(row.dedicated_bytes);
                entry.shared_bytes = entry.shared_bytes.saturating_add(row.shared_bytes);
            }
            Err(_) => {
                summary.unparsed_rows = summary.unparsed_rows.saturating_add(1);
            }
        } // End of match parse_memory_instance.
    } // End of for row.
} // End of fn add_memory_rows.

/// A forward-only reader over an instance name that never indexes out of bounds.
struct Cursor<'a> {
    /// The whole name, to compute offsets.
    whole: &'a str,
    /// The part not read yet.
    rest: &'a str,
} // End of struct Cursor.

impl<'a> Cursor<'a> {
    /// Starts at the beginning of `name`.
    fn new(name: &'a str) -> Self {
        Self {
            whole: name,
            rest: name,
        }
    } // End of fn new.

    /// The byte offset of the next unread character.
    fn offset(&self) -> usize {
        self.whole.len().saturating_sub(self.rest.len())
    } // End of fn offset.

    /// The error for `field` at the current offset.
    fn malformed(&self, field: &'static str) -> GpuInstanceError {
        let offset: usize = self.offset();

        GpuInstanceError::Malformed { field, offset }
    } // End of fn malformed.

    /// Consumes `text`, or fails naming `field`.
    fn literal(&mut self, text: &str, field: &'static str) -> Result<(), GpuInstanceError> {
        let Some(rest) = self.rest.strip_prefix(text) else {
            return Err(self.malformed(field));
        }; // End of let-else rest.

        self.rest = rest;
        Ok(())
    } // End of fn literal.

    /// Consumes the longest run of characters matching `accept`.
    fn take_while(&mut self, accept: impl Fn(char) -> bool) -> &'a str {
        let end: usize = self
            .rest
            .find(|character: char| !accept(character))
            .unwrap_or(self.rest.len());
        let (taken, rest) = self.rest.split_at_checked(end).unwrap_or((self.rest, ""));

        self.rest = rest;
        taken
    } // End of fn take_while.

    /// Consumes 1 to 10 decimal digits that fit a `u32`.
    fn decimal_u32(&mut self, field: &'static str) -> Result<u32, GpuInstanceError> {
        let error: GpuInstanceError = self.malformed(field);
        let digits: &str = self.take_while(|character| character.is_ascii_digit());
        let has_valid_length = !digits.is_empty() && digits.len() <= MAX_DECIMAL_DIGITS;

        if !has_valid_length {
            return Err(error);
        } // End of if has_valid_length.

        digits.parse::<u32>().map_err(|_overflow| error)
    } // End of fn decimal_u32.

    /// Consumes `0x` plus 1 to 8 hexadecimal digits.
    fn hex_u32(&mut self, field: &'static str) -> Result<u32, GpuInstanceError> {
        let error: GpuInstanceError = self.malformed(field);

        self.literal("0x", field)?;
        let digits: &str = self.take_while(|character| character.is_ascii_hexdigit());
        let has_valid_length = !digits.is_empty() && digits.len() <= MAX_HEX_DIGITS;

        if !has_valid_length {
            return Err(error);
        } // End of if has_valid_length.

        u32::from_str_radix(digits, 16).map_err(|_overflow| error)
    } // End of fn hex_u32.

    /// Consumes the rest as an engine type: 1 to 64 letters, digits, spaces, `_` or `-`.
    fn engine_type(&mut self) -> Result<&'a str, GpuInstanceError> {
        let error: GpuInstanceError = self.malformed("engtype");
        let text: &'a str = self.take_while(is_engine_type_char);
        let has_valid_length = !text.is_empty() && text.len() <= MAX_ENGINE_TYPE_LEN;

        if !has_valid_length {
            return Err(error);
        } // End of if has_valid_length.

        self.finish()?;
        Ok(text)
    } // End of fn engine_type.

    /// Fails when unread text remains.
    fn finish(&self) -> Result<(), GpuInstanceError> {
        let has_trailing_text = !self.rest.is_empty();

        if has_trailing_text {
            let offset: usize = self.offset();

            return Err(GpuInstanceError::TrailingText { offset });
        } // End of if has_trailing_text.

        Ok(())
    } // End of fn finish.
} // End of impl Cursor.

/// True for characters seen in engine types such as `Video Codec` or `Compute_0`.
fn is_engine_type_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, ' ' | '_' | '-')
} // End of fn is_engine_type_char.

#[cfg(test)]
mod tests {
    use super::*;

    const ENGINE: &str = "pid_1234_luid_0x00000000_0x0000D1A5_phys_0_eng_3_engtype_3D";

    fn engine_row(name: &str, percent: f64) -> GpuEngineReading {
        GpuEngineReading {
            instance_name: name.to_owned(),
            utilization_percent: percent,
        }
    }

    #[test]
    fn parses_a_real_engine_name() {
        let parsed = parse_engine_instance(ENGINE).unwrap();

        assert_eq!(parsed.adapter.pid, 1234);
        assert_eq!(
            parsed.adapter.luid,
            Luid {
                high: 0,
                low: 0xD1A5
            }
        );
        assert_eq!(parsed.adapter.phys, 0);
        assert_eq!(parsed.engine, 3);
        assert_eq!(parsed.engine_type, "3D");
    }

    #[test]
    fn parses_engine_types_with_spaces_and_underscores() {
        let spaced = "pid_8_luid_0x0_0x1_phys_0_eng_9_engtype_Video Codec";
        let underscored = "pid_8_luid_0x0_0x1_phys_0_eng_10_engtype_Compute_0";

        assert_eq!(
            parse_engine_instance(spaced).unwrap().engine_type,
            "Video Codec"
        );
        assert_eq!(
            parse_engine_instance(underscored).unwrap().engine_type,
            "Compute_0"
        );
    }

    #[test]
    fn parses_a_memory_name_and_rejects_trailing_text() {
        let adapter = parse_memory_instance("pid_42_luid_0x00000001_0xFFFFFFFF_phys_1").unwrap();

        assert_eq!(adapter.pid, 42);
        assert_eq!(
            adapter.luid,
            Luid {
                high: 1,
                low: u32::MAX
            }
        );
        assert!(matches!(
            parse_memory_instance("pid_42_luid_0x1_0x2_phys_1_x"),
            Err(GpuInstanceError::TrailingText { offset: 26 })
        ));
    }

    #[test]
    fn rejects_malformed_names() {
        let cases = [
            "",
            "pid_",
            "pid_x_luid_0x0_0x0_phys_0_eng_0_engtype_3D",
            "pid_99999999999_luid_0x0_0x0_phys_0_eng_0_engtype_3D",
            "pid_4294967296_luid_0x0_0x0_phys_0_eng_0_engtype_3D",
            "pid_+1_luid_0x0_0x0_phys_0_eng_0_engtype_3D",
            "pid_1_luid_0x123456789_0x0_phys_0_eng_0_engtype_3D",
            "pid_1_luid_00_0x0_phys_0_eng_0_engtype_3D",
            "pid_1_luid_0x0_0x0_phys_0_eng_0_engtype_",
            "pid_1_luid_0x0_0x0_phys_0_eng_0_engtype_3D!",
            "pid_1_luid_0x0_0x0_phys_0_eng_0_engtype_\u{e9}",
        ];

        for case in cases {
            assert!(parse_engine_instance(case).is_err(), "accepted {case:?}");
        }
    }

    #[test]
    fn rejects_names_over_the_length_limit() {
        let long = format!("{ENGINE}{}", "x".repeat(MAX_INSTANCE_NAME_LEN));

        assert!(matches!(
            parse_engine_instance(&long),
            Err(GpuInstanceError::TooLong { .. })
        ));
    }

    #[test]
    fn summary_sums_per_engine_and_keeps_the_busiest() {
        let readings = GpuReadings {
            engines: vec![
                engine_row("pid_7_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 10.0),
                engine_row("pid_7_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 15.0),
                engine_row("pid_7_luid_0x0_0x1_phys_0_eng_1_engtype_Copy", 20.0),
                engine_row("garbage", 50.0),
                engine_row("pid_8_luid_0x0_0x1_phys_0_eng_0_engtype_3D", f64::NAN),
            ],
            memory: vec![
                GpuMemoryReading {
                    instance_name: "pid_7_luid_0x0_0x1_phys_0".to_owned(),
                    dedicated_bytes: 100,
                    shared_bytes: 5,
                },
                GpuMemoryReading {
                    instance_name: "pid_7_luid_0x0_0x2_phys_0".to_owned(),
                    dedicated_bytes: 50,
                    shared_bytes: 5,
                },
            ],
        };

        let summary = summarize(&readings);
        let process = &summary.per_process[&7];

        assert_eq!(summary.unparsed_rows, 2);
        assert!((process.busiest_engine_percent - 25.0).abs() < 1e-9);
        assert_eq!(process.busiest_engine_type.as_deref(), Some("3D"));
        assert_eq!(process.dedicated_bytes, 150);
        assert_eq!(process.shared_bytes, 10);
        assert!(!summary.per_process.contains_key(&8));
    }
} // End of mod tests.
