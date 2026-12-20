//! A small safe wrapper over PDH queries with English counter paths (counter names are
//! localized, so paths go through the English-name API).
//!
//! One [`PdhQuery`] owns its counters; callers refer to a counter by the [`CounterId`] that
//! [`PdhQuery::add_english_counter`] returned, so a counter handle can never outlive its query.
//! Rate counters (such as `GPU Engine(*)\Utilization Percentage`) need two collections before
//! they return values; raw counters (bytes) need one.

use std::mem::size_of;

use candor_os::{OsError, OsErrorKind, OsOperation, OsTarget};
use windows::Win32::System::Performance::{
    PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_NO_COUNTER, PDH_CSTATUS_NO_OBJECT, PDH_CSTATUS_VALID_DATA,
    PDH_FMT, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_FMT_LARGE, PDH_HCOUNTER, PDH_HQUERY,
    PDH_INVALID_DATA, PDH_MORE_DATA, PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData,
    PdhGetFormattedCounterArrayW, PdhOpenQueryW,
};
use windows::core::PCWSTR;

use crate::wide::to_wide_nul;

/// `PDH_FMT_NOCAP100` (pdh.h): do not cap percentages at 100 (busy multi-engine adapters).
const PDH_FMT_NOCAP100: u32 = 0x0000_8000;

/// `PDH_CSTATUS_NO_INSTANCE` (pdhmsg.h): the requested instance does not exist.
const PDH_CSTATUS_NO_INSTANCE: u32 = 0x8000_07D1;

/// `PDH_INVALID_HANDLE` (pdhmsg.h): the counter id does not belong to this query.
const PDH_INVALID_HANDLE: u32 = 0xC000_0BBC;

/// How often an array read is retried when instances appear between the size and data calls.
const MAX_ARRAY_ATTEMPTS: usize = 3;

/// The success status every PDH function returns.
const PDH_SUCCESS: u32 = 0;

/// A failed PDH call, with the PDH status code (a `PDH_*` value from pdhmsg.h).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("pdh call failed with status {status:#010x}")]
pub struct PdhError {
    status: u32,
} // End of struct PdhError.

impl PdhError {
    /// Wraps a PDH status code.
    #[must_use]
    pub fn new(status: u32) -> Self {
        Self { status }
    } // End of fn new.

    /// The PDH status code.
    #[must_use]
    pub fn status(self) -> u32 {
        self.status
    } // End of fn status.

    /// True when the counter object, counter or instance does not exist on this machine.
    #[must_use]
    pub fn is_missing_counter(self) -> bool {
        matches!(
            self.status,
            PDH_CSTATUS_NO_OBJECT | PDH_CSTATUS_NO_COUNTER | PDH_CSTATUS_NO_INSTANCE
        )
    } // End of fn is_missing_counter.

    /// True when the buffer was too small because the data grew between two calls.
    #[must_use]
    pub fn is_more_data(self) -> bool {
        self.status == PDH_MORE_DATA
    } // End of fn is_more_data.

    /// Converts to the portable error: a missing counter is `Unsupported`, anything else
    /// `Other`; the PDH status is kept as the raw code.
    #[must_use]
    pub fn to_os_error(self, operation: OsOperation) -> OsError {
        let kind: OsErrorKind = if self.is_missing_counter() {
            OsErrorKind::Unsupported
        } else {
            OsErrorKind::Other
        }; // End of if is_missing_counter.
        let code: i32 = i32::from_ne_bytes(self.status.to_ne_bytes());

        OsError::new(operation, OsTarget::System, kind).with_code(code)
    } // End of fn to_os_error.
} // End of impl PdhError.

/// Identifies one counter inside the [`PdhQuery`] that created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CounterId(usize);

/// One counter instance and its formatted value.
#[derive(Debug, Clone, PartialEq)]
pub struct CounterValue<T> {
    /// The instance name (empty for counters without instances).
    pub instance: String,
    /// The formatted value.
    pub value: T,
} // End of struct CounterValue.

/// The format a counter array is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueFormat {
    /// `PDH_FMT_DOUBLE`, uncapped.
    Double,
    /// `PDH_FMT_LARGE` (64-bit integer).
    Large,
} // End of enum ValueFormat.

/// One formatted value as read from the union PDH returns.
#[derive(Debug, Clone, Copy, PartialEq)]
enum FormattedValue {
    /// A floating-point value.
    Double(f64),
    /// A 64-bit integer value.
    Large(i64),
} // End of enum FormattedValue.

/// The buffer size and item count PDH asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ArraySize {
    bytes: u32,
    count: u32,
} // End of struct ArraySize.

/// An open PDH query and the counters added to it; closed (with its counters) in `Drop`.
#[derive(Debug)]
pub struct PdhQuery {
    query: PDH_HQUERY,
    counters: Vec<PDH_HCOUNTER>,
} // End of struct PdhQuery.

// SAFETY: a PDH query handle is a process-wide handle, not tied to the creating thread; PDH
// serialises access to a query internally, and `&mut self` on `collect` keeps Rust callers from
// collecting concurrently through this wrapper.
unsafe impl Send for PdhQuery {}

impl PdhQuery {
    /// Opens a real-time query (no log file).
    ///
    /// # Errors
    ///
    /// [`PdhError`] with the status `PdhOpenQueryW` returned.
    pub fn open() -> Result<Self, PdhError> {
        let mut query = PDH_HQUERY::default();
        // SAFETY: a null data source selects real-time data; `query` is a valid out pointer.
        let status: u32 = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &raw mut query) };

        check_status(status)?;
        Ok(Self {
            query,
            counters: Vec::new(),
        })
    } // End of fn open.

    /// Adds a counter by its English path, such as `\Memory\Modified Page List Bytes` or
    /// `\GPU Engine(*)\Utilization Percentage` (wildcard instances are expanded at each read).
    ///
    /// # Errors
    ///
    /// [`PdhError`]; [`PdhError::is_missing_counter`] says the object or counter does not exist.
    pub fn add_english_counter(&mut self, path: &str) -> Result<CounterId, PdhError> {
        let wide: Vec<u16> = to_wide_nul(std::ffi::OsStr::new(path));
        let mut counter = PDH_HCOUNTER::default();
        // SAFETY: `self.query` is open, `wide` is nul-terminated and outlives the call, and
        // `counter` is a valid out pointer.
        let status: u32 = unsafe {
            PdhAddEnglishCounterW(self.query, PCWSTR(wide.as_ptr()), 0, &raw mut counter)
        };

        check_status(status)?;

        let id = CounterId(self.counters.len());

        self.counters.push(counter);
        Ok(id)
    } // End of fn add_english_counter.

    /// Collects one sample of every counter in the query.
    ///
    /// # Errors
    ///
    /// [`PdhError`] with the status `PdhCollectQueryData` returned (`PDH_NO_DATA` when the
    /// query has no counters).
    pub fn collect(&mut self) -> Result<(), PdhError> {
        // SAFETY: `self.query` is an open query owned by this value.
        let status: u32 = unsafe { PdhCollectQueryData(self.query) };

        check_status(status)
    } // End of fn collect.

    /// Reads every instance of a counter as floating-point values (percentages, rates).
    /// Instances whose value is not valid yet (a rate counter's first sample) are skipped.
    ///
    /// # Errors
    ///
    /// [`PdhError`] when the array cannot be read.
    pub fn read_doubles(&self, id: CounterId) -> Result<Vec<CounterValue<f64>>, PdhError> {
        let items: Vec<CounterValue<FormattedValue>> = self.read_items(id, ValueFormat::Double)?;
        let values: Vec<CounterValue<f64>> = items
            .into_iter()
            .filter_map(|item| match item.value {
                FormattedValue::Double(value) => Some(CounterValue {
                    instance: item.instance,
                    value,
                }),
                FormattedValue::Large(_) => None,
            })
            .collect();

        Ok(values)
    } // End of fn read_doubles.

    /// Reads every instance of a counter as 64-bit integers (byte counts, ids).
    /// Instances whose value is not valid are skipped.
    ///
    /// # Errors
    ///
    /// [`PdhError`] when the array cannot be read.
    pub fn read_integers(&self, id: CounterId) -> Result<Vec<CounterValue<i64>>, PdhError> {
        let items: Vec<CounterValue<FormattedValue>> = self.read_items(id, ValueFormat::Large)?;
        let values: Vec<CounterValue<i64>> = items
            .into_iter()
            .filter_map(|item| match item.value {
                FormattedValue::Large(value) => Some(CounterValue {
                    instance: item.instance,
                    value,
                }),
                FormattedValue::Double(_) => None,
            })
            .collect();

        Ok(values)
    } // End of fn read_integers.

    /// Reads a counter array, retrying when instances appear between the size and data calls.
    fn read_items(
        &self,
        id: CounterId,
        format: ValueFormat,
    ) -> Result<Vec<CounterValue<FormattedValue>>, PdhError> {
        let counter: PDH_HCOUNTER = self.counter(id)?;
        let mut last_error = PdhError::new(PDH_MORE_DATA);

        for _attempt in 0..MAX_ARRAY_ATTEMPTS {
            let size: ArraySize = array_size(counter, format)?;

            match fill_array(counter, format, size) {
                Ok(items) => return Ok(items),
                Err(error) if error.is_more_data() => last_error = error,
                Err(error) => return Err(error),
            } // End of match fill_array.
        } // End of for _attempt.

        Err(last_error)
    } // End of fn read_items.

    /// The counter handle behind `id`.
    fn counter(&self, id: CounterId) -> Result<PDH_HCOUNTER, PdhError> {
        self.counters
            .get(id.0)
            .copied()
            .ok_or(PdhError::new(PDH_INVALID_HANDLE))
    } // End of fn counter.
} // End of impl PdhQuery.

impl Drop for PdhQuery {
    fn drop(&mut self) {
        // SAFETY: `self.query` was opened by `PdhOpenQueryW` and is closed exactly once here;
        // closing a query also removes its counters.
        // A failed close cannot be acted on in Drop, so the status is ignored on purpose.
        let _status: u32 = unsafe { PdhCloseQuery(self.query) };
    } // End of fn drop.
} // End of impl Drop for PdhQuery.

/// Turns a PDH status into a result.
fn check_status(status: u32) -> Result<(), PdhError> {
    let is_success = status == PDH_SUCCESS;

    if is_success {
        Ok(())
    } else {
        Err(PdhError::new(status))
    } // End of if is_success.
} // End of fn check_status.

/// The raw PDH format flags for a [`ValueFormat`].
fn raw_format(format: ValueFormat) -> PDH_FMT {
    match format {
        ValueFormat::Double => PDH_FMT(PDH_FMT_DOUBLE.0 | PDH_FMT_NOCAP100),
        ValueFormat::Large => PDH_FMT_LARGE,
    } // End of match format.
} // End of fn raw_format.

/// Asks PDH how large the counter array is (zero items is a valid answer).
fn array_size(counter: PDH_HCOUNTER, format: ValueFormat) -> Result<ArraySize, PdhError> {
    let mut bytes: u32 = 0;
    let mut count: u32 = 0;
    // SAFETY: `counter` belongs to an open query; a null item buffer with a zero size asks
    // only for the sizes, written to the two valid out pointers.
    let status: u32 = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            raw_format(format),
            &raw mut bytes,
            &raw mut count,
            None,
        )
    };
    let has_sizes = status == PDH_MORE_DATA || status == PDH_SUCCESS;

    if has_sizes {
        Ok(ArraySize { bytes, count })
    } else {
        Err(PdhError::new(status))
    } // End of if has_sizes.
} // End of fn array_size.

/// Reads the counter array into an 8-byte-aligned buffer and copies the valid items out.
fn fill_array(
    counter: PDH_HCOUNTER,
    format: ValueFormat,
    size: ArraySize,
) -> Result<Vec<CounterValue<FormattedValue>>, PdhError> {
    let is_empty = size.bytes == 0 || size.count == 0;

    if is_empty {
        return Ok(Vec::new());
    } // End of if is_empty.

    let byte_len: usize = usize::try_from(size.bytes).map_err(|_| PdhError::new(PDH_MORE_DATA))?;
    let word_len: usize = byte_len.div_ceil(size_of::<u64>());
    let mut buffer: Vec<u64> = vec![0; word_len];
    let items_ptr: *mut PDH_FMT_COUNTERVALUE_ITEM_W =
        buffer.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    let mut bytes: u32 = size.bytes;
    let mut count: u32 = size.count;
    // SAFETY: `items_ptr` points to `word_len * 8 >= bytes` writable, 8-byte-aligned bytes
    // (the item type's alignment), and `bytes` tells PDH that size.
    let status: u32 = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            raw_format(format),
            &raw mut bytes,
            &raw mut count,
            Some(items_ptr),
        )
    };

    check_status(status)?;
    copy_items(&buffer, count, format)
} // End of fn fill_array.

/// Copies the `count` items PDH wrote at the start of `buffer` into owned values.
fn copy_items(
    buffer: &[u64],
    count: u32,
    format: ValueFormat,
) -> Result<Vec<CounterValue<FormattedValue>>, PdhError> {
    let item_count: usize = usize::try_from(count).map_err(|_| PdhError::new(PDH_INVALID_DATA))?;
    let needed_bytes: Option<usize> =
        item_count.checked_mul(size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>());
    let buffer_bytes: usize = buffer.len().saturating_mul(size_of::<u64>());
    let fits = needed_bytes.is_some_and(|needed| needed <= buffer_bytes);

    if !fits {
        return Err(PdhError::new(PDH_INVALID_DATA));
    } // End of if fits.

    // SAFETY: the buffer is 8-byte aligned, holds at least `item_count` items (checked above),
    // and PDH initialised exactly those items at its start.
    let items: &[PDH_FMT_COUNTERVALUE_ITEM_W] = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>(),
            item_count,
        )
    };
    let values: Vec<CounterValue<FormattedValue>> = items
        .iter()
        .filter(|item| is_valid_status(item.FmtValue.CStatus))
        .map(|item| copy_item(item, format))
        .collect();

    Ok(values)
} // End of fn copy_items.

/// True when PDH marked the item's value as usable.
fn is_valid_status(status: u32) -> bool {
    status == PDH_CSTATUS_VALID_DATA || status == PDH_CSTATUS_NEW_DATA
} // End of fn is_valid_status.

/// Copies one item's instance name and the union member selected by `format`.
fn copy_item(
    item: &PDH_FMT_COUNTERVALUE_ITEM_W,
    format: ValueFormat,
) -> CounterValue<FormattedValue> {
    let is_unnamed = item.szName.is_null();
    let instance: String = if is_unnamed {
        String::new()
    } else {
        // SAFETY: PDH points `szName` at a nul-terminated string inside the same buffer, which
        // the caller keeps alive while this item is borrowed.
        let wide: &[u16] = unsafe { item.szName.as_wide() };

        String::from_utf16_lossy(wide)
    }; // End of if is_unnamed.
    let value: FormattedValue = match format {
        ValueFormat::Double => {
            // SAFETY: the array was read with PDH_FMT_DOUBLE, so PDH wrote `doubleValue`.
            let double: f64 = unsafe { item.FmtValue.Anonymous.doubleValue };

            FormattedValue::Double(double)
        }
        ValueFormat::Large => {
            // SAFETY: the array was read with PDH_FMT_LARGE, so PDH wrote `largeValue`.
            let large: i64 = unsafe { item.FmtValue.Anonymous.largeValue };

            FormattedValue::Large(large)
        }
    }; // End of match format.

    CounterValue { instance, value }
} // End of fn copy_item.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_object_maps_to_unsupported_with_its_code() {
        let error = PdhError::new(PDH_CSTATUS_NO_OBJECT);
        let os: OsError = error.to_os_error(OsOperation::ReadGpuCounters);

        assert!(error.is_missing_counter());
        assert_eq!(os.kind(), OsErrorKind::Unsupported);
        assert_eq!(
            os.code(),
            Some(i32::from_ne_bytes(PDH_CSTATUS_NO_OBJECT.to_ne_bytes()))
        );
    } // End of fn missing_object_maps_to_unsupported_with_its_code.

    #[test]
    fn a_nonexistent_english_counter_is_reported_as_missing() {
        let mut query = PdhQuery::open().unwrap();
        let error = query
            .add_english_counter(r"\Candor No Such Object\No Such Counter")
            .unwrap_err();

        assert!(error.is_missing_counter(), "status {:#x}", error.status());
    } // End of fn a_nonexistent_english_counter_is_reported_as_missing.

    #[test]
    fn a_raw_memory_counter_reads_one_positive_value() {
        let mut query = PdhQuery::open().unwrap();
        let id = query
            .add_english_counter(r"\Memory\Available Bytes")
            .unwrap();

        query.collect().unwrap();

        let values = query.read_integers(id).unwrap();

        assert_eq!(values.len(), 1);
        assert!(values[0].value > 0);
    } // End of fn a_raw_memory_counter_reads_one_positive_value.

    #[test]
    fn an_unknown_counter_id_is_refused() {
        let query = PdhQuery::open().unwrap();

        assert!(query.read_integers(CounterId(7)).is_err());
    } // End of fn an_unknown_counter_id_is_refused.
} // End of mod tests.
