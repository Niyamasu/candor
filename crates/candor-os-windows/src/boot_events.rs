//! Boot-time events from `Microsoft-Windows-Diagnostics-Performance/Operational` (event 100
//! boot; 101, 102, 103 and 109 items that slowed it), read with `EvtQuery` and rendered with a
//! values render context (`EvtCreateRenderContext` over the `EventData` names), so no XML is
//! parsed. A standard user is refused by Windows; the elevated helper calls this.
//!
//! The query runs newest first (`EvtQueryReverseDirection`) with the XPath
//! [`EVENT_QUERY`]; events come in batches of [`BATCH_SIZE`] with a bounded wait, at most
//! [`MAX_BOOT_EVENTS`] in all, and cancellation is checked before every batch. Every query,
//! context and event handle is owned by an [`EvtHandle`] that closes it on drop.
//! `ERROR_ACCESS_DENIED` from any call is [`OsErrorKind::NeedsElevation`].

use std::mem::size_of;

use candor_os::startup::MAX_BOOT_EVENTS;
use candor_os::{BootEvent, CancelToken, FileTime, OsError, OsErrorKind, OsOperation, OsTarget};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS,
};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EVT_VARIANT, EvtClose, EvtCreateRenderContext, EvtNext, EvtQuery,
    EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderContextValues,
    EvtRenderEventValues, EvtVarTypeFileTime, EvtVarTypeHexInt32, EvtVarTypeHexInt64,
    EvtVarTypeInt32, EvtVarTypeInt64, EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt32,
    EvtVarTypeUInt64,
};
use windows::core::PCWSTR;

use crate::error::{from_windows, win32_from_hresult};

/// The channel read.
const CHANNEL: &str = "Microsoft-Windows-Diagnostics-Performance/Operational";

/// The XPath query: boot (100) and the items that slowed it (101-103, 109).
pub(crate) const EVENT_QUERY: &str = "*[System[(EventID>=100 and EventID<=103) or EventID=109]]";

/// The values rendered for every event, in [`Field`] order.
const VALUE_PATHS: [&str; 9] = [
    "Event/System/EventID",
    "Event/System/TimeCreated/@SystemTime",
    "Event/EventData/Data[@Name='BootTime']",
    "Event/EventData/Data[@Name='MainPathBootTime']",
    "Event/EventData/Data[@Name='BootPostBootTime']",
    "Event/EventData/Data[@Name='Name']",
    "Event/EventData/Data[@Name='FriendlyName']",
    "Event/EventData/Data[@Name='TotalTime']",
    "Event/EventData/Data[@Name='DegradationTime']",
];

/// Indexes into [`VALUE_PATHS`] and the rendered values.
#[derive(Debug, Clone, Copy)]
enum Field {
    EventId = 0,
    Time = 1,
    BootTime = 2,
    MainPath = 3,
    PostBoot = 4,
    Name = 5,
    FriendlyName = 6,
    TotalTime = 7,
    DegradationTime = 8,
} // End of enum Field.

/// Events requested per `EvtNext` call.
pub(crate) const BATCH_SIZE: usize = 32;

/// The longest wait for one batch, in milliseconds.
const BATCH_TIMEOUT_MS: u32 = 10_000;

/// The first render buffer, in bytes.
const RENDER_BUFFER_BYTES: usize = 8 * 1024;

/// The largest render buffer a retry may ask for.
const MAX_RENDER_BUFFER_BYTES: usize = 256 * 1024;

/// An event log handle (query, render context or event), closed in `Drop`.
#[derive(Debug)]
pub(crate) struct EvtHandle(EVT_HANDLE);

impl EvtHandle {
    /// Takes ownership of `handle`; `None` for 0.
    ///
    /// # Safety
    ///
    /// `handle` must be an event log handle the caller owns (just returned by `EvtQuery`,
    /// `EvtCreateRenderContext` or `EvtNext`) that nothing else closes: the value closes it on
    /// drop.
    pub(crate) unsafe fn from_raw(handle: EVT_HANDLE) -> Option<Self> {
        let is_null = handle.0 == 0;

        if is_null { None } else { Some(Self(handle)) }
    } // End of fn from_raw.
} // End of impl EvtHandle.

impl Drop for EvtHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value (see `from_raw`) and closed once, here.
        let closed = unsafe { EvtClose(self.0) };

        // Drop cannot report a failure; the result is dropped on purpose.
        drop(closed);
    } // End of fn drop.
} // End of impl Drop for EvtHandle.

/// Reads up to `max_events` (capped at [`candor_os::startup::MAX_BOOT_EVENTS`]) events,
/// newest first.
///
/// # Errors
///
/// [`OsError`] with operation `ReadBootEvents`; kind `NeedsElevation` on access denied.
pub(crate) fn read_boot_events(
    max_events: usize,
    cancel: &CancelToken,
) -> Result<Vec<BootEvent>, OsError> {
    let limit: usize = max_events.min(MAX_BOOT_EVENTS);
    let mut events: Vec<BootEvent> = Vec::with_capacity(limit);
    let has_nothing_to_read = limit == 0;

    if has_nothing_to_read {
        return Ok(events);
    } // End of if has_nothing_to_read.

    let query: EvtHandle = open_query()?;
    let context: EvtHandle = create_render_context()?;

    // Every batch returns at least one event or ends the loop, so `limit` batches suffice.
    for _batch in 0..limit {
        check_cancel(cancel)?;

        let wanted: usize = BATCH_SIZE.min(limit.saturating_sub(events.len()));
        let batch: Vec<EvtHandle> = next_batch(&query, wanted)?;
        let is_finished = batch.is_empty();

        if is_finished {
            break;
        } // End of if is_finished.

        for event in &batch {
            let rendered: Option<BootEvent> = render_event(&context, event)?;

            events.extend(rendered);
        } // End of for batch.

        let is_full = events.len() >= limit;

        if is_full {
            break;
        } // End of if is_full.
    } // End of for _batch.

    events.truncate(limit);

    Ok(events)
} // End of fn read_boot_events.

/// Fails with `Cancelled` when `cancel` is set.
fn check_cancel(cancel: &CancelToken) -> Result<(), OsError> {
    cancel
        .check()
        .map_err(|_cancelled| OsError::cancelled(OsOperation::ReadBootEvents, OsTarget::System))
} // End of fn check_cancel.

/// UTF-16 with a terminating NUL.
fn wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
} // End of fn wide_nul.

/// `EvtQuery` on the channel, newest first.
fn open_query() -> Result<EvtHandle, OsError> {
    let channel: Vec<u16> = wide_nul(CHANNEL);
    let query: Vec<u16> = wide_nul(EVENT_QUERY);
    let flags: u32 = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;
    // SAFETY: both strings are nul-terminated and outlive the call; no session means local.
    let opened = unsafe {
        EvtQuery(
            None,
            PCWSTR(channel.as_ptr()),
            PCWSTR(query.as_ptr()),
            flags,
        )
    };
    let raw: EVT_HANDLE = opened.map_err(|error| boot_error(&error))?;

    // SAFETY: `raw` was just returned by EvtQuery and nothing else owns it.
    owned(unsafe { EvtHandle::from_raw(raw) })
} // End of fn open_query.

/// `EvtCreateRenderContext` over [`VALUE_PATHS`].
fn create_render_context() -> Result<EvtHandle, OsError> {
    let paths: Vec<Vec<u16>> = VALUE_PATHS.iter().map(|path| wide_nul(path)).collect();
    let pointers: Vec<PCWSTR> = paths.iter().map(|path| PCWSTR(path.as_ptr())).collect();
    // SAFETY: every pointer targets a nul-terminated string in `paths`, which outlives the
    // call.
    let created = unsafe { EvtCreateRenderContext(Some(&pointers), EvtRenderContextValues.0) };
    let raw: EVT_HANDLE = created.map_err(|error| boot_error(&error))?;

    // SAFETY: `raw` was just returned by EvtCreateRenderContext and nothing else owns it.
    owned(unsafe { EvtHandle::from_raw(raw) })
} // End of fn create_render_context.

/// A handle, or `InvalidData` when Windows returned 0 with success.
fn owned(handle: Option<EvtHandle>) -> Result<EvtHandle, OsError> {
    handle.ok_or_else(invalid_data)
} // End of fn owned.

/// `EvtNext`: up to `wanted` event handles; empty when the query has no more.
fn next_batch(query: &EvtHandle, wanted: usize) -> Result<Vec<EvtHandle>, OsError> {
    let mut slots: Vec<isize> = vec![0; wanted.max(1)];
    let mut returned: u32 = 0;
    // SAFETY: `slots` is writable for its length and `returned` is a valid out pointer.
    let called = unsafe { EvtNext(query.0, &mut slots, BATCH_TIMEOUT_MS, 0, &raw mut returned) };

    if let Err(error) = called {
        let code: Option<u32> = win32_from_hresult(error.code().0);
        let is_end = code == Some(ERROR_NO_MORE_ITEMS.0);

        return if is_end {
            Ok(Vec::new())
        } else {
            Err(boot_error(&error))
        }; // End of if is_end.
    } // End of if let called.

    let count: usize = usize::try_from(returned).map_err(|_| invalid_data())?;
    let handles: &[isize] = slots.get(..count).ok_or_else(invalid_data)?;
    let owned_handles: Vec<EvtHandle> = handles
        .iter()
        // SAFETY: each value was just returned by EvtNext, is owned by nobody else and is
        // wrapped exactly once.
        .filter_map(|handle| unsafe { EvtHandle::from_raw(EVT_HANDLE(*handle)) })
        .collect();

    Ok(owned_handles)
} // End of fn next_batch.

/// Renders one event's values; `None` when it lacks an event id or a time.
fn render_event(context: &EvtHandle, event: &EvtHandle) -> Result<Option<BootEvent>, OsError> {
    let mut buffer: Vec<u64> = vec![0; RENDER_BUFFER_BYTES / size_of::<u64>()];
    let first: Result<u32, u32> = render_into(context, event, &mut buffer)?;
    let count: u32 = match first {
        Ok(count) => count,
        Err(needed) => {
            let words: usize = render_words(needed).ok_or_else(invalid_data)?;

            buffer = vec![0; words];
            render_into(context, event, &mut buffer)?.map_err(|_needed| invalid_data())?
        }
    }; // End of match first.
    let values: &[EVT_VARIANT] = rendered_values(&buffer, count)?;

    Ok(boot_event(values))
} // End of fn render_event.

/// The `u64` words a retry needs for `needed` bytes; `None` above the cap.
fn render_words(needed: u32) -> Option<usize> {
    let bytes: usize = usize::try_from(needed).ok()?;
    let is_within_cap = bytes <= MAX_RENDER_BUFFER_BYTES;

    is_within_cap.then(|| bytes.div_ceil(size_of::<u64>()).max(1))
} // End of fn render_words.

/// One `EvtRender` call: `Ok(Ok(count))` when filled, `Ok(Err(needed))` when the buffer is
/// too small, `Err` otherwise.
fn render_into(
    context: &EvtHandle,
    event: &EvtHandle,
    buffer: &mut [u64],
) -> Result<Result<u32, u32>, OsError> {
    let byte_len: u32 =
        u32::try_from(buffer.len().saturating_mul(size_of::<u64>())).map_err(|_| invalid_data())?;
    let mut used: u32 = 0;
    let mut count: u32 = 0;
    // SAFETY: `buffer` is writable and 8-byte aligned for `byte_len` bytes, and both out
    // pointers are valid locals.
    let rendered = unsafe {
        EvtRender(
            Some(context.0),
            event.0,
            EvtRenderEventValues.0,
            byte_len,
            Some(buffer.as_mut_ptr().cast()),
            &raw mut used,
            &raw mut count,
        )
    };
    let Err(error) = rendered else {
        return Ok(Ok(count));
    }; // End of let-else error.
    let code: Option<u32> = win32_from_hresult(error.code().0);
    let is_too_small = code == Some(ERROR_INSUFFICIENT_BUFFER.0);

    if is_too_small {
        Ok(Err(used))
    } else {
        Err(boot_error(&error))
    } // End of if is_too_small.
} // End of fn render_into.

/// The rendered `EVT_VARIANT` array at the start of the buffer.
fn rendered_values(buffer: &[u64], count: u32) -> Result<&[EVT_VARIANT], OsError> {
    let count: usize = usize::try_from(count).map_err(|_| invalid_data())?;
    let needed: Option<usize> = count.checked_mul(size_of::<EVT_VARIANT>());
    let buffer_bytes: usize = buffer.len().saturating_mul(size_of::<u64>());
    let fits = needed.is_some_and(|needed| needed <= buffer_bytes);
    let is_complete = count == VALUE_PATHS.len();

    if !(fits && is_complete) {
        return Err(invalid_data());
    } // End of if fits.

    // SAFETY: the buffer is 8-byte aligned (EVT_VARIANT's alignment), holds `count` variants
    // (checked above), and EvtRender wrote exactly those at its start.
    let values: &[EVT_VARIANT] =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<EVT_VARIANT>(), count) };

    Ok(values)
} // End of fn rendered_values.

/// Builds a [`BootEvent`] from the rendered values; `None` without an event id or a time.
fn boot_event(values: &[EVT_VARIANT]) -> Option<BootEvent> {
    let number = |field: Field| values.get(field as usize).and_then(variant_u64);
    let text = |field: Field| values.get(field as usize).and_then(variant_text);
    let event_id: u32 = u32::try_from(number(Field::EventId)?).ok()?;
    let time: u64 = values
        .get(Field::Time as usize)
        .and_then(variant_filetime)?;
    let degradation_ms: Option<u64> =
        number(Field::DegradationTime).or_else(|| number(Field::TotalTime));
    let event = BootEvent {
        event_id,
        time: FileTime(time),
        boot_time_ms: number(Field::BootTime),
        main_path_ms: number(Field::MainPath),
        post_boot_ms: number(Field::PostBoot),
        item_name: text(Field::Name),
        item_friendly_name: text(Field::FriendlyName),
        degradation_ms,
    };

    Some(event)
} // End of fn boot_event.

/// The variant's type tag as the `EVT_VARIANT_TYPE` number; `None` when it does not fit
/// (array flags and unknown types then match no scalar type).
fn variant_kind(value: &EVT_VARIANT) -> Option<i32> {
    i32::try_from(value.Type).ok()
} // End of fn variant_kind.

/// An unsigned integer value; `None` for any other type or a negative number.
fn variant_u64(value: &EVT_VARIANT) -> Option<u64> {
    let kind: i32 = variant_kind(value)?;

    if kind == EvtVarTypeUInt16.0 {
        // SAFETY: the type tag says the union holds a UInt16.
        Some(u64::from(unsafe { value.Anonymous.UInt16Val }))
    } else if kind == EvtVarTypeUInt32.0 || kind == EvtVarTypeHexInt32.0 {
        // SAFETY: the type tag says the union holds a 32-bit unsigned value.
        Some(u64::from(unsafe { value.Anonymous.UInt32Val }))
    } else if kind == EvtVarTypeUInt64.0 || kind == EvtVarTypeHexInt64.0 {
        // SAFETY: the type tag says the union holds a 64-bit unsigned value.
        Some(unsafe { value.Anonymous.UInt64Val })
    } else if kind == EvtVarTypeInt32.0 {
        // SAFETY: the type tag says the union holds an Int32.
        u64::try_from(unsafe { value.Anonymous.Int32Val }).ok()
    } else if kind == EvtVarTypeInt64.0 {
        // SAFETY: the type tag says the union holds an Int64.
        u64::try_from(unsafe { value.Anonymous.Int64Val }).ok()
    } else {
        None
    } // End of if kind.
} // End of fn variant_u64.

/// A FILETIME value; `None` for any other type.
fn variant_filetime(value: &EVT_VARIANT) -> Option<u64> {
    let is_filetime = variant_kind(value)? == EvtVarTypeFileTime.0;

    if is_filetime {
        // SAFETY: the type tag says the union holds a FILETIME as u64.
        Some(unsafe { value.Anonymous.FileTimeVal })
    } else {
        None
    } // End of if is_filetime.
} // End of fn variant_filetime.

/// A string value (display text); `None` for any other type or a null pointer.
fn variant_text(value: &EVT_VARIANT) -> Option<String> {
    let is_string = variant_kind(value)? == EvtVarTypeString.0;

    if !is_string {
        return None;
    } // End of if is_string.

    // SAFETY: the type tag says the union holds a string pointer.
    let pointer: PCWSTR = unsafe { value.Anonymous.StringVal };
    let is_null = pointer.is_null();

    if is_null {
        return None;
    } // End of if is_null.

    // SAFETY: a non-null rendered string is nul-terminated inside the render buffer, which
    // the caller keeps alive while `value` is borrowed.
    let units: &[u16] = unsafe { pointer.as_wide() };

    Some(String::from_utf16_lossy(units))
} // End of fn variant_text.

/// Maps an event log failure; access denied is `NeedsElevation`.
fn boot_error(error: &windows::core::Error) -> OsError {
    let hresult: i32 = error.code().0;
    let is_denied = win32_from_hresult(hresult) == Some(ERROR_ACCESS_DENIED.0);

    if is_denied {
        OsError::new(
            OsOperation::ReadBootEvents,
            OsTarget::System,
            OsErrorKind::NeedsElevation,
        )
        .with_code(hresult)
    } else {
        from_windows(OsOperation::ReadBootEvents, OsTarget::System, error)
    } // End of if is_denied.
} // End of fn boot_error.

/// An `InvalidData` error for this operation.
fn invalid_data() -> OsError {
    OsError::new(
        OsOperation::ReadBootEvents,
        OsTarget::System,
        OsErrorKind::InvalidData,
    )
} // End of fn invalid_data.

#[cfg(test)]
mod tests {
    use windows::Win32::System::EventLog::{EVT_VARIANT_0, EVT_VARIANT_TYPE, EvtVarTypeNull};

    use super::*;

    fn variant(kind: EVT_VARIANT_TYPE, value: EVT_VARIANT_0) -> EVT_VARIANT {
        EVT_VARIANT {
            Anonymous: value,
            Count: 0,
            Type: u32::try_from(kind.0).unwrap(),
        }
    } // End of fn variant.

    fn values_for_boot() -> Vec<EVT_VARIANT> {
        let null = variant(EvtVarTypeNull, EVT_VARIANT_0 { UInt64Val: 0 });

        vec![
            variant(EvtVarTypeUInt16, EVT_VARIANT_0 { UInt16Val: 100 }),
            variant(
                EvtVarTypeFileTime,
                EVT_VARIANT_0 {
                    FileTimeVal: 133_642_368_000_000_000,
                },
            ),
            variant(EvtVarTypeUInt32, EVT_VARIANT_0 { UInt32Val: 41_000 }),
            variant(EvtVarTypeUInt32, EVT_VARIANT_0 { UInt32Val: 25_000 }),
            variant(EvtVarTypeUInt64, EVT_VARIANT_0 { UInt64Val: 16_000 }),
            null,
            null,
            null,
            null,
        ]
    } // End of fn values_for_boot.

    #[test]
    fn a_boot_event_takes_its_times_and_no_item() {
        let event: BootEvent = boot_event(&values_for_boot()).unwrap();

        assert_eq!(event.event_id, 100);
        assert_eq!(event.time, FileTime(133_642_368_000_000_000));
        assert_eq!(event.boot_time_ms, Some(41_000));
        assert_eq!(event.main_path_ms, Some(25_000));
        assert_eq!(event.post_boot_ms, Some(16_000));
        assert_eq!(event.item_name, None);
        assert_eq!(event.degradation_ms, None);
    } // End of fn a_boot_event_takes_its_times_and_no_item.

    #[test]
    fn an_item_event_prefers_degradation_time_and_reads_names() {
        let name: Vec<u16> = wide_nul("app.exe");
        let mut values: Vec<EVT_VARIANT> = values_for_boot();

        values[0] = variant(EvtVarTypeUInt16, EVT_VARIANT_0 { UInt16Val: 101 });
        values[5] = variant(
            EvtVarTypeString,
            EVT_VARIANT_0 {
                StringVal: PCWSTR(name.as_ptr()),
            },
        );
        values[7] = variant(EvtVarTypeUInt32, EVT_VARIANT_0 { UInt32Val: 900 });
        values[8] = variant(EvtVarTypeUInt32, EVT_VARIANT_0 { UInt32Val: 350 });

        let event: BootEvent = boot_event(&values).unwrap();

        assert_eq!(event.event_id, 101);
        assert_eq!(event.item_name.as_deref(), Some("app.exe"));
        assert_eq!(event.degradation_ms, Some(350));
    } // End of fn an_item_event_prefers_degradation_time_and_reads_names.

    #[test]
    fn missing_id_or_time_and_negative_numbers_are_rejected() {
        let mut no_time: Vec<EVT_VARIANT> = values_for_boot();
        let negative = variant(EvtVarTypeInt32, EVT_VARIANT_0 { Int32Val: -1 });

        no_time[1] = variant(EvtVarTypeNull, EVT_VARIANT_0 { UInt64Val: 0 });

        assert!(boot_event(&no_time).is_none());
        assert!(boot_event(&[]).is_none());
        assert_eq!(variant_u64(&negative), None);
    } // End of fn missing_id_or_time_and_negative_numbers_are_rejected.

    #[test]
    fn render_retries_are_bounded_and_paths_match_fields() {
        assert_eq!(render_words(17), Some(3));
        assert_eq!(render_words(u32::MAX), None);
        assert_eq!(VALUE_PATHS.len(), Field::DegradationTime as usize + 1);
        assert!(EVENT_QUERY.contains("EventID=109"));
    } // End of fn render_retries_are_bounded_and_paths_match_fields.
} // End of mod tests.
