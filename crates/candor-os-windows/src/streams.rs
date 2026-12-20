//! Alternate data streams of a file through `FindFirstStreamW` / `FindNextStreamW` (names and
//! sizes only; no stream content is read). The unnamed data stream (`::$DATA`) is not listed.

use std::ffi::OsString;
use std::path::Path;

use candor_os::StreamInfo;
use windows::Win32::Foundation::{ERROR_HANDLE_EOF, HANDLE};
use windows::Win32::Storage::FileSystem::{
    FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA,
};
use windows::core::PCWSTR;

use crate::error::win32_from_hresult;
use crate::wide::{from_wide_nul, to_verbatim_wide};

/// The name the system gives the unnamed data stream.
const UNNAMED_DATA_STREAM: &str = "::$DATA";

/// Owns a stream-search handle and closes it with `FindClose` (not `CloseHandle`).
#[derive(Debug)]
pub(crate) struct FindStreamHandle(HANDLE);

impl FindStreamHandle {
    /// Takes ownership of a search handle; `None` when it is invalid.
    ///
    /// # Safety
    ///
    /// `handle` must be a search handle just returned by `FindFirstStreamW` that nothing else
    /// closes or uses after this value drops.
    pub(crate) unsafe fn new(handle: HANDLE) -> Option<Self> {
        let is_unusable = handle.is_invalid() || handle.0.is_null();

        if is_unusable {
            None
        } else {
            Some(Self(handle))
        }
    } // End of fn new.
} // End of impl FindStreamHandle.

impl Drop for FindStreamHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is a live search handle owned only here; `drop` runs once.
        let closed = unsafe { FindClose(self.0) };

        // Drop cannot report an error; there is nothing left to release either way.
        drop(closed);
    } // End of fn drop.
} // End of impl Drop for FindStreamHandle.

/// The named streams of `path` (a file or folder that is not a link).
///
/// # Errors
///
/// The `windows` error of the search, other than "no streams".
pub(crate) fn list_streams(path: &Path) -> windows::core::Result<Vec<StreamInfo>> {
    let wide: Vec<u16> = to_verbatim_wide(path);
    let mut data = WIN32_FIND_STREAM_DATA::default();
    // SAFETY: `wide` is a NUL-terminated path that outlives the call; `data` is a local
    // `WIN32_FIND_STREAM_DATA`, the layout `FindStreamInfoStandard` writes.
    let first = unsafe {
        FindFirstStreamW(
            PCWSTR(wide.as_ptr()),
            FindStreamInfoStandard,
            (&raw mut data).cast(),
            None,
        )
    };
    let raw: HANDLE = match first {
        Ok(handle) => handle,
        Err(error) if is_end_of_streams(&error) => return Ok(Vec::new()),
        Err(error) => return Err(error),
    }; // End of match first.
    // SAFETY: `raw` was just returned by FindFirstStreamW and is owned by nothing else.
    let search: Option<FindStreamHandle> = unsafe { FindStreamHandle::new(raw) };
    let Some(search) = search else {
        return Ok(Vec::new());
    }; // End of let-else search.
    let mut streams: Vec<StreamInfo> = Vec::new();

    loop {
        push_named(&mut streams, &data);

        // SAFETY: the search handle is open and `data` is the same writable local layout.
        let next = unsafe { FindNextStreamW(search.0, (&raw mut data).cast()) };

        match next {
            Ok(()) => {}
            Err(error) if is_end_of_streams(&error) => break,
            Err(error) => return Err(error),
        } // End of match next.
    } // End of loop.

    Ok(streams)
} // End of fn list_streams.

/// Adds the stream in `data` unless it is the unnamed data stream.
fn push_named(streams: &mut Vec<StreamInfo>, data: &WIN32_FIND_STREAM_DATA) {
    let name: OsString = from_wide_nul(&data.cStreamName);
    let is_unnamed = name == UNNAMED_DATA_STREAM;

    if is_unnamed {
        return;
    } // End of if is_unnamed.

    streams.push(StreamInfo {
        name,
        size: u64::try_from(data.StreamSize).unwrap_or(0),
    });
} // End of fn push_named.

/// True when a search error only means there are no more streams.
fn is_end_of_streams(error: &windows::core::Error) -> bool {
    win32_from_hresult(error.code().0) == Some(ERROR_HANDLE_EOF.0)
} // End of fn is_end_of_streams.

#[cfg(test)]
mod tests {
    use super::*;

    fn data_named(name: &str, size: i64) -> WIN32_FIND_STREAM_DATA {
        let mut data = WIN32_FIND_STREAM_DATA {
            StreamSize: size,
            ..WIN32_FIND_STREAM_DATA::default()
        };

        for (slot, unit) in data.cStreamName.iter_mut().zip(name.encode_utf16()) {
            *slot = unit;
        } // End of for slot.

        data
    } // End of fn data_named.

    #[test]
    fn file_ops_streams_skip_the_unnamed_stream() {
        let mut streams: Vec<StreamInfo> = Vec::new();

        push_named(&mut streams, &data_named("::$DATA", 10));
        push_named(&mut streams, &data_named(":Zone.Identifier:$DATA", 26));

        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0].name, OsString::from(":Zone.Identifier:$DATA"));
        assert_eq!(streams[0].size, 26);
    } // End of fn file_ops_streams_skip_the_unnamed_stream.
} // End of mod tests.
