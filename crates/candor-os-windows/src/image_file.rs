//! `RawVolumeReader` over `.img`/`.dd` files (plain read-only file access, no admin) and live
//! volumes through [`crate::raw_volume`].
//!
//! An image is opened with read access only and read with positioned reads, so its content is
//! never changed; it reports a sector size of 1 (a file needs no aligned reads). This module
//! never asks for any write right (a CI check greps it for the write access constants).

use std::fs::{File, Metadata};
use std::os::windows::fs::FileExt;
use std::path::Path;

use candor_os::{
    BlockError, BlockSource, MAX_BLOCK_READ_BYTES, OsError, OsErrorKind, OsOperation,
    RawVolumeReader,
};
use candor_os::{OsTarget, WideText};

/// The sector size an image file reports: any byte range can be read.
const IMAGE_SECTOR_BYTES: u32 = 1;

/// Opens images and live volumes read-only.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsRawVolumeReader;

impl WindowsRawVolumeReader {
    /// A reader.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsRawVolumeReader.

impl RawVolumeReader for WindowsRawVolumeReader {
    fn open_image(&self, path: &Path) -> Result<Box<dyn BlockSource>, OsError> {
        let image: ImageFile = open_image_file(path)?;

        Ok(Box::new(image))
    } // End of fn open_image.

    fn open_volume(&self, volume: &WideText) -> Result<Box<dyn BlockSource>, OsError> {
        let raw: crate::raw_volume::RawVolume = crate::raw_volume::open_volume(volume)?;

        Ok(Box::new(raw))
    } // End of fn open_volume.
} // End of impl RawVolumeReader for WindowsRawVolumeReader.

/// A raw image file opened read-only.
#[derive(Debug)]
pub struct ImageFile {
    /// The file, read access only.
    file: File,
    /// The size when it was opened.
    total_bytes: u64,
} // End of struct ImageFile.

impl BlockSource for ImageFile {
    fn sector_size(&self) -> u32 {
        IMAGE_SECTOR_BYTES
    } // End of fn sector_size.

    fn total_bytes(&self) -> u64 {
        self.total_bytes
    } // End of fn total_bytes.

    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
        check_range(offset, buffer.len(), self.total_bytes)?;
        read_fully_at(&self.file, offset, buffer)
    } // End of fn read_at.
} // End of impl BlockSource for ImageFile.

/// Opens the image file at `path` with read access only; a folder is refused.
///
/// # Errors
///
/// [`OsError`] with operation `ReadDiskImage`.
pub fn open_image_file(path: &Path) -> Result<ImageFile, OsError> {
    let file: File = File::open(path).map_err(|error| image_error(path, error))?;
    let metadata: Metadata = file.metadata().map_err(|error| image_error(path, error))?;
    let is_regular_file = metadata.is_file();

    if is_regular_file {
        Ok(ImageFile {
            file,
            total_bytes: metadata.len(),
        })
    } else {
        Err(OsError::new(
            OsOperation::ReadDiskImage,
            OsTarget::Path(path.to_path_buf()),
            OsErrorKind::InvalidData,
        ))
    } // End of if is_regular_file.
} // End of fn open_image_file.

/// Refuses a read longer than [`MAX_BLOCK_READ_BYTES`] or a range that ends past `total`.
fn check_range(offset: u64, length: usize, total: u64) -> Result<(), BlockError> {
    let length_bytes: u64 = u64::try_from(length).unwrap_or(u64::MAX);
    let is_too_large = length > MAX_BLOCK_READ_BYTES;
    let end: Option<u64> = offset.checked_add(length_bytes);
    let is_out_of_range = end.is_none_or(|last| last > total);

    if is_too_large {
        Err(BlockError::TooLarge {
            length: length_bytes,
        })
    } else if is_out_of_range {
        Err(BlockError::OutOfRange {
            offset,
            length: length_bytes,
            total,
        })
    } else {
        Ok(())
    } // End of if is_out_of_range.
} // End of fn check_range.

/// Fills `buffer` from `offset` with positioned reads (each may return fewer bytes); a file
/// that shrank since it was opened gives a device error rather than a short buffer.
fn read_fully_at(file: &File, offset: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
    let mut done: usize = 0;

    while done < buffer.len() {
        let position: u64 = offset.saturating_add(u64::try_from(done).unwrap_or(u64::MAX));
        let rest: &mut [u8] = buffer
            .get_mut(done..)
            .ok_or(BlockError::Device { os_code: None })?;
        let read: usize = file
            .seek_read(rest, position)
            .map_err(|error| BlockError::Device {
                os_code: error.raw_os_error(),
            })?;
        let is_end_of_file = read == 0;

        if is_end_of_file {
            return Err(BlockError::Device { os_code: None });
        } // End of if is_end_of_file.

        done = done.saturating_add(read);
    } // End of while done.

    Ok(())
} // End of fn read_fully_at.

/// A `ReadDiskImage` error for `path`.
fn image_error(path: &Path, error: std::io::Error) -> OsError {
    let kind: OsErrorKind = error
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        .map_or(OsErrorKind::Other, crate::error::kind_from_win32);

    OsError::new(
        OsOperation::ReadDiskImage,
        OsTarget::Path(path.to_path_buf()),
        kind,
    )
    .with_source(error)
} // End of fn image_error.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_past_the_end_or_overflowing_are_refused() {
        assert!(check_range(0, 10, 10).is_ok());
        assert!(check_range(10, 0, 10).is_ok());
        assert!(matches!(
            check_range(5, 6, 10),
            Err(BlockError::OutOfRange { .. })
        ));
        assert!(matches!(
            check_range(u64::MAX, 1, u64::MAX),
            Err(BlockError::OutOfRange { .. })
        ));
    } // End of fn ranges_past_the_end_or_overflowing_are_refused.

    #[test]
    fn a_read_above_the_block_cap_is_refused() {
        assert!(check_range(0, MAX_BLOCK_READ_BYTES, u64::MAX).is_ok());
        assert!(matches!(
            check_range(0, MAX_BLOCK_READ_BYTES + 1, u64::MAX),
            Err(BlockError::TooLarge { .. })
        ));
    } // End of fn a_read_above_the_block_cap_is_refused.
} // End of mod tests.
