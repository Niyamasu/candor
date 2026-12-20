//! Free space before and after a cleanup (spec rule 10).

use candor_os::FreeSpace;
use serde::{Deserialize, Serialize};

/// One volume's free space around a cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMeasurement {
    /// Before the first action on the volume.
    pub before: FreeSpace,
    /// After the last action; `None` only when the reading failed (a Limitation says why).
    pub after: Option<FreeSpace>,
} // End of struct VolumeMeasurement.

impl VolumeMeasurement {
    /// Bytes freed (after minus before), negative when free space shrank; `None` without an
    /// after reading.
    #[must_use]
    pub fn freed_bytes(&self) -> Option<i128> {
        let after: &FreeSpace = self.after.as_ref()?;
        let delta: i128 = i128::from(after.free_bytes) - i128::from(self.before.free_bytes);

        Some(delta)
    } // End of fn freed_bytes.
} // End of impl VolumeMeasurement.
