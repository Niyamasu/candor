//! In-memory fakes of the part F traits: [`FakeDriveHealth`] and [`FakePowerSource`].
//!
//! Unscripted queries answer "not supported", and ATA S.M.A.R.T. answers `NeedsElevation`
//! unless scripted, as for a standard user on Windows.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use candor_os::{
    AcLine, AtaSmartData, CancelToken, DriveHealthSource, DriveSummary, OsError, OsErrorKind,
    OsOperation, OsTarget, PhysicalDrive, PowerSource, PowerState, QueryAnswer, TemperatureReading,
};

/// Locks `mutex`, keeping the data after a panic in another test thread.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
} // End of fn lock.

/// "Not supported" with no OS code.
fn not_supported<T>() -> QueryAnswer<T> {
    QueryAnswer::NotSupported { os_code: None }
} // End of fn not_supported.

/// The state of [`FakeDriveHealth`].
#[derive(Debug, Default)]
struct DriveState {
    drives: Vec<DriveSummary>,
    nvme_logs: BTreeMap<PhysicalDrive, Vec<u8>>,
    temperatures: BTreeMap<PhysicalDrive, Vec<TemperatureReading>>,
    smart: BTreeMap<PhysicalDrive, AtaSmartData>,
    failures: BTreeMap<PhysicalDrive, OsErrorKind>,
} // End of struct DriveState.

/// A scripted [`DriveHealthSource`].
#[derive(Debug, Default)]
pub struct FakeDriveHealth {
    state: Mutex<DriveState>,
} // End of struct FakeDriveHealth.

impl FakeDriveHealth {
    /// No drives.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Adds a drive.
    #[must_use]
    pub fn with_drive(self, drive: DriveSummary) -> Self {
        lock(&self.state).drives.push(drive);
        self
    } // End of fn with_drive.

    /// Scripts a raw NVMe health log for `drive`.
    #[must_use]
    pub fn with_nvme_log(self, drive: PhysicalDrive, log: Vec<u8>) -> Self {
        lock(&self.state).nvme_logs.insert(drive, log);
        self
    } // End of fn with_nvme_log.

    /// Scripts temperatures for `drive`.
    #[must_use]
    pub fn with_temperatures(
        self,
        drive: PhysicalDrive,
        readings: Vec<TemperatureReading>,
    ) -> Self {
        lock(&self.state).temperatures.insert(drive, readings);
        self
    } // End of fn with_temperatures.

    /// Scripts S.M.A.R.T. data for `drive` (as if elevated).
    #[must_use]
    pub fn with_smart(self, drive: PhysicalDrive, data: AtaSmartData) -> Self {
        lock(&self.state).smart.insert(drive, data);
        self
    } // End of fn with_smart.

    /// Makes the NVMe log and temperature queries of `drive` fail with `kind` (an error, not a
    /// "not supported" answer).
    #[must_use]
    pub fn failing_queries(self, drive: PhysicalDrive, kind: OsErrorKind) -> Self {
        lock(&self.state).failures.insert(drive, kind);
        self
    } // End of fn failing_queries.

    /// The scripted failure of `drive`, if any.
    fn failure(&self, drive: PhysicalDrive) -> Result<(), OsError> {
        match lock(&self.state).failures.get(&drive) {
            Some(kind) => Err(OsError::new(
                OsOperation::QueryDriveHealth,
                OsTarget::Drive(drive.0),
                *kind,
            )
            .with_code(31)),
            None => Ok(()),
        } // End of match failure.
    } // End of fn failure.
} // End of impl FakeDriveHealth.

impl DriveHealthSource for FakeDriveHealth {
    fn drives(&self, _cancel: &CancelToken) -> Result<Vec<DriveSummary>, OsError> {
        Ok(lock(&self.state).drives.clone())
    } // End of fn drives.

    fn nvme_health_log(&self, drive: PhysicalDrive) -> Result<QueryAnswer<Vec<u8>>, OsError> {
        self.failure(drive)?;
        let log: Option<Vec<u8>> = lock(&self.state).nvme_logs.get(&drive).cloned();

        Ok(log.map_or_else(not_supported, QueryAnswer::Answered))
    } // End of fn nvme_health_log.

    fn temperatures(
        &self,
        drive: PhysicalDrive,
    ) -> Result<QueryAnswer<Vec<TemperatureReading>>, OsError> {
        self.failure(drive)?;
        let readings: Option<Vec<TemperatureReading>> =
            lock(&self.state).temperatures.get(&drive).cloned();

        Ok(readings.map_or_else(not_supported, QueryAnswer::Answered))
    } // End of fn temperatures.

    fn ata_smart(&self, drive: PhysicalDrive) -> Result<QueryAnswer<AtaSmartData>, OsError> {
        let data: Option<AtaSmartData> = lock(&self.state).smart.get(&drive).cloned();

        data.map(QueryAnswer::Answered).ok_or_else(|| {
            OsError::new(
                OsOperation::QueryDriveHealth,
                OsTarget::Drive(drive.0),
                OsErrorKind::NeedsElevation,
            )
        })
    } // End of fn ata_smart.
} // End of impl DriveHealthSource for FakeDriveHealth.

/// A scripted [`PowerSource`]; by default AC power and no battery.
#[derive(Debug)]
pub struct FakePowerSource {
    state: Mutex<PowerState>,
} // End of struct FakePowerSource.

impl Default for FakePowerSource {
    fn default() -> Self {
        Self::new(PowerState {
            ac_line: AcLine::Online,
            batteries: Vec::new(),
        })
    } // End of fn default.
} // End of impl Default for FakePowerSource.

impl FakePowerSource {
    /// A source answering `state`.
    #[must_use]
    pub fn new(state: PowerState) -> Self {
        Self {
            state: Mutex::new(state),
        }
    } // End of fn new.
} // End of impl FakePowerSource.

impl PowerSource for FakePowerSource {
    fn power_state(&self, _cancel: &CancelToken) -> Result<PowerState, OsError> {
        Ok(lock(&self.state).clone())
    } // End of fn power_state.
} // End of impl PowerSource for FakePowerSource.
