//! One physical drive's report: bus, media, TRIM support, NVMe health log, temperatures and
//! ATA S.M.A.R.T. (admin only, never requested by a default command). A drive, bridge or
//! driver that does not answer gives "health not available through this connection" and the
//! OS error code.

use candor_fs_parsers::ata_smart::{SmartAttribute, parse_attributes};
use candor_os::{
    AtaSmartData, BusKind, DriveHealthSource, DriveMedia, DriveSummary, Limitation,
    LimitationSeverity, Message, OsError, OsErrorKind, QueryAnswer, TemperatureReading, ToMessage,
};
use serde::{Deserialize, Serialize};

use super::DiskError;
use super::nvme::{NvmeHealthReport, explain_nvme_log};

/// S.M.A.R.T. attributes whose raw value above zero is a check signal: reallocated sectors
/// (5), current pending sectors (197) and offline uncorrectable sectors (198).
const SMART_SIGNAL_IDS: [u8; 3] = [5, 197, 198];

/// A health answer the drive may not give.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "kebab-case")]
pub enum HealthAnswer<T> {
    /// The value.
    Available(T),
    /// "Health not available through this connection" (USB bridge, driver refusal).
    NotAvailable {
        /// The OS error code, when there was one.
        os_code: Option<i32>,
    },
    /// Needs administrator rights, which default commands never request.
    NeedsAdmin,
    /// The answer could not be parsed.
    Unreadable,
    /// Not asked for this bus (S.M.A.R.T. on NVMe, the NVMe log on ATA).
    NotApplicable,
} // End of enum HealthAnswer.

/// One S.M.A.R.T. attribute as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartAttributeReport {
    /// The attribute id.
    pub id: u8,
    /// The normalized current value.
    pub current: u8,
    /// The worst normalized value.
    pub worst: u8,
    /// The raw 48-bit value.
    pub raw: u64,
    /// The vendor threshold, when read.
    pub threshold: Option<u8>,
} // End of struct SmartAttributeReport.

/// One drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveReport {
    /// The physical drive number.
    pub drive: u32,
    /// Vendor and product.
    pub model: Option<String>,
    /// The bus.
    pub bus: BusKind,
    /// SSD or HDD.
    pub media: QueryAnswer<DriveMedia>,
    /// Whether the drive supports TRIM.
    pub trim_supported: QueryAnswer<bool>,
    /// The size in bytes.
    pub size_bytes: Option<u64>,
    /// Drive letters of its volumes.
    pub volume_letters: Vec<String>,
    /// The NVMe health log, explained.
    pub nvme: HealthAnswer<NvmeHealthReport>,
    /// Temperature sensors.
    pub temperatures: HealthAnswer<Vec<TemperatureReading>>,
    /// ATA S.M.A.R.T. attributes.
    pub smart: HealthAnswer<Vec<SmartAttributeReport>>,
} // End of struct DriveReport.

impl DriveReport {
    /// True when the health data justifies an online `chkdsk /scan` of its volumes.
    #[must_use]
    pub fn has_check_signal(&self) -> bool {
        let nvme_signal = match &self.nvme {
            HealthAnswer::Available(log) => log.has_check_signal(),
            _ => false,
        }; // End of match nvme.
        let smart_signal = match &self.smart {
            HealthAnswer::Available(attributes) => attributes.iter().any(is_signal_attribute),
            _ => false,
        }; // End of match smart.

        nvme_signal || smart_signal
    } // End of fn has_check_signal.
} // End of impl DriveReport.

/// True for a signal attribute with a raw value above zero.
fn is_signal_attribute(attribute: &SmartAttributeReport) -> bool {
    SMART_SIGNAL_IDS.contains(&attribute.id) && attribute.raw > 0
} // End of fn is_signal_attribute.

/// Builds one drive's report; failures add limitations.
///
/// # Errors
///
/// [`DiskError::Cancelled`] when a query was cancelled.
pub(crate) fn drive_report(
    source: &dyn DriveHealthSource,
    summary: &DriveSummary,
    limitations: &mut Vec<Limitation>,
) -> Result<DriveReport, DiskError> {
    let is_nvme = summary.bus == BusKind::Nvme;
    let is_ata = matches!(summary.bus, BusKind::Sata | BusKind::Ata);
    let nvme: HealthAnswer<NvmeHealthReport> = if is_nvme {
        let answer = answer_of(source.nvme_health_log(summary.drive), summary, limitations)?;

        parse_answer(answer, |bytes: &Vec<u8>| explain_nvme_log(bytes).ok())
    } else {
        HealthAnswer::NotApplicable
    }; // End of if is_nvme.
    let temperatures: HealthAnswer<Vec<TemperatureReading>> =
        answer_of(source.temperatures(summary.drive), summary, limitations)?;
    let smart: HealthAnswer<Vec<SmartAttributeReport>> = if is_ata {
        let answer = answer_of(source.ata_smart(summary.drive), summary, limitations)?;

        parse_answer(answer, smart_attributes)
    } else {
        HealthAnswer::NotApplicable
    }; // End of if is_ata.

    Ok(DriveReport {
        drive: summary.drive.0,
        model: summary.model.clone(),
        bus: summary.bus,
        media: summary.media.clone(),
        trim_supported: summary.trim_supported.clone(),
        size_bytes: summary.size_bytes,
        volume_letters: summary.volume_letters.clone(),
        nvme,
        temperatures,
        smart,
    })
} // End of fn drive_report.

/// The health answer of one query; errors other than cancellation are "not available" (or
/// "needs admin") with a limitation.
fn answer_of<T>(
    result: Result<QueryAnswer<T>, OsError>,
    summary: &DriveSummary,
    limitations: &mut Vec<Limitation>,
) -> Result<HealthAnswer<T>, DiskError> {
    match result {
        Ok(QueryAnswer::Answered(value)) => Ok(HealthAnswer::Available(value)),
        Ok(QueryAnswer::NotSupported { os_code }) => Ok(HealthAnswer::NotAvailable { os_code }),
        Err(error) if error.is_cancelled() => Err(DiskError::Cancelled),
        Err(error) if error.kind() == OsErrorKind::NeedsElevation => Ok(HealthAnswer::NeedsAdmin),
        Err(error) => {
            limitations.push(Limitation::new(
                Message::new("disks-health-query-failed").with_arg("drive", summary.drive.0),
                error.to_message(),
                LimitationSeverity::Partial,
            ));
            Ok(HealthAnswer::NotAvailable {
                os_code: error.code(),
            })
        }
    } // End of match result.
} // End of fn answer_of.

/// Parses an available raw answer; a parse failure is [`HealthAnswer::Unreadable`].
fn parse_answer<R, T>(answer: HealthAnswer<R>, parse: impl Fn(&R) -> Option<T>) -> HealthAnswer<T> {
    match answer {
        HealthAnswer::Available(raw) => {
            parse(&raw).map_or(HealthAnswer::Unreadable, HealthAnswer::Available)
        }
        HealthAnswer::NotAvailable { os_code } => HealthAnswer::NotAvailable { os_code },
        HealthAnswer::NeedsAdmin => HealthAnswer::NeedsAdmin,
        HealthAnswer::Unreadable => HealthAnswer::Unreadable,
        HealthAnswer::NotApplicable => HealthAnswer::NotApplicable,
    } // End of match answer.
} // End of fn parse_answer.

/// The attributes of raw S.M.A.R.T. sectors.
fn smart_attributes(data: &AtaSmartData) -> Option<Vec<SmartAttributeReport>> {
    let attributes: Vec<SmartAttribute> =
        parse_attributes(&data.attributes, data.thresholds.as_deref()).ok()?;

    Some(
        attributes
            .iter()
            .map(|attribute| SmartAttributeReport {
                id: attribute.id,
                current: attribute.current,
                worst: attribute.worst,
                raw: attribute.raw,
                threshold: attribute.threshold,
            })
            .collect(),
    )
} // End of fn smart_attributes.
