//! Battery health from `BATTERY_INFORMATION` (PLAN.md "Features you did not list"): wear is
//! `1 - full charge / designed`, shown only when both capacities are real numbers in mWh.

use candor_fs_parsers::battery::{
    BATTERY_CAPACITY_RELATIVE, BATTERY_UNKNOWN_CAPACITY, BatteryInformation, parse_information,
};
use candor_os::{AcLine, BatteryReading, PowerState};
use serde::{Deserialize, Serialize};

/// Why a wear figure is not shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WearUnknownReason {
    /// The designed capacity is 0.
    ZeroDesignedCapacity,
    /// A capacity is `BATTERY_UNKNOWN_CAPACITY`.
    UnknownCapacity,
    /// The battery reports relative units, not mWh.
    RelativeUnits,
    /// The structure could not be parsed.
    Unreadable,
} // End of enum WearUnknownReason.

/// The wear of one battery.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum BatteryWear {
    /// `1 - full / designed`, in percent with one decimal; negative when the full-charge
    /// capacity is above the designed one.
    Known {
        /// The wear in percent.
        percent: f64,
    },
    /// Not shown.
    Unknown {
        /// Why.
        reason: WearUnknownReason,
    },
} // End of enum BatteryWear.

/// One battery's figures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryReport {
    /// The battery's index.
    pub index: u32,
    /// The designed capacity (mWh unless relative), when readable.
    pub designed_capacity: Option<u32>,
    /// The full-charge capacity now, when readable.
    pub full_charged_capacity: Option<u32>,
    /// True when the capacities are relative units, not mWh.
    pub relative_units: bool,
    /// Charge cycles; `None` when the battery does not count them (0).
    pub cycle_count: Option<u32>,
    /// The chemistry code (for example `LION`), when printable ASCII.
    pub chemistry: Option<String>,
    /// The wear.
    pub wear: BatteryWear,
} // End of struct BatteryReport.

/// The machine's batteries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum BatteryHealth {
    /// No battery answered ("no battery").
    NoBattery {
        /// AC state.
        ac_line: AcLine,
    },
    /// One report per battery.
    Batteries {
        /// AC state.
        ac_line: AcLine,
        /// The batteries.
        batteries: Vec<BatteryReport>,
    },
} // End of enum BatteryHealth.

/// The health of every battery in `state`.
#[must_use]
pub fn battery_health(state: &PowerState) -> BatteryHealth {
    let has_batteries = !state.batteries.is_empty();

    if has_batteries {
        BatteryHealth::Batteries {
            ac_line: state.ac_line,
            batteries: state.batteries.iter().map(battery_report).collect(),
        }
    } else {
        BatteryHealth::NoBattery {
            ac_line: state.ac_line,
        }
    } // End of if has_batteries.
} // End of fn battery_health.

/// The report of one battery.
fn battery_report(reading: &BatteryReading) -> BatteryReport {
    match parse_information(&reading.information) {
        Err(_) => BatteryReport {
            index: reading.index,
            designed_capacity: None,
            full_charged_capacity: None,
            relative_units: false,
            cycle_count: None,
            chemistry: None,
            wear: BatteryWear::Unknown {
                reason: WearUnknownReason::Unreadable,
            },
        },
        Ok(information) => BatteryReport {
            index: reading.index,
            designed_capacity: known_capacity(information.designed_capacity),
            full_charged_capacity: known_capacity(information.full_charged_capacity),
            relative_units: is_relative(&information),
            cycle_count: (information.cycle_count != 0).then_some(information.cycle_count),
            chemistry: chemistry_text(information.chemistry),
            wear: wear_of(&information),
        },
    } // End of match parse_information.
} // End of fn battery_report.

/// A capacity unless it is the unknown marker.
fn known_capacity(value: u32) -> Option<u32> {
    let is_known = value != BATTERY_UNKNOWN_CAPACITY;

    is_known.then_some(value)
} // End of fn known_capacity.

/// True when the battery reports relative units.
fn is_relative(information: &BatteryInformation) -> bool {
    information.capabilities & BATTERY_CAPACITY_RELATIVE != 0
} // End of fn is_relative.

/// The wear of a parsed battery.
pub(crate) fn wear_of(information: &BatteryInformation) -> BatteryWear {
    let designed: u32 = information.designed_capacity;
    let full: u32 = information.full_charged_capacity;
    let is_unknown = designed == BATTERY_UNKNOWN_CAPACITY || full == BATTERY_UNKNOWN_CAPACITY;
    let is_zero = designed == 0;
    let is_relative = is_relative(information);

    if is_relative {
        unknown(WearUnknownReason::RelativeUnits)
    } else if is_unknown {
        unknown(WearUnknownReason::UnknownCapacity)
    } else if is_zero {
        unknown(WearUnknownReason::ZeroDesignedCapacity)
    } else {
        let ratio: f64 = f64::from(full) / f64::from(designed);
        let percent: f64 = ((1.0 - ratio) * 1000.0).round() / 10.0;

        BatteryWear::Known { percent }
    } // End of if is_relative.
} // End of fn wear_of.

/// An unknown wear.
fn unknown(reason: WearUnknownReason) -> BatteryWear {
    BatteryWear::Unknown { reason }
} // End of fn unknown.

/// The chemistry code when it is printable ASCII (trailing zeros and spaces dropped).
fn chemistry_text(code: [u8; 4]) -> Option<String> {
    let trimmed: Vec<u8> = code.iter().copied().take_while(|byte| *byte != 0).collect();
    let is_printable = !trimmed.is_empty() && trimmed.iter().all(u8::is_ascii_graphic);

    is_printable.then(|| String::from_utf8_lossy(&trimmed).into_owned())
} // End of fn chemistry_text.

#[cfg(test)]
mod tests {
    use super::*;

    fn information(designed: u32, full: u32, capabilities: u32) -> BatteryInformation {
        BatteryInformation {
            capabilities,
            technology: 1,
            chemistry: *b"LION",
            designed_capacity: designed,
            full_charged_capacity: full,
            default_alert1: 0,
            default_alert2: 0,
            critical_bias: 0,
            cycle_count: 0,
        }
    } // End of fn information.

    #[test]
    fn wear_is_one_minus_full_over_designed() {
        assert_eq!(
            wear_of(&information(50_000, 40_000, 0)),
            BatteryWear::Known { percent: 20.0 }
        );
        assert_eq!(
            wear_of(&information(50_000, 51_000, 0)),
            BatteryWear::Known { percent: -2.0 }
        );
    } // End of fn wear_is_one_minus_full_over_designed.

    #[test]
    fn wear_is_unknown_for_zero_unknown_or_relative_capacity() {
        assert_eq!(
            wear_of(&information(0, 40_000, 0)),
            unknown(WearUnknownReason::ZeroDesignedCapacity)
        );
        assert_eq!(
            wear_of(&information(BATTERY_UNKNOWN_CAPACITY, 40_000, 0)),
            unknown(WearUnknownReason::UnknownCapacity)
        );
        assert_eq!(
            wear_of(&information(50_000, BATTERY_UNKNOWN_CAPACITY, 0)),
            unknown(WearUnknownReason::UnknownCapacity)
        );
        assert_eq!(
            wear_of(&information(100, 90, BATTERY_CAPACITY_RELATIVE)),
            unknown(WearUnknownReason::RelativeUnits)
        );
    } // End of fn wear_is_unknown_for_zero_unknown_or_relative_capacity.

    #[test]
    fn chemistry_is_shown_only_when_printable() {
        assert_eq!(chemistry_text(*b"LION").as_deref(), Some("LION"));
        assert_eq!(chemistry_text(*b"Li\0\0").as_deref(), Some("Li"));
        assert_eq!(chemistry_text([0, 0, 0, 0]), None);
        assert_eq!(chemistry_text([0xFF, 0x41, 0, 0]), None);
    } // End of fn chemistry_is_shown_only_when_printable.
} // End of mod tests.
