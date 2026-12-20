//! The free-space trend (PLAN.md F.1 "Free-space trend"): a least-squares line through one
//! volume's (time, free bytes) samples. "Days until full" is shown only with enough samples
//! over enough days and a good fit; otherwise only the series is shown.
//!
//! Design parameters ([`DEFAULT_TREND_PARAMETERS`]): at least 5 samples, spanning at least 7
//! days, with R² of at least 0.8. Only one sample per day counts (the day's last), so many
//! runs on one day weigh as one point: five runs in a minute plus one a week later are two
//! points, not six. Fewer samples or a shorter span make a line through noise;
//! a lower R² means the free space does not move along a line (cleanups, large downloads), so
//! a date would be invented.

use std::collections::BTreeMap;

use candor_os::FileTime;
use serde::{Deserialize, Serialize};

/// FILETIME ticks (100 ns) per day.
const TICKS_PER_DAY: f64 = 864_000_000_000.0;

/// FILETIME ticks per day, for grouping samples by day.
const TICKS_PER_DAY_WHOLE: u64 = 864_000_000_000;

/// One stored free-space sample.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FreeSpaceSample {
    /// The volume's stable id (the `VolumeInfo::id` text).
    pub volume_id: String,
    /// When it was taken.
    pub sampled_at: FileTime,
    /// Free bytes.
    pub free_bytes: u64,
    /// Total bytes.
    pub total_bytes: u64,
} // End of struct FreeSpaceSample.

/// The thresholds that decide whether "days until full" is shown.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TrendParameters {
    /// The fewest samples.
    pub min_samples: usize,
    /// The shortest span from first to last sample, in days.
    pub min_span_days: f64,
    /// The lowest coefficient of determination.
    pub min_r_squared: f64,
} // End of struct TrendParameters.

/// The design parameters Candor uses.
pub const DEFAULT_TREND_PARAMETERS: TrendParameters = TrendParameters {
    min_samples: 5,
    min_span_days: 7.0,
    min_r_squared: 0.8,
};

/// What the samples show.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum FreeSpaceTrend {
    /// Too few samples or too short a span: the series only.
    NotEnoughData {
        /// The days with a sample (one point per day).
        samples: u64,
        /// Days from the first to the last sample.
        span_days: f64,
    },
    /// The points do not follow a line well enough: the series only.
    PoorFit {
        /// The fitted change of free space per day (negative = shrinking).
        bytes_per_day: f64,
        /// The coefficient of determination.
        r_squared: f64,
    },
    /// Free space is not shrinking.
    NotShrinking {
        /// The fitted change of free space per day.
        bytes_per_day: f64,
        /// The coefficient of determination; `None` when free space never changed.
        r_squared: Option<f64>,
    },
    /// Free space shrinks along a line.
    DaysUntilFull {
        /// Days from the last sample until the line reaches zero free bytes.
        days: f64,
        /// The fitted change of free space per day.
        bytes_per_day: f64,
        /// The coefficient of determination.
        r_squared: f64,
    },
} // End of enum FreeSpaceTrend.

/// The sums of a least-squares fit.
struct Fit {
    /// The slope in bytes per day.
    slope: f64,
    /// The fitted free bytes at the last sample.
    fitted_last: f64,
    /// R², or `None` when every free value is the same.
    r_squared: Option<f64>,
} // End of struct Fit.

/// Fits the trend of one volume's `samples` (any order).
#[must_use]
pub fn free_space_trend(
    samples: &[FreeSpaceSample],
    parameters: &TrendParameters,
) -> FreeSpaceTrend {
    let points: Vec<(f64, f64)> = points_of(samples);
    let span_days: f64 = points.last().map_or(0.0, |(day, _)| *day);
    let has_enough = points.len() >= parameters.min_samples
        && span_days >= parameters.min_span_days
        && span_days > 0.0;

    if !has_enough {
        return FreeSpaceTrend::NotEnoughData {
            samples: u64::try_from(points.len()).unwrap_or(u64::MAX),
            span_days: round_to(span_days, 100.0),
        };
    } // End of if not has_enough.

    let fit: Fit = least_squares(&points);

    trend_of(&fit, parameters)
} // End of fn free_space_trend.

/// The trend of a fit.
fn trend_of(fit: &Fit, parameters: &TrendParameters) -> FreeSpaceTrend {
    let bytes_per_day: f64 = fit.slope.round();
    let is_shrinking = fit.slope < 0.0;

    match fit.r_squared {
        Some(r_squared) if !is_shrinking => FreeSpaceTrend::NotShrinking {
            bytes_per_day,
            r_squared: Some(round_to(r_squared, 10_000.0)),
        },
        None => FreeSpaceTrend::NotShrinking {
            bytes_per_day,
            r_squared: None,
        },
        Some(r_squared) if r_squared < parameters.min_r_squared => FreeSpaceTrend::PoorFit {
            bytes_per_day,
            r_squared: round_to(r_squared, 10_000.0),
        },
        Some(r_squared) => {
            let days: f64 = (fit.fitted_last / -fit.slope).max(0.0);

            FreeSpaceTrend::DaysUntilFull {
                days: round_to(days, 100.0),
                bytes_per_day,
                r_squared: round_to(r_squared, 10_000.0),
            }
        }
    } // End of match r_squared.
} // End of fn trend_of.

/// (days since the first sample, free bytes), sorted by time, one point per day: the last
/// sample of each day since the first.
fn points_of(samples: &[FreeSpaceSample]) -> Vec<(f64, f64)> {
    let mut sorted: Vec<&FreeSpaceSample> = samples.iter().collect();

    sorted.sort_by_key(|sample| sample.sampled_at);

    let first: u64 = sorted.first().map_or(0, |sample| sample.sampled_at.0);
    let mut daily: BTreeMap<u64, &FreeSpaceSample> = BTreeMap::new();

    for sample in sorted {
        let day: u64 = sample.sampled_at.0.saturating_sub(first) / TICKS_PER_DAY_WHOLE;

        // Later samples of the same day replace earlier ones (sorted by time).
        daily.insert(day, sample);
    } // End of for sample.

    daily
        .values()
        .map(|sample| {
            let ticks: u64 = sample.sampled_at.0.saturating_sub(first);
            // Precision loss above 2^53 bytes or ticks is far below what the trend shows.
            let point: (f64, f64) = (ticks as f64 / TICKS_PER_DAY, sample.free_bytes as f64);

            point
        })
        .collect()
} // End of fn points_of.

/// The least-squares line through `points` (at least two distinct days).
fn least_squares(points: &[(f64, f64)]) -> Fit {
    // A sample count fits an f64 exactly.
    let count: f64 = points.len() as f64;
    let mean_x: f64 = points.iter().map(|(x, _)| x).sum::<f64>() / count;
    let mean_y: f64 = points.iter().map(|(_, y)| y).sum::<f64>() / count;
    let sxx: f64 = points.iter().map(|(x, _)| (x - mean_x).powi(2)).sum();
    let syy: f64 = points.iter().map(|(_, y)| (y - mean_y).powi(2)).sum();
    let sxy: f64 = points
        .iter()
        .map(|(x, y)| (x - mean_x) * (y - mean_y))
        .sum();
    let slope: f64 = sxy / sxx;
    let last_x: f64 = points.last().map_or(mean_x, |(x, _)| *x);
    let has_variation = syy > 0.0;
    let r_squared: Option<f64> = has_variation.then(|| (sxy * sxy) / (sxx * syy));

    Fit {
        slope,
        fitted_last: mean_y + slope * (last_x - mean_x),
        r_squared,
    }
} // End of fn least_squares.

/// `value` rounded to `1 / scale`.
fn round_to(value: f64, scale: f64) -> f64 {
    (value * scale).round() / scale
} // End of fn round_to.

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 864_000_000_000;

    fn series(free: &[u64]) -> Vec<FreeSpaceSample> {
        free.iter()
            .zip(0_u64..)
            .map(|(bytes, day)| FreeSpaceSample {
                volume_id: "v1".to_owned(),
                sampled_at: FileTime(day * DAY),
                free_bytes: *bytes,
                total_bytes: 1_000_000,
            })
            .collect()
    } // End of fn series.

    #[test]
    fn a_steady_decline_gives_days_until_full() {
        let samples = series(&[1000, 900, 800, 700, 600, 500, 400, 300]);

        assert_eq!(
            free_space_trend(&samples, &DEFAULT_TREND_PARAMETERS),
            FreeSpaceTrend::DaysUntilFull {
                days: 3.0,
                bytes_per_day: -100.0,
                r_squared: 1.0
            }
        );
    } // End of fn a_steady_decline_gives_days_until_full.

    #[test]
    fn samples_clustered_on_one_day_count_as_one_point() {
        let mut samples: Vec<FreeSpaceSample> = (0_u64..5)
            .map(|minute| FreeSpaceSample {
                volume_id: "v1".to_owned(),
                sampled_at: FileTime(minute * 600_000_000),
                free_bytes: 1000 - minute,
                total_bytes: 1_000_000,
            })
            .collect();

        samples.push(FreeSpaceSample {
            volume_id: "v1".to_owned(),
            sampled_at: FileTime(8 * DAY),
            free_bytes: 500,
            total_bytes: 1_000_000,
        });

        assert!(matches!(
            free_space_trend(&samples, &DEFAULT_TREND_PARAMETERS),
            FreeSpaceTrend::NotEnoughData { samples: 2, .. }
        ));
    } // End of fn samples_clustered_on_one_day_count_as_one_point.

    #[test]
    fn too_few_samples_or_days_give_the_series_only() {
        let few = series(&[1000, 900, 800]);
        let short: Vec<FreeSpaceSample> = series(&[1000, 900, 800, 700, 600, 500]);

        assert!(matches!(
            free_space_trend(&few, &DEFAULT_TREND_PARAMETERS),
            FreeSpaceTrend::NotEnoughData { samples: 3, .. }
        ));
        assert!(matches!(
            free_space_trend(&short, &DEFAULT_TREND_PARAMETERS),
            FreeSpaceTrend::NotEnoughData { samples: 6, span_days, .. } if span_days < 7.0
        ));
        assert!(matches!(
            free_space_trend(&[], &DEFAULT_TREND_PARAMETERS),
            FreeSpaceTrend::NotEnoughData { samples: 0, .. }
        ));
    } // End of fn too_few_samples_or_days_give_the_series_only.

    #[test]
    fn a_noisy_series_is_a_poor_fit() {
        let samples = series(&[1000, 200, 900, 100, 950, 150, 800, 120]);

        assert!(matches!(
            free_space_trend(&samples, &DEFAULT_TREND_PARAMETERS),
            FreeSpaceTrend::PoorFit { r_squared, .. } if r_squared < 0.8
        ));
    } // End of fn a_noisy_series_is_a_poor_fit.

    #[test]
    fn growing_or_constant_free_space_is_not_shrinking() {
        let growing = series(&[100, 200, 300, 400, 500, 600, 700, 800]);
        let constant = series(&[500; 8]);

        assert!(matches!(
            free_space_trend(&growing, &DEFAULT_TREND_PARAMETERS),
            FreeSpaceTrend::NotShrinking { .. }
        ));
        assert_eq!(
            free_space_trend(&constant, &DEFAULT_TREND_PARAMETERS),
            FreeSpaceTrend::NotShrinking {
                bytes_per_day: 0.0,
                r_squared: None
            }
        );
    } // End of fn growing_or_constant_free_space_is_not_shrinking.
} // End of mod tests.
