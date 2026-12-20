//! The "keeps growing" test: the Theil-Sen slope (median of pairwise slopes) of commit charge
//! over the window, flagged only when the slope's lower bound is above zero, the estimated
//! growth exceeds a minimum size and the window has enough samples.
//!
//! Theil-Sen tolerates up to about 29.3% corrupted points, so one spike from a garbage
//! collector does not raise the flag, while least squares would. The lower bound is a low
//! percentile of the pairwise slopes, as the plan (C.7) prescribes: a sawtooth has many
//! negative pairwise slopes and stays unflagged; a steady grower has almost none.
//!
//! The exact computation is O(n^2) in time and memory, so inputs are capped at
//! [`MAX_TREND_POINTS`].

use crate::error::CoreError;

/// The most points [`theil_sen_slope`] and [`assess`] accept (about 523,000 pairwise slopes,
/// 4 MiB of `f64`).
pub const MAX_TREND_POINTS: usize = 1024;

/// Bytes per megabyte (decimal) in the plain-language rate.
const BYTES_PER_MB: f64 = 1_000_000.0;

/// Seconds per minute.
const SECONDS_PER_MINUTE: f64 = 60.0;

/// One observation: time in seconds since the sampler started, and a size in bytes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrendPoint {
    /// Seconds since the sampler started.
    pub seconds: f64,
    /// The observed size in bytes (commit charge for the growth test).
    pub bytes: f64,
} // End of struct TrendPoint.

/// Why a series could not be assessed.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum TrendError {
    /// More points than [`MAX_TREND_POINTS`].
    #[error("trend series has {count} points, more than the {max} accepted")]
    TooManyPoints {
        /// The number of points given.
        count: usize,
        /// The limit.
        max: usize,
    },
    /// A time or size is NaN or infinite.
    #[error("trend point {index} is not a finite number")]
    NonFinite {
        /// The index of the offending point.
        index: usize,
    },
} // End of enum TrendError.

/// Thresholds of the "keeps growing" flag.
///
/// The defaults are provisional starting values: the plan (C.7) calibrates them by measurement
/// on test children (steady grower, sawtooth, flat) and claims no default from literature.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrendConfig {
    /// The fewest samples a window needs before it can be flagged.
    min_samples: usize,
    /// The least estimated growth over the window, in bytes, that can be flagged.
    min_growth_bytes: u64,
    /// The share of pairwise slopes inside the slope interval; the lower bound is the
    /// `(1 - confidence) / 2` percentile.
    confidence: f64,
} // End of struct TrendConfig.

impl TrendConfig {
    /// Provisional default for [`TrendConfig::min_samples`].
    pub const DEFAULT_MIN_SAMPLES: usize = 10;
    /// Provisional default for [`TrendConfig::min_growth_bytes`]: 8 MiB over the window.
    pub const DEFAULT_MIN_GROWTH_BYTES: u64 = 8 * 1024 * 1024;
    /// Provisional default for [`TrendConfig::confidence`].
    pub const DEFAULT_CONFIDENCE: f64 = 0.90;

    /// Creates a validated configuration.
    ///
    /// # Errors
    ///
    /// [`CoreError::InvalidConfig`] when `min_samples` is below 3, `min_growth_bytes` is zero,
    /// or `confidence` is not strictly between 0 and 1.
    pub fn new(
        min_samples: usize,
        min_growth_bytes: u64,
        confidence: f64,
    ) -> Result<Self, CoreError> {
        validate_min_samples(min_samples)?;
        validate_min_growth(min_growth_bytes)?;
        validate_confidence(confidence)?;

        Ok(Self {
            min_samples,
            min_growth_bytes,
            confidence,
        })
    } // End of fn new.

    /// The fewest samples a window needs before it can be flagged.
    #[must_use]
    pub fn min_samples(&self) -> usize {
        self.min_samples
    } // End of fn min_samples.

    /// The least estimated growth over the window, in bytes, that can be flagged.
    #[must_use]
    pub fn min_growth_bytes(&self) -> u64 {
        self.min_growth_bytes
    } // End of fn min_growth_bytes.

    /// The share of pairwise slopes inside the slope interval.
    #[must_use]
    pub fn confidence(&self) -> f64 {
        self.confidence
    } // End of fn confidence.

    /// The percentile of pairwise slopes used as the interval's lower bound.
    #[must_use]
    pub fn lower_percentile(&self) -> f64 {
        (1.0 - self.confidence) / 2.0
    } // End of fn lower_percentile.
} // End of impl TrendConfig.

impl Default for TrendConfig {
    fn default() -> Self {
        Self {
            min_samples: Self::DEFAULT_MIN_SAMPLES,
            min_growth_bytes: Self::DEFAULT_MIN_GROWTH_BYTES,
            confidence: Self::DEFAULT_CONFIDENCE,
        }
    } // End of fn default.
} // End of impl Default for TrendConfig.

/// The outcome of the "keeps growing" test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrendVerdict {
    /// All three conditions hold: memory kept growing.
    KeepsGrowing,
    /// Fewer samples than [`TrendConfig::min_samples`], or no two samples at different times.
    NotEnoughSamples,
    /// The slope's lower bound is zero or below: no steady growth.
    NoSteadyGrowth,
    /// Steady, but the estimated growth over the window is below the minimum size.
    BelowMinimumGrowth,
} // End of enum TrendVerdict.

/// The result of assessing one series.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrendAssessment {
    /// The verdict.
    pub verdict: TrendVerdict,
    /// The number of points assessed.
    pub samples: usize,
    /// The Theil-Sen slope in bytes per second, when at least two points differ in time.
    pub slope_bytes_per_second: Option<f64>,
    /// The slope interval's lower bound in bytes per second, when computed.
    pub lower_bound_bytes_per_second: Option<f64>,
    /// Seconds between the earliest and the latest point.
    pub span_seconds: f64,
    /// The estimated growth over the span (slope times span), in bytes.
    pub growth_bytes: f64,
} // End of struct TrendAssessment.

impl TrendAssessment {
    /// True when the verdict is [`TrendVerdict::KeepsGrowing`].
    #[must_use]
    pub fn keeps_growing(&self) -> bool {
        self.verdict == TrendVerdict::KeepsGrowing
    } // End of fn keeps_growing.

    /// The span in whole minutes, rounded to the nearest minute.
    #[must_use]
    pub fn span_minutes(&self) -> u64 {
        let minutes: f64 = (self.span_seconds / SECONDS_PER_MINUTE).round();

        // A finite, non-negative f64 converts exactly up to u64::MAX; `as` saturates beyond it.
        minutes.max(0.0) as u64
    } // End of fn span_minutes.

    /// The slope in decimal megabytes per minute, when computed.
    #[must_use]
    pub fn megabytes_per_minute(&self) -> Option<f64> {
        self.slope_bytes_per_second
            .map(|slope| slope * SECONDS_PER_MINUTE / BYTES_PER_MB)
    } // End of fn megabytes_per_minute.
} // End of impl TrendAssessment.

/// The Theil-Sen slope: the median of the slopes of every pair of points at different times.
///
/// Returns `Ok(None)` when no two points differ in time.
///
/// # Errors
///
/// [`TrendError::TooManyPoints`] above [`MAX_TREND_POINTS`]; [`TrendError::NonFinite`] when a
/// coordinate is NaN or infinite.
pub fn theil_sen_slope(points: &[TrendPoint]) -> Result<Option<f64>, TrendError> {
    validate_points(points)?;

    let slopes: Vec<f64> = sorted_pairwise_slopes(points);

    Ok(median(&slopes))
} // End of fn theil_sen_slope.

/// Applies the "keeps growing" test to `points`.
///
/// # Errors
///
/// [`TrendError::TooManyPoints`] above [`MAX_TREND_POINTS`]; [`TrendError::NonFinite`] when a
/// coordinate is NaN or infinite.
pub fn assess(points: &[TrendPoint], config: &TrendConfig) -> Result<TrendAssessment, TrendError> {
    validate_points(points)?;

    let slopes: Vec<f64> = sorted_pairwise_slopes(points);
    let slope: Option<f64> = median(&slopes);
    let lower_bound: Option<f64> = percentile(&slopes, config.lower_percentile());
    let span_seconds: f64 = time_span(points);
    let growth_bytes: f64 = slope.map_or(0.0, |value| value * span_seconds);
    let verdict: TrendVerdict = decide(points.len(), lower_bound, growth_bytes, config);

    Ok(TrendAssessment {
        verdict,
        samples: points.len(),
        slope_bytes_per_second: slope,
        lower_bound_bytes_per_second: lower_bound,
        span_seconds,
        growth_bytes,
    })
} // End of fn assess.

/// Applies the three flag conditions in order.
fn decide(
    samples: usize,
    lower_bound: Option<f64>,
    growth_bytes: f64,
    config: &TrendConfig,
) -> TrendVerdict {
    let Some(lower) = lower_bound else {
        return TrendVerdict::NotEnoughSamples;
    }; // End of let-else lower.

    let has_enough_samples = samples >= config.min_samples;
    let is_steady = lower > 0.0;
    // u64 to f64 rounds above 2^53 bytes, far beyond any threshold in use.
    let min_growth: f64 = config.min_growth_bytes as f64;
    let is_large_enough = growth_bytes >= min_growth;

    if !has_enough_samples {
        TrendVerdict::NotEnoughSamples
    } else if !is_steady {
        TrendVerdict::NoSteadyGrowth
    } else if !is_large_enough {
        TrendVerdict::BelowMinimumGrowth
    } else {
        TrendVerdict::KeepsGrowing
    } // End of if has_enough_samples.
} // End of fn decide.

/// Refuses oversized or non-finite input.
fn validate_points(points: &[TrendPoint]) -> Result<(), TrendError> {
    let count: usize = points.len();
    let is_too_many = count > MAX_TREND_POINTS;

    if is_too_many {
        return Err(TrendError::TooManyPoints {
            count,
            max: MAX_TREND_POINTS,
        });
    } // End of if is_too_many.

    let non_finite: Option<usize> = points
        .iter()
        .position(|point| !(point.seconds.is_finite() && point.bytes.is_finite()));

    match non_finite {
        Some(index) => Err(TrendError::NonFinite { index }),
        None => Ok(()),
    } // End of match non_finite.
} // End of fn validate_points.

/// Every slope between two points at different times, sorted ascending.
fn sorted_pairwise_slopes(points: &[TrendPoint]) -> Vec<f64> {
    let count: usize = points.len();
    let pairs: usize = count.saturating_mul(count.saturating_sub(1)) / 2;
    let mut slopes: Vec<f64> = Vec::with_capacity(pairs);

    for (index, first) in points.iter().enumerate() {
        let later = points.iter().skip(index.saturating_add(1));

        slopes.extend(later.filter_map(|second| pair_slope(first, second)));
    } // End of for first.

    slopes.sort_unstable_by(f64::total_cmp);
    slopes
} // End of fn sorted_pairwise_slopes.

/// The slope between two points, or `None` when they share a time or the slope overflows.
fn pair_slope(first: &TrendPoint, second: &TrendPoint) -> Option<f64> {
    let run: f64 = second.seconds - first.seconds;
    let rise: f64 = second.bytes - first.bytes;
    let slope: f64 = rise / run;
    let is_usable = run != 0.0 && slope.is_finite();

    is_usable.then_some(slope)
} // End of fn pair_slope.

/// The median of sorted values, or `None` when empty.
fn median(sorted: &[f64]) -> Option<f64> {
    let count: usize = sorted.len();
    let middle: usize = count / 2;
    let is_even = count.is_multiple_of(2);
    let upper: f64 = *sorted.get(middle)?;

    if is_even {
        let lower: f64 = *sorted.get(middle.checked_sub(1)?)?;

        Some(lower / 2.0 + upper / 2.0)
    } else {
        Some(upper)
    } // End of if is_even.
} // End of fn median.

/// The value at `fraction` (0 to 1) of sorted values, by nearest lower rank; `None` when empty.
fn percentile(sorted: &[f64], fraction: f64) -> Option<f64> {
    let last_index: usize = sorted.len().checked_sub(1)?;
    // Both factors are finite and non-negative, so the product is too; `as` floors it.
    let rank: usize = (fraction.clamp(0.0, 1.0) * last_index as f64).floor() as usize;

    sorted.get(rank.min(last_index)).copied()
} // End of fn percentile.

/// Seconds between the earliest and the latest point (0 when fewer than two).
fn time_span(points: &[TrendPoint]) -> f64 {
    let earliest: f64 = points
        .iter()
        .map(|point| point.seconds)
        .fold(f64::INFINITY, f64::min);
    let latest: f64 = points
        .iter()
        .map(|point| point.seconds)
        .fold(f64::NEG_INFINITY, f64::max);
    let span: f64 = latest - earliest;

    if span.is_finite() { span.max(0.0) } else { 0.0 }
} // End of fn time_span.

/// Refuses fewer than 3 samples: no interval is meaningful below that.
fn validate_min_samples(min_samples: usize) -> Result<(), CoreError> {
    let is_too_few = min_samples < 3;

    if is_too_few {
        return Err(invalid("trend.min_samples", "must be at least 3"));
    } // End of if is_too_few.

    Ok(())
} // End of fn validate_min_samples.

/// Refuses a zero minimum growth, which would flag any positive noise.
fn validate_min_growth(min_growth_bytes: u64) -> Result<(), CoreError> {
    let is_zero = min_growth_bytes == 0;

    if is_zero {
        return Err(invalid("trend.min_growth_bytes", "must be above zero"));
    } // End of if is_zero.

    Ok(())
} // End of fn validate_min_growth.

/// Refuses a confidence outside the open interval (0, 1).
fn validate_confidence(confidence: f64) -> Result<(), CoreError> {
    let is_in_range = confidence > 0.0 && confidence < 1.0;

    if !is_in_range {
        return Err(invalid(
            "trend.confidence",
            "must be strictly between 0 and 1",
        ));
    } // End of if is_in_range.

    Ok(())
} // End of fn validate_confidence.

/// Builds an invalid-configuration error.
fn invalid(field: &'static str, reason: &str) -> CoreError {
    let reason: String = reason.to_owned();

    CoreError::InvalidConfig { field, reason }
} // End of fn invalid.

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: f64 = 1024.0 * 1024.0;

    fn series(values: impl IntoIterator<Item = f64>) -> Vec<TrendPoint> {
        values
            .into_iter()
            .enumerate()
            .map(|(index, bytes)| TrendPoint {
                seconds: index as f64 * 2.0,
                bytes,
            })
            .collect()
    }

    #[test]
    fn flat_series_has_zero_slope_and_no_flag() {
        let points = series(std::iter::repeat_n(100.0 * MIB, 30));
        let result = assess(&points, &TrendConfig::default()).unwrap();

        assert_eq!(result.slope_bytes_per_second, Some(0.0));
        assert_eq!(result.verdict, TrendVerdict::NoSteadyGrowth);
    }

    #[test]
    fn linear_series_gives_its_slope_and_is_flagged() {
        let points = series((0..30).map(|index| 100.0 * MIB + f64::from(index) * MIB));
        let result = assess(&points, &TrendConfig::default()).unwrap();

        assert!((result.slope_bytes_per_second.unwrap() - MIB / 2.0).abs() < 1e-6);
        assert!(result.keeps_growing());
        assert_eq!(result.span_minutes(), 1);
    }

    #[test]
    fn sawtooth_is_not_flagged() {
        let points = series((0..60).map(|index| 100.0 * MIB + f64::from(index % 6) * 20.0 * MIB));
        let result = assess(&points, &TrendConfig::default()).unwrap();

        assert!(!result.keeps_growing(), "{result:?}");
    }

    #[test]
    fn single_spike_does_not_raise_the_flag() {
        let mut values: Vec<f64> = vec![100.0 * MIB; 30];
        values[15] = 900.0 * MIB;
        let result = assess(&series(values), &TrendConfig::default()).unwrap();

        assert_eq!(result.slope_bytes_per_second, Some(0.0));
        assert!(!result.keeps_growing());
    }

    #[test]
    fn too_few_samples_or_small_growth_are_not_flagged() {
        let short = series((0..5).map(|index| f64::from(index) * 100.0 * MIB));
        let small = series((0..30).map(|index| f64::from(index) * 1024.0));
        let config = TrendConfig::default();

        assert_eq!(
            assess(&short, &config).unwrap().verdict,
            TrendVerdict::NotEnoughSamples
        );
        assert_eq!(
            assess(&small, &config).unwrap().verdict,
            TrendVerdict::BelowMinimumGrowth
        );
        assert_eq!(
            assess(&[], &config).unwrap().verdict,
            TrendVerdict::NotEnoughSamples
        );
    }

    #[test]
    fn rejects_bad_input_and_bad_config() {
        let too_many = series(std::iter::repeat_n(1.0, MAX_TREND_POINTS + 1));
        let nan = series([1.0, f64::NAN]);

        assert!(matches!(
            theil_sen_slope(&too_many),
            Err(TrendError::TooManyPoints { .. })
        ));
        assert_eq!(
            theil_sen_slope(&nan),
            Err(TrendError::NonFinite { index: 1 })
        );
        assert!(TrendConfig::new(2, 1, 0.9).is_err());
        assert!(TrendConfig::new(3, 0, 0.9).is_err());
        assert!(TrendConfig::new(3, 1, 1.0).is_err());
        assert!(TrendConfig::new(3, 1, 0.5).is_ok());
    }

    #[test]
    fn same_time_points_give_no_slope() {
        let points = [
            TrendPoint {
                seconds: 1.0,
                bytes: 1.0,
            },
            TrendPoint {
                seconds: 1.0,
                bytes: 5.0,
            },
        ];

        assert_eq!(theil_sen_slope(&points), Ok(None));
    }
} // End of mod tests.
