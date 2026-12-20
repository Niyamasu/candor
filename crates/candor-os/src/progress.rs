//! Progress reporting shared by scans, hashing and sampling.
//!
//! Work threads call [`ProgressSink::report`]; the UI thread reads events from a channel.
//! [`ChannelProgress`] throttles events and never blocks the reporting thread: a full channel
//! drops the event instead, because a later event supersedes it.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The stage a long operation is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProgressStage {
    /// Enumerating directories.
    Scanning,
    /// Hashing candidate duplicates.
    Hashing,
    /// Reading shortcut files and probing their targets.
    CheckingShortcuts,
    /// Sampling processes and system totals.
    Sampling,
    /// The operation ended (completed, cancelled or failed).
    Finished,
} // End of enum ProgressStage.

/// One progress update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressEvent {
    /// The current stage.
    pub stage: ProgressStage,
    /// Units of work done so far in this stage (entries, files, samples).
    pub done: u64,
    /// Total units when known in advance.
    pub total: Option<u64>,
    /// Bytes seen so far in this stage.
    pub bytes: u64,
    /// The item being worked on, when there is one.
    pub current: Option<PathBuf>,
} // End of struct ProgressEvent.

/// Receives progress events from work threads.
pub trait ProgressSink: Send + Sync {
    /// Reports one event. Must return quickly and must never block the caller.
    fn report(&self, event: ProgressEvent);
} // End of trait ProgressSink.

/// A sink that discards every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullProgress;

impl ProgressSink for NullProgress {
    fn report(&self, _event: ProgressEvent) {}
} // End of impl ProgressSink for NullProgress.

/// A throttled sink that forwards events over a bounded `std::sync::mpsc` channel.
///
/// Events of the same stage closer together than the interval are dropped; a change of stage
/// and every [`ProgressStage::Finished`] event pass the throttle.
#[derive(Debug)]
pub struct ChannelProgress {
    sender: SyncSender<ProgressEvent>,
    interval: Duration,
    last_sent: Mutex<Option<(Instant, ProgressStage)>>,
} // End of struct ChannelProgress.

impl ChannelProgress {
    /// Creates the sink and the receiver the UI thread reads.
    ///
    /// `capacity` bounds the channel (at least 1); `interval` is the minimum time between two
    /// events of the same stage.
    #[must_use]
    pub fn new(capacity: usize, interval: Duration) -> (Self, Receiver<ProgressEvent>) {
        let bounded_capacity: usize = capacity.max(1);
        let (sender, receiver) = sync_channel::<ProgressEvent>(bounded_capacity);
        let sink = Self {
            sender,
            interval,
            last_sent: Mutex::new(None),
        };

        (sink, receiver)
    } // End of fn new.

    /// Decides whether `event` passes the throttle and records it as sent when it does.
    fn should_send(&self, event: &ProgressEvent, now: Instant) -> bool {
        // A poisoned lock only means another reporter panicked; the timestamp is still valid.
        let mut last_sent = self
            .last_sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let is_final = event.stage == ProgressStage::Finished;
        let is_due = match *last_sent {
            Some((sent_at, stage)) => {
                stage != event.stage || now.saturating_duration_since(sent_at) >= self.interval
            }
            None => true,
        }; // End of match last_sent.
        let should_send = is_final || is_due;

        if should_send {
            *last_sent = Some((now, event.stage));
        } // End of if should_send.

        should_send
    } // End of fn should_send.
} // End of impl ChannelProgress.

impl ProgressSink for ChannelProgress {
    fn report(&self, event: ProgressEvent) {
        let now = Instant::now();
        let should_send = self.should_send(&event, now);

        if should_send {
            match self.sender.try_send(event) {
                // A full channel drops this event: the next one supersedes it. That includes
                // the Finished event, so Finished is best-effort: a consumer learns that the
                // work ended from the work's own result, never from this channel (a blocking
                // send here could stall the worker on a consumer that stopped reading). A
                // closed channel means nobody listens any more; the work itself goes on.
                Ok(()) | Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {}
            } // End of match try_send.
        } // End of if should_send.
    } // End of fn report.
} // End of impl ProgressSink for ChannelProgress.

#[cfg(test)]
mod tests {
    use super::*;

    fn event(stage: ProgressStage, done: u64) -> ProgressEvent {
        ProgressEvent {
            stage,
            done,
            total: None,
            bytes: 0,
            current: None,
        }
    } // End of fn event.

    #[test]
    fn throttle_drops_close_events_of_one_stage() {
        let (sink, receiver) = ChannelProgress::new(16, Duration::from_secs(3600));

        sink.report(event(ProgressStage::Scanning, 1));
        sink.report(event(ProgressStage::Scanning, 2));
        sink.report(event(ProgressStage::Hashing, 3));
        sink.report(event(ProgressStage::Finished, 4));

        let received: Vec<u64> = receiver.try_iter().map(|item| item.done).collect();

        assert_eq!(received, vec![1, 3, 4]);
    } // End of fn throttle_drops_close_events_of_one_stage.

    #[test]
    fn full_channel_never_blocks_the_reporter() {
        let (sink, receiver) = ChannelProgress::new(1, Duration::ZERO);

        sink.report(event(ProgressStage::Scanning, 1));
        sink.report(event(ProgressStage::Scanning, 2));

        let received: Vec<u64> = receiver.try_iter().map(|item| item.done).collect();

        assert_eq!(received, vec![1]);
    } // End of fn full_channel_never_blocks_the_reporter.

    #[test]
    fn closed_channel_is_ignored() {
        let (sink, receiver) = ChannelProgress::new(1, Duration::ZERO);

        drop(receiver);
        sink.report(event(ProgressStage::Finished, 1));
    } // End of fn closed_channel_is_ignored.
} // End of mod tests.
