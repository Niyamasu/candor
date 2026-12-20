//! Watches a streaming recovery session (block reads, MFT metadata) from a second thread.
//!
//! The helper holds a raw read handle while it serves, so it must not outlive the reason it
//! runs. The watcher fires the session's cancel token when Candor's end of the pipe closes,
//! and also after [`IDLE_LIMIT`] with no request received or frame sent: a peer that stays
//! connected but silent (or stops reading, leaving a send blocked) then has its blocked pipe
//! I/O interrupted, again on every pass until the session ends, so the serve loop always
//! returns and the elevated process exits.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use candor_os::CancelToken;

/// How long a session may go without a request or a sent frame before it is ended.
pub const IDLE_LIMIT: Duration = Duration::from_secs(10 * 60);

/// How often the watcher looks at the peer and the idle time.
const WATCH_INTERVAL: Duration = Duration::from_millis(200);

/// The far end of a watched session.
pub trait WatchedPeer: Sync {
    /// True once the peer's end of the channel is closed.
    fn is_gone(&self) -> bool;

    /// Makes any blocked read or write on the channel return.
    fn interrupt(&self);
} // End of trait WatchedPeer.

#[cfg(windows)]
impl WatchedPeer for candor_os_windows::pipe::PipeClient {
    fn is_gone(&self) -> bool {
        self.is_server_gone()
    } // End of fn is_gone.

    fn interrupt(&self) {
        self.interrupt_io();
    } // End of fn interrupt.
} // End of impl WatchedPeer for PipeClient.

/// Why the watcher stopped the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchEnd {
    /// The work finished first.
    Finished,
    /// The peer closed its end.
    PeerGone,
    /// No activity for the idle limit.
    Idle,
} // End of enum WatchEnd.

/// The shared state of one watched session.
#[derive(Debug)]
pub struct SessionWatch {
    /// Fired when the session must stop.
    cancel: CancelToken,
    /// Set once the work has finished.
    finished: AtomicBool,
    /// When the watch started.
    started: Instant,
    /// Milliseconds after `started` of the last activity.
    last_activity_ms: AtomicU64,
    /// The idle limit.
    idle_limit: Duration,
} // End of struct SessionWatch.

impl SessionWatch {
    /// A watch that ends the session after `idle_limit` without activity.
    #[must_use]
    pub fn new(idle_limit: Duration) -> Self {
        Self {
            cancel: CancelToken::new(),
            finished: AtomicBool::new(false),
            started: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            idle_limit,
        }
    } // End of fn new.

    /// The token the serving loop checks.
    #[must_use]
    pub fn cancel_token(&self) -> &CancelToken {
        &self.cancel
    } // End of fn cancel_token.

    /// Records activity now (a request received or a frame sent).
    pub fn touch(&self) {
        let now_ms: u64 = self.elapsed_ms();

        // Relaxed: the value is a timestamp read only by the watcher's idle check; no other
        // memory is published through it.
        self.last_activity_ms.store(now_ms, Ordering::Relaxed);
    } // End of fn touch.

    /// Marks the work finished; the watcher returns at its next pass.
    pub fn finish(&self) {
        // Release pairs with the watcher's Acquire load; the flag only ends its loop.
        self.finished.store(true, Ordering::Release);
    } // End of fn finish.

    /// Watches `peer` until the work finishes; fires the cancel token when the peer is gone or
    /// the session is idle, and then keeps interrupting blocked I/O until the work returns.
    pub fn run(&self, peer: &dyn WatchedPeer) -> WatchEnd {
        let mut stopped: Option<WatchEnd> = None;

        while self.is_running() {
            let reason: Option<WatchEnd> = stopped.or_else(|| self.stop_reason(peer));

            if let Some(end) = reason {
                self.cancel.cancel();
                peer.interrupt();
                stopped = Some(end);
            } // End of if let Some end.

            std::thread::sleep(WATCH_INTERVAL);
        } // End of while is_running.

        stopped.unwrap_or(WatchEnd::Finished)
    } // End of fn run.

    /// Why the session must stop now, if it must.
    fn stop_reason(&self, peer: &dyn WatchedPeer) -> Option<WatchEnd> {
        let is_gone = peer.is_gone();
        let is_idle = self.idle_for() > self.idle_limit;

        if is_gone {
            Some(WatchEnd::PeerGone)
        } else if is_idle {
            Some(WatchEnd::Idle)
        } else {
            None
        } // End of if is_gone.
    } // End of fn stop_reason.

    /// True while the work has not finished.
    fn is_running(&self) -> bool {
        !self.finished.load(Ordering::Acquire)
    } // End of fn is_running.

    /// The time since the last activity (or the start).
    fn idle_for(&self) -> Duration {
        let last_ms: u64 = self.last_activity_ms.load(Ordering::Relaxed);
        let idle_ms: u64 = self.elapsed_ms().saturating_sub(last_ms);

        Duration::from_millis(idle_ms)
    } // End of fn idle_for.

    /// Milliseconds since the watch started (saturating).
    fn elapsed_ms(&self) -> u64 {
        let elapsed: Duration = self.started.elapsed();

        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
    } // End of fn elapsed_ms.
} // End of impl SessionWatch.

/// Runs `work` while a watcher thread watches `peer`; returns the work's result once both have
/// ended.
pub fn run_watched<T, F>(peer: &dyn WatchedPeer, idle_limit: Duration, work: F) -> T
where
    F: FnOnce(&SessionWatch) -> T,
{
    let watch = SessionWatch::new(idle_limit);

    std::thread::scope(|scope| {
        scope.spawn(|| watch.run(peer));

        let result: T = work(&watch);

        watch.finish();
        result
    }) // End of scope watcher.
} // End of fn run_watched.

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct FakePeer {
        gone: AtomicBool,
        interrupts: AtomicUsize,
    }

    impl WatchedPeer for FakePeer {
        fn is_gone(&self) -> bool {
            self.gone.load(Ordering::SeqCst)
        }

        fn interrupt(&self) {
            self.interrupts.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Waits up to 5 s for the token to fire.
    fn wait_for_cancel(watch: &SessionWatch) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if watch.cancel_token().is_cancelled() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn an_idle_session_is_cancelled_and_its_io_interrupted() {
        let peer = FakePeer::default();
        let fired = run_watched(&peer, Duration::from_millis(50), wait_for_cancel);

        assert!(fired);
        assert!(peer.interrupts.load(Ordering::SeqCst) >= 1);
    }

    #[test]
    fn a_session_whose_peer_left_is_cancelled() {
        let peer = FakePeer::default();
        peer.gone.store(true, Ordering::SeqCst);

        let fired = run_watched(&peer, IDLE_LIMIT, wait_for_cancel);

        assert!(fired);
    }

    #[test]
    fn an_active_session_is_never_cancelled() {
        let peer = FakePeer::default();
        let cancelled = run_watched(&peer, Duration::from_millis(400), |watch| {
            for _ in 0..10 {
                watch.touch();
                std::thread::sleep(Duration::from_millis(60));
            }
            watch.cancel_token().is_cancelled()
        });

        assert!(!cancelled);
        assert_eq!(peer.interrupts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_watcher_reports_why_it_stopped() {
        let peer = FakePeer::default();
        let watch = SessionWatch::new(Duration::from_millis(30));
        let end = std::thread::scope(|scope| {
            let handle = scope.spawn(|| watch.run(&peer));
            assert!(wait_for_cancel(&watch));
            watch.finish();
            handle.join().unwrap()
        });

        assert_eq!(end, WatchEnd::Idle);
    }
} // End of mod tests.
