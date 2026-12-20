//! The cloneable cancellation token checked between entries, samples and plan items.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Returned by [`CancelToken::check`] once the token is cancelled or its deadline has passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("operation cancelled")]
pub struct Cancelled;

/// A cloneable cancellation flag with an optional deadline.
///
/// Clones share one flag: cancelling any clone cancels them all. Long operations call
/// [`CancelToken::check`] between units of work (directory entries, samples, plan items).
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
    deadline: Option<Instant>,
} // End of struct CancelToken.

impl CancelToken {
    /// Creates a token that is not cancelled and has no deadline.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Returns a clone sharing this token's flag that also expires at `deadline`.
    #[must_use]
    pub fn with_deadline(&self, deadline: Instant) -> Self {
        let flag: Arc<AtomicBool> = Arc::clone(&self.flag);

        Self {
            flag,
            deadline: Some(deadline),
        }
    } // End of fn with_deadline.

    /// Cancels this token and every clone of it.
    pub fn cancel(&self) {
        // Release pairs with the Acquire load in is_cancelled, so work done before the
        // cancel is visible to the thread that observes it.
        self.flag.store(true, Ordering::Release);
    } // End of fn cancel.

    /// True once [`CancelToken::cancel`] was called on any clone or the deadline has passed.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        let is_flagged = self.flag.load(Ordering::Acquire);
        let is_past_deadline = self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline);

        is_flagged || is_past_deadline
    } // End of fn is_cancelled.

    /// Returns `Err(Cancelled)` once the token is cancelled, so callers can use `?`.
    ///
    /// # Errors
    ///
    /// [`Cancelled`] when the token was cancelled or its deadline has passed.
    pub fn check(&self) -> Result<(), Cancelled> {
        let is_cancelled = self.is_cancelled();

        if is_cancelled {
            return Err(Cancelled);
        } // End of if is_cancelled.

        Ok(())
    } // End of fn check.
} // End of impl CancelToken.

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn cancelling_a_clone_cancels_the_original() {
        let token = CancelToken::new();
        let clone = token.clone();

        clone.cancel();

        assert!(token.is_cancelled());
        assert_eq!(token.check(), Err(Cancelled));
    } // End of fn cancelling_a_clone_cancels_the_original.

    #[test]
    fn past_deadline_cancels_without_a_call() {
        let token = CancelToken::new();
        let past = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let expired = token.with_deadline(past);

        assert!(expired.is_cancelled());
        assert!(!token.is_cancelled());
    } // End of fn past_deadline_cancels_without_a_call.

    #[test]
    fn fresh_token_passes_check() {
        let token = CancelToken::new();

        assert_eq!(token.check(), Ok(()));
    } // End of fn fresh_token_passes_check.
} // End of mod tests.
