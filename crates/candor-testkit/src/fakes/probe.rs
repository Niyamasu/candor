//! [`FakeProbe`]: a [`PathProbe`] answering from a map; unknown paths are missing.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use candor_os::{OsError, OsErrorKind, OsOperation, OsTarget, PathProbe, PathState};

/// Path states held in memory.
#[derive(Debug, Clone, Default)]
pub struct FakeProbe {
    states: HashMap<PathBuf, PathState>,
    failures: HashMap<PathBuf, OsErrorKind>,
} // End of struct FakeProbe.

impl FakeProbe {
    /// Creates a fake where every path is missing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Sets the state returned for `path`.
    pub fn set(&mut self, path: impl Into<PathBuf>, state: PathState) -> &mut Self {
        self.states.insert(path.into(), state);
        self
    } // End of fn set.

    /// Makes probing `path` fail with `kind`.
    pub fn fail(&mut self, path: impl Into<PathBuf>, kind: OsErrorKind) -> &mut Self {
        self.failures.insert(path.into(), kind);
        self
    } // End of fn fail.
} // End of impl FakeProbe.

impl PathProbe for FakeProbe {
    fn path_state(&self, path: &Path) -> Result<PathState, OsError> {
        if let Some(kind) = self.failures.get(path) {
            let target = OsTarget::Path(path.to_path_buf());

            return Err(OsError::new(OsOperation::ProbePath, target, *kind));
        } // End of if let kind.

        let state: PathState = self.states.get(path).copied().unwrap_or(PathState::Missing);

        Ok(state)
    } // End of fn path_state.
} // End of impl PathProbe for FakeProbe.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::{FileAttributes, MediaKind};

    #[test]
    fn states_failures_and_default_missing() {
        let mut probe = FakeProbe::new();
        probe
            .set(
                "R:\\here.txt",
                PathState::Present(FileAttributes::default()),
            )
            .set(
                "U:\\usb.txt",
                PathState::NotFixedLocal(MediaKind::Removable),
            )
            .fail("R:\\denied\\x", OsErrorKind::AccessDenied);

        assert!(matches!(
            probe.path_state(Path::new("R:\\here.txt")),
            Ok(PathState::Present(_))
        ));
        assert_eq!(
            probe.path_state(Path::new("R:\\gone.txt")).unwrap(),
            PathState::Missing
        );
        assert_eq!(
            probe
                .path_state(Path::new("R:\\denied\\x"))
                .unwrap_err()
                .kind(),
            OsErrorKind::AccessDenied
        );
    } // End of fn states_failures_and_default_missing.
} // End of mod tests.
