//! Jiff-backed implementation of the application wall-clock port.

use identity_core_application::ports::clock::Clock;
use jiff::Timestamp;

/// Reads the host's wall clock for persisted authentication timestamps.
///
/// Wall time can move backwards after clock adjustments. Use a fixed clock in
/// application tests; this adapter is not intended for measuring elapsed time.
///
/// ```
/// use identity_core_adapters::clock::SystemClock;
/// use identity_core_application::ports::clock::Clock;
///
/// let clock = SystemClock;
/// let now = clock.now();
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

/// Connects the application clock contract to the host system clock.
impl Clock for SystemClock {
    /// Reads the current system timestamp; readings may move backwards.
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}
