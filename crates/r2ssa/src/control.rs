//! Cooperative control for bounded SSA preparation work.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

/// Work one controlled run has done, counted rather than timed.
///
/// A wall clock answers a different question on every machine, so the same
/// binary refuses different functions under load and a census cannot be
/// reproduced. Every phase already reports through one `poll`, so counting
/// those polls measures the same thing the clock was standing in for and
/// measures it identically on every run.
#[derive(Debug, Default)]
pub struct SsaWorkMeter {
    polls: AtomicU64,
    frames: AtomicU64,
    prefixes: AtomicU64,
    walk_steps: AtomicU64,
    decision_steps: AtomicU64,
}

impl SsaWorkMeter {
    /// Count one unit of work and return the running total.
    pub fn spend(&self) -> u64 {
        self.polls.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    /// Work counted so far.
    pub fn spent(&self) -> u64 {
        self.polls.load(Ordering::Relaxed)
    }

    /// Frame object models built so far, one `FrameReach` each (ROADMAP D403).
    pub fn frames_built(&self) -> u64 {
        self.frames.load(Ordering::Relaxed)
    }

    /// Static prefixes collected so far, one per build recovery read (D289).
    pub fn static_prefixes(&self) -> u64 {
        self.prefixes.load(Ordering::Relaxed)
    }

    /// Value visits the frame walks propagated, every round (D365).
    pub fn frame_walk_steps(&self) -> u64 {
        self.walk_steps.load(Ordering::Relaxed)
    }

    /// Sink points and candidate places the frame walks' decisions read, fresh or restated (D365).
    pub fn frame_decision_steps(&self) -> u64 {
        self.decision_steps.load(Ordering::Relaxed)
    }

    /// Add what `other` counted: a run metered apart, on another thread, joins this one's count
    /// once it is done, so no two threads count into one line (D695).
    pub fn add(&self, other: &Self) {
        let counts = [
            (&self.polls, &other.polls),
            (&self.frames, &other.frames),
            (&self.prefixes, &other.prefixes),
            (&self.walk_steps, &other.walk_steps),
            (&self.decision_steps, &other.decision_steps),
        ];
        for (into, from) in counts {
            into.fetch_add(from.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}

/// Cloneable cancellation token shared by SSA preparation callers.
#[derive(Debug, Clone, Default)]
pub struct SsaCancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl SsaCancellationToken {
    /// A token set by whoever else holds `flag`: a signal handler or a newer request.
    pub fn sharing(flag: Arc<AtomicBool>) -> Self {
        Self { cancelled: flag }
    }

    /// Request cooperative cancellation.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Whether cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Why controlled SSA preparation stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SsaExecutionStopReason {
    Cancelled,
    DeadlineExceeded,
}

impl std::fmt::Display for SsaExecutionStopReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Cancelled => "SSA preparation cancelled",
            Self::DeadlineExceeded => "SSA preparation deadline exceeded",
        })
    }
}

impl std::error::Error for SsaExecutionStopReason {}

/// Error returned by checked SSA builders.
///
/// Malformed source input remains distinct from cooperative cancellation and
/// deadline expiry. Optimization iteration caps are normal, valid completion
/// bounds and are still reported through [`crate::OptimizationStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsaPrepareError {
    MalformedInput,
    Cancelled,
    DeadlineExceeded,
    /// A pass moved a state past its stated lattice height: a defect in it, refused with the
    /// function (doc/adr-fixpoint.md).
    Exhausted(crate::fixpoint::Exhausted),
    /// The built function broke an invariant its validator states.
    Integrity(crate::IntegrityRule),
}

impl std::fmt::Display for SsaPrepareError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MalformedInput => "malformed SSA source input",
            Self::Cancelled => "SSA preparation cancelled",
            Self::DeadlineExceeded => "SSA preparation deadline exceeded",
            Self::Exhausted(exhausted) => return write!(formatter, "{exhausted}"),
            Self::Integrity(rule) => return write!(formatter, "SSA integrity: {rule}"),
        })
    }
}

impl std::error::Error for SsaPrepareError {}

impl From<crate::fixpoint::Exhausted> for SsaPrepareError {
    fn from(exhausted: crate::fixpoint::Exhausted) -> Self {
        Self::Exhausted(exhausted)
    }
}

impl From<SsaExecutionStopReason> for SsaPrepareError {
    fn from(reason: SsaExecutionStopReason) -> Self {
        match reason {
            SsaExecutionStopReason::Cancelled => Self::Cancelled,
            SsaExecutionStopReason::DeadlineExceeded => Self::DeadlineExceeded,
        }
    }
}

/// Allocation-free polling seam used by checked SSA worklists.
///
/// The trait permits deterministic callers and tests without requiring a
/// thread, timer callback, or allocation at each poll.
pub trait SsaWorkControl {
    fn poll(&self) -> Result<(), SsaExecutionStopReason>;

    /// One frame object model and its `FrameReach` built; a metered control counts it (D403).
    fn frame_built(&self) {}

    /// One build's static prefix collected; a metered control counts it (D289).
    fn static_prefix_built(&self) {}

    /// One frame walk propagated, `steps` value visits over its rounds (D365).
    fn frame_walked(&self, _steps: u64) {}

    /// One frame walk decided against the callees, `steps` sink points and candidates (D365).
    fn frame_decided(&self, _steps: u64) {}
}

/// Cloneable cancellation/deadline control for SSA preparation.
#[derive(Debug, Clone, Default)]
pub struct SsaExecutionControl {
    cancellation: SsaCancellationToken,
    deadline: Option<Instant>,
    meter: Option<Arc<SsaWorkMeter>>,
}

impl SsaExecutionControl {
    /// Build a control that observes both cancellation and a deadline.
    pub fn new(cancellation: SsaCancellationToken, deadline: Option<Instant>) -> Self {
        Self {
            cancellation,
            deadline,
            meter: None,
        }
    }

    /// Count this run's work into `meter`, so a run's cost can be measured
    /// against the body's own size.
    #[must_use]
    pub fn metered(mut self, meter: Arc<SsaWorkMeter>) -> Self {
        self.meter = Some(meter);
        self
    }

    pub fn with_cancellation(cancellation: SsaCancellationToken) -> Self {
        Self::new(cancellation, None)
    }

    pub fn with_deadline(deadline: Instant) -> Self {
        Self::new(SsaCancellationToken::default(), Some(deadline))
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub fn stop_reason(&self) -> Option<SsaExecutionStopReason> {
        if self.cancellation.is_cancelled() {
            return Some(SsaExecutionStopReason::Cancelled);
        }
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
            .then_some(SsaExecutionStopReason::DeadlineExceeded)
    }
}

impl SsaWorkControl for SsaExecutionControl {
    fn poll(&self) -> Result<(), SsaExecutionStopReason> {
        if let Some(meter) = &self.meter {
            meter.spend();
        }
        self.stop_reason().map_or(Ok(()), Err)
    }

    fn frame_built(&self) {
        if let Some(meter) = &self.meter {
            meter.frames.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn static_prefix_built(&self) {
        if let Some(meter) = &self.meter {
            meter.prefixes.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn frame_walked(&self, steps: u64) {
        if let Some(meter) = &self.meter {
            meter.walk_steps.fetch_add(steps, Ordering::Relaxed);
        }
    }

    fn frame_decided(&self, steps: u64) {
        if let Some(meter) = &self.meter {
            meter.decision_steps.fetch_add(steps, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct UncheckedSsaWorkControl;

impl SsaWorkControl for UncheckedSsaWorkControl {
    #[inline]
    fn poll(&self) -> Result<(), SsaExecutionStopReason> {
        Ok(())
    }
}
