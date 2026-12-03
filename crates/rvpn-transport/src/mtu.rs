use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const MTU_PROBE_COOLDOWN: Duration = Duration::from_secs(30);
const MTU_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MTU_PROBE_STEP: usize = 64;

/// The common Ethernet L3 MTU. VPN callers use this conservative default
/// when sizing an inner packet for an otherwise unknown Internet path.
pub const DEFAULT_PATH_MTU: usize = 1500;

/// Largest UDP payload that fits in [`DEFAULT_PATH_MTU`] without outer IP
/// fragmentation.
pub const fn default_udp_payload_mtu(outer_is_ipv6: bool) -> usize {
    const UDP_HEADER: usize = 8;
    const IPV4_HEADER: usize = 20;
    const IPV6_HEADER: usize = 40;
    DEFAULT_PATH_MTU
        - UDP_HEADER
        - if outer_is_ipv6 {
            IPV6_HEADER
        } else {
            IPV4_HEADER
        }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MtuChangeReason {
    PathMtuExceeded,
    SustainedInstability,
    /// An authenticated path-MTU probe confirmed a larger datagram.
    ProbeUp,
    ProbeReverted,
}

#[derive(Clone, Copy, Debug)]
pub struct MtuSnapshot {
    pub target_mtu: usize,
    pub effective_mtu: usize,
    pub minimum_mtu: usize,
    pub maximum_mtu: usize,
    pub probing: bool,
}

#[derive(Debug)]
struct MtuState {
    consecutive_failures: u32,
    last_change: Instant,
}

#[derive(Debug)]
pub struct AdaptiveMtu {
    target_mtu: usize,
    minimum_mtu: usize,
    maximum_mtu: usize,
    effective_mtu: AtomicUsize,
    state: Mutex<MtuState>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MtuProbeCandidate {
    pub nonce: u64,
    pub datagram_size: usize,
}

#[derive(Clone, Copy, Debug)]
struct PendingProbe {
    candidate: MtuProbeCandidate,
    sent_at: Instant,
}

#[derive(Debug)]
struct ProbeState {
    last_change: Instant,
    pending: Option<PendingProbe>,
}

/// Tracks one direction of a peer path. Growth requires a matching
/// authenticated acknowledgement; a local UDP send is never sufficient.
#[derive(Debug)]
pub struct MtuProbeTracker {
    target_mtu: usize,
    effective_mtu: AtomicUsize,
    state: Mutex<ProbeState>,
}

impl MtuProbeTracker {
    pub fn new(target_mtu: usize, initial_mtu: usize) -> Self {
        let target_mtu = target_mtu.max(1);
        let initial_mtu = initial_mtu.clamp(1, target_mtu);
        Self {
            target_mtu,
            effective_mtu: AtomicUsize::new(initial_mtu),
            state: Mutex::new(ProbeState {
                last_change: Instant::now(),
                pending: None,
            }),
        }
    }

    pub fn target_mtu(&self) -> usize {
        self.target_mtu
    }

    pub fn effective_mtu(&self) -> usize {
        self.effective_mtu.load(Ordering::Acquire)
    }

    pub fn probing(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.pending.is_some()
    }

    /// Start a probe after the cooldown, growing by one bounded step.
    pub fn begin_probe(&self) -> Option<MtuProbeCandidate> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state
            .pending
            .is_some_and(|pending| pending.sent_at.elapsed() < MTU_PROBE_TIMEOUT)
        {
            return None;
        }
        if state.pending.take().is_some() {
            state.last_change = Instant::now();
            return None;
        }
        if state.last_change.elapsed() < MTU_PROBE_COOLDOWN {
            return None;
        }

        let current = self.effective_mtu();
        if current >= self.target_mtu {
            return None;
        }
        let mut nonce_bytes = [0; 8];
        use rand::TryRng;
        if rand::rngs::SysRng.try_fill_bytes(&mut nonce_bytes).is_err() {
            return None;
        }
        let candidate = MtuProbeCandidate {
            nonce: u64::from_be_bytes(nonce_bytes),
            datagram_size: current.saturating_add(MTU_PROBE_STEP).min(self.target_mtu),
        };
        state.pending = Some(PendingProbe {
            candidate,
            sent_at: Instant::now(),
        });
        Some(candidate)
    }

    pub fn acknowledge(&self, nonce: u64, datagram_size: usize) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let Some(pending) = state.pending else {
            return false;
        };
        if pending.candidate.nonce != nonce || pending.candidate.datagram_size != datagram_size {
            return false;
        }
        self.effective_mtu.store(datagram_size, Ordering::Release);
        state.pending = None;
        state.last_change = Instant::now();
        true
    }

    /// A correctly sized authenticated datagram proves this receive direction.
    pub fn observe_received(&self, datagram_size: usize) -> bool {
        if datagram_size == 0 || datagram_size > self.target_mtu {
            return false;
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let current = self.effective_mtu();
        if datagram_size <= current {
            return true;
        }
        self.effective_mtu.store(datagram_size, Ordering::Release);
        state.pending = None;
        state.last_change = Instant::now();
        true
    }

    pub fn record_failure(&self, attempted: usize) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let current = self.effective_mtu();
        if attempted > current {
            state.pending = None;
            state.last_change = Instant::now();
            return false;
        }
        let stepped = current.saturating_mul(9).checked_div(10).unwrap_or(0);
        let reduced = stepped.min(attempted.saturating_sub(1).max(1));
        if reduced >= current {
            return false;
        }
        self.effective_mtu.store(reduced, Ordering::Release);
        state.pending = None;
        state.last_change = Instant::now();
        true
    }

    pub fn reduce_to(&self, size: usize) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let current = self.effective_mtu();
        if size == 0 || size >= current {
            return false;
        }
        self.effective_mtu.store(size, Ordering::Release);
        state.pending = None;
        state.last_change = Instant::now();
        true
    }
}

impl AdaptiveMtu {
    const FAILURE_THRESHOLD: u32 = 5;
    const MIN_CHANGE_INTERVAL: Duration = Duration::from_secs(5);
    const STEP_DOWN_NUMERATOR: usize = 9;
    const STEP_DOWN_DENOMINATOR: usize = 10;

    pub fn new(target_mtu: usize, minimum_mtu: usize) -> Self {
        Self::with_initial(target_mtu, target_mtu, minimum_mtu)
    }

    pub fn with_initial(target_mtu: usize, initial_mtu: usize, minimum_mtu: usize) -> Self {
        let target_mtu = target_mtu.max(1);
        let minimum_mtu = minimum_mtu.min(target_mtu).max(1);
        let initial_mtu = initial_mtu.clamp(minimum_mtu, target_mtu);
        Self {
            target_mtu,
            minimum_mtu,
            maximum_mtu: target_mtu,
            effective_mtu: AtomicUsize::new(initial_mtu),
            state: Mutex::new(MtuState {
                consecutive_failures: 0,
                last_change: Instant::now(),
            }),
        }
    }

    pub fn target_mtu(&self) -> usize {
        self.target_mtu
    }

    pub fn minimum_mtu(&self) -> usize {
        self.minimum_mtu
    }

    pub fn maximum_mtu(&self) -> usize {
        self.maximum_mtu
    }

    pub fn effective_mtu(&self) -> usize {
        self.effective_mtu.load(Ordering::Acquire)
    }

    pub fn confirm_probe_size(&self, size: usize) -> bool {
        if size == 0 || size > self.target_mtu {
            return false;
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if size <= self.effective_mtu() {
            return false;
        }
        self.effective_mtu.store(size, Ordering::Release);
        state.consecutive_failures = 0;
        state.last_change = Instant::now();
        true
    }

    pub fn snapshot(&self) -> MtuSnapshot {
        MtuSnapshot {
            target_mtu: self.target_mtu,
            effective_mtu: self.effective_mtu(),
            minimum_mtu: self.minimum_mtu,
            maximum_mtu: self.maximum_mtu,
            // A successful local UDP send does not prove that the far end
            // received the packet, so it cannot be used as an MTU probe.
            probing: false,
        }
    }

    pub fn record_success(&self) -> Option<MtuChangeReason> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.consecutive_failures = 0;
        None
    }

    pub fn record_path_failure(&self) -> Option<MtuChangeReason> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.consecutive_failures += 1;
        if state.consecutive_failures >= Self::FAILURE_THRESHOLD
            && state.last_change.elapsed() >= Self::MIN_CHANGE_INTERVAL
        {
            let current = self.effective_mtu();
            let reduced = (current * Self::STEP_DOWN_NUMERATOR / Self::STEP_DOWN_DENOMINATOR)
                .max(self.minimum_mtu);
            state.consecutive_failures = 0;
            state.last_change = Instant::now();
            if reduced < current {
                self.effective_mtu.store(reduced, Ordering::Release);
                return Some(MtuChangeReason::SustainedInstability);
            }
        }
        None
    }

    pub fn record_oversized(&self, attempted: usize) -> Option<MtuChangeReason> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.consecutive_failures = 0;
        if state.last_change.elapsed() < Self::MIN_CHANGE_INTERVAL {
            return None;
        }

        let current = self.effective_mtu();
        let ceiling = attempted.saturating_sub(1).max(self.minimum_mtu);
        let stepped = (current * Self::STEP_DOWN_NUMERATOR / Self::STEP_DOWN_DENOMINATOR)
            .max(self.minimum_mtu);
        let reduced = stepped.min(ceiling).max(self.minimum_mtu);
        state.last_change = Instant::now();
        if reduced < current {
            self.effective_mtu.store(reduced, Ordering::Release);
            Some(MtuChangeReason::PathMtuExceeded)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expire_cooldown(mtu: &AdaptiveMtu) {
        let mut state = mtu.state.lock().unwrap();
        state.last_change = Instant::now() - AdaptiveMtu::MIN_CHANGE_INTERVAL;
    }

    #[test]
    fn default_udp_payload_reserves_outer_headers() {
        assert_eq!(default_udp_payload_mtu(false), 1472);
        assert_eq!(default_udp_payload_mtu(true), 1452);
    }

    #[test]
    fn starts_at_target_and_never_exceeds_configured_bounds() {
        let mtu = AdaptiveMtu::new(1400, 576);
        assert_eq!(mtu.effective_mtu(), 1400);
        assert_eq!(mtu.target_mtu(), 1400);
        assert_eq!(mtu.minimum_mtu(), 576);
        assert_eq!(mtu.maximum_mtu(), 1400);
    }

    #[test]
    fn minimum_is_clamped_to_target() {
        let mtu = AdaptiveMtu::new(1000, 2000);
        assert_eq!(mtu.minimum_mtu(), 1000);
    }

    #[test]
    fn single_failure_does_not_move_effective_mtu() {
        let mtu = AdaptiveMtu::new(1400, 576);
        mtu.record_path_failure();
        assert_eq!(mtu.effective_mtu(), 1400);
    }

    #[test]
    fn sustained_failures_reduce_effective_mtu_after_cooldown_elapses() {
        let mtu = AdaptiveMtu::new(1400, 576);
        expire_cooldown(&mtu);
        for _ in 0..AdaptiveMtu::FAILURE_THRESHOLD {
            mtu.record_path_failure();
        }
        assert!(mtu.effective_mtu() < 1400);
        assert!(mtu.effective_mtu() >= mtu.minimum_mtu());
    }

    #[test]
    fn effective_mtu_never_drops_below_minimum() {
        let mtu = AdaptiveMtu::new(600, 576);
        for _ in 0..200 {
            expire_cooldown(&mtu);
            for _ in 0..AdaptiveMtu::FAILURE_THRESHOLD {
                mtu.record_path_failure();
            }
        }
        assert!(mtu.effective_mtu() >= 576);
    }

    #[test]
    fn probe_growth_waits_cooldown_and_requires_matching_ack() {
        let tracker = MtuProbeTracker::new(1500, 1200);
        assert_eq!(tracker.begin_probe(), None);
        {
            let mut state = tracker.state.lock().unwrap();
            state.last_change = Instant::now() - MTU_PROBE_COOLDOWN;
        }
        let candidate = tracker.begin_probe().unwrap();
        assert_eq!(candidate.datagram_size, 1264);
        assert!(!tracker.acknowledge(candidate.nonce, candidate.datagram_size + 1));
        assert_eq!(tracker.effective_mtu(), 1200);
        assert!(tracker.acknowledge(candidate.nonce, candidate.datagram_size));
        assert_eq!(tracker.effective_mtu(), 1264);
        assert_eq!(tracker.begin_probe(), None);
    }

    #[test]
    fn received_probe_grows_receive_direction_only_when_in_bounds() {
        let tracker = MtuProbeTracker::new(1500, 1200);
        assert!(!tracker.observe_received(1501));
        assert!(tracker.observe_received(1280));
        assert_eq!(tracker.effective_mtu(), 1280);
    }

    #[test]
    fn probe_timeout_restarts_cooldown() {
        let tracker = MtuProbeTracker::new(1500, 1200);
        {
            let mut state = tracker.state.lock().unwrap();
            state.last_change = Instant::now() - MTU_PROBE_COOLDOWN;
        }
        assert!(tracker.begin_probe().is_some());
        {
            let mut state = tracker.state.lock().unwrap();
            state.pending.as_mut().unwrap().sent_at = Instant::now() - MTU_PROBE_TIMEOUT;
        }
        assert_eq!(tracker.begin_probe(), None);
        assert!(!tracker.probing());
        assert_eq!(tracker.begin_probe(), None);
    }

    #[test]
    fn failed_growth_probe_keeps_the_last_confirmed_size() {
        let tracker = MtuProbeTracker::new(1500, 1200);
        {
            let mut state = tracker.state.lock().unwrap();
            state.last_change = Instant::now() - MTU_PROBE_COOLDOWN;
        }
        let candidate = tracker.begin_probe().unwrap();
        assert!(!tracker.record_failure(candidate.datagram_size));
        assert_eq!(tracker.effective_mtu(), 1200);
        assert!(!tracker.probing());
        assert_eq!(tracker.begin_probe(), None);
    }

    #[test]
    fn oversized_evidence_reduces_immediately_but_respects_cooldown() {
        let mtu = AdaptiveMtu::new(1400, 576);
        expire_cooldown(&mtu);
        let reason = mtu.record_oversized(1400);
        assert_eq!(reason, Some(MtuChangeReason::PathMtuExceeded));
        assert!(mtu.effective_mtu() < 1400);

        let before = mtu.effective_mtu();
        mtu.record_oversized(before);
        assert_eq!(
            mtu.effective_mtu(),
            before,
            "cooldown must suppress a second reduction"
        );
    }

    #[test]
    fn hysteresis_prevents_rapid_oscillation() {
        let mtu = AdaptiveMtu::new(1400, 576);
        expire_cooldown(&mtu);
        for _ in 0..AdaptiveMtu::FAILURE_THRESHOLD {
            mtu.record_path_failure();
        }
        let after_first_drop = mtu.effective_mtu();
        assert!(after_first_drop < 1400);

        // A single success right after a drop must not immediately move
        // anything -- no probing without a sustained run + cooldown.
        mtu.record_success();
        assert_eq!(mtu.effective_mtu(), after_first_drop);
    }

    #[test]
    fn local_send_success_does_not_increase_effective_mtu() {
        let mtu = AdaptiveMtu::new(1400, 576);
        expire_cooldown(&mtu);
        for _ in 0..AdaptiveMtu::FAILURE_THRESHOLD {
            mtu.record_path_failure();
        }
        let reduced = mtu.effective_mtu();
        assert!(reduced < 1400);

        for _ in 0..256 {
            mtu.record_success();
        }
        assert!(!mtu.snapshot().probing);
        assert_eq!(mtu.effective_mtu(), reduced);
    }

    #[test]
    fn path_failures_continue_reducing_mtu_without_success_based_probes() {
        let mtu = AdaptiveMtu::new(1400, 576);
        expire_cooldown(&mtu);
        for _ in 0..AdaptiveMtu::FAILURE_THRESHOLD {
            mtu.record_path_failure();
        }
        let reduced = mtu.effective_mtu();
        assert!(!mtu.snapshot().probing);
        expire_cooldown(&mtu);
        for _ in 0..AdaptiveMtu::FAILURE_THRESHOLD {
            mtu.record_path_failure();
        }
        assert!(!mtu.snapshot().probing);
        assert!(mtu.effective_mtu() < reduced);
    }
}
