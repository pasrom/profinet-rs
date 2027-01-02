//! PROFINET cyclic IO controller (RT_CLASS_1), ported from
//! `profinet-py/profinet/cyclic.py` (macos-support branch, which includes the
//! 802.1Q VLAN-tag skip in the RX path): CyclicController, CyclicState,
//! CyclicStats.
//!
//! The controller keeps the AR alive by exchanging cyclic RT frames over raw
//! L2 (EtherType 0x8892): a TX thread sends the output frame every cycle
//! period (send_clock_factor * reduction_ratio * 31.25us), an RX thread
//! receives and validates input frames, and a watchdog escalates to FAULT
//! after consecutive timeouts (recovering to RUNNING on frame receipt).
//!
//! Threading model: the reference uses Python threads + locks; here the
//! shared state lives in an `Arc` of an internal struct with `Mutex`es per
//! concern (state, stats, output builder, input data, callbacks) and an
//! `AtomicBool` run flag. The TX thread owns the TX [`RawSocket`] and returns
//! it through its `JoinHandle` so `stop()` can send the STOP frames on the
//! then-uncontended socket (the reference's BUG-1 ordering); the RX thread
//! owns the RX socket and polls with a 1 ms timeout so it exits on the run
//! flag without needing the socket closed from outside.
//!
//! The frame-level logic ([`CyclicController::process_input_frame`],
//! [`CyclicController::track_cycle_counter`],
//! [`CyclicController::handle_watchdog_timeout`],
//! [`CyclicController::next_output_frame`]) is exposed as socket-free methods
//! and unit-tested; the live TX/RX loops and `start()`/`stop()` are
//! bench-validated only.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::pcap::{PacketSource, RawSocket};
use crate::rt::{
    build_ethernet_frame, parse_ethernet_frame, CyclicDataBuilder, IocrConfig, RtFrame,
    DATA_STATUS_PROVIDER_RUN, DATA_STATUS_STATE, DATA_STATUS_STATION_OK, DATA_STATUS_VALID,
    ETHERTYPE_PROFINET, IOXS_BAD, IOXS_DATA_STATE_GOOD, IOXS_GOOD,
};

/// Default number of consecutive watchdog timeouts before FAULT.
pub const DEFAULT_MAX_CONSECUTIVE_TIMEOUTS: u32 = 3;

/// Lock a mutex, recovering from poisoning instead of panicking. On the
/// safety-critical output/stop path a panicked TX/RX thread must never
/// prevent the safe output value from being commanded; the
/// guarded data is plain buffers/counters that stay structurally valid
/// through an unwind. Identical to `.lock().unwrap()` when unpoisoned.
fn plock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Number of STOP frames to send during graceful shutdown.
pub const STOP_FRAME_COUNT: usize = 3;

/// RUN frames carrying the safe image that precede the STOP frames, when a
/// safe image is registered.
const SAFE_RUN_FRAME_COUNT: usize = 3;

/// State machine for the cyclic controller.
///
/// State transitions:
///
/// ```text
/// IDLE -> STARTING -> RUNNING -> STOPPING -> STOPPED
///                        |                      ^
///                        +-> FAULT -------------+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CyclicState {
    /// Initial state, not yet started.
    Idle,
    /// Sockets created, threads launching.
    Starting,
    /// Active cyclic data exchange.
    Running,
    /// Graceful shutdown in progress (sending STOP frames).
    Stopping,
    /// Fully stopped, threads joined.
    Stopped,
    /// Communication failure (e.g., consecutive watchdog timeouts).
    Fault,
}

/// States in which the output image must not be written any more.
///
/// `Stopping` is included so the STOP image is **immutable** once a shutdown
/// has begun: [`CyclicController::stop`] applies the registered safe output
/// and only then sends the STOP frames, so a late or
/// racing write must not be able to put a command byte back into the image
/// those frames carry. In `Fault` the frames go on, but they carry the safe
/// output, and a caller that has not noticed the fault must not undo that.
fn output_writes_locked(state: CyclicState) -> bool {
    matches!(
        state,
        CyclicState::Stopping | CyclicState::Fault | CyclicState::Stopped
    )
}

impl CyclicState {
    /// The reference enum's string value ("idle", "running", ...).
    pub fn as_str(self) -> &'static str {
        match self {
            CyclicState::Idle => "idle",
            CyclicState::Starting => "starting",
            CyclicState::Running => "running",
            CyclicState::Stopping => "stopping",
            CyclicState::Stopped => "stopped",
            CyclicState::Fault => "fault",
        }
    }
}

impl fmt::Display for CyclicState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Statistics for cyclic communication (CyclicStats): frame counts, timing
/// and errors. In the reference the counters are GIL-protected; here the
/// whole struct sits behind one `Mutex` in the controller and snapshots are
/// returned by [`CyclicController::stats`].
#[derive(Debug, Clone)]
pub struct CyclicStats {
    /// Total output frames transmitted.
    pub frames_sent: u64,
    /// Total input frames received.
    pub frames_received: u64,
    /// Number of watchdog timeouts (missed frames).
    pub frames_missed: u64,
    /// Number of received frames with invalid status.
    pub frames_invalid: u64,
    /// Number of duplicate frames (same cycle counter received twice).
    pub frames_duplicate: u64,
    /// Number of frames received out of expected sequence.
    pub frames_out_of_order: u64,
    /// Actual send interval of the last transmission (microseconds).
    pub last_cycle_time_us: u64,
    /// Maximum observed SEND jitter: deviation of the TX send interval from the
    /// target cycle. Measured in the TX loop.
    pub max_jitter_us: u64,
    /// Minimum observed send interval (microseconds).
    pub min_cycle_time_us: u64,
    /// Maximum observed send interval (microseconds).
    pub max_cycle_time_us: u64,
    /// Interval between the last two ACCEPTED frames (microseconds). Frames
    /// the device marks invalid do not update it, and unlike the jitter
    /// figures it is written for a disturbed interval too.
    pub last_rx_interval_us: u64,
    /// Maximum observed RECEIVE jitter: deviation from the target cycle of an
    /// undisturbed interval between two accepted frames. Measured on the RX
    /// path; see [`CyclicStats::interval_disturbed`] for what it leaves out.
    pub max_rx_jitter_us: u64,
    /// Shortest undisturbed interval between two accepted frames
    /// (microseconds).
    pub min_rx_interval_us: u64,
    /// Longest gap between two accepted frames (microseconds). Unlike the
    /// jitter figures it is recorded across watchdog timeouts, because the
    /// whole point of the longest gap is the silence a timeout represents:
    /// bounded at one watchdog period it could not tell a slow link from one
    /// that stopped.
    pub max_rx_interval_us: u64,
    /// Sum of receive intervals, for [`CyclicStats::avg_rx_interval_us`].
    pub rx_interval_sum_us: u64,
    /// Number of measured receive intervals.
    pub rx_interval_count: u64,
    /// When the receive watchdog was last satisfied or re-armed. Initialized
    /// to now to avoid a spurious timeout on the first check (the reference's
    /// BUG-7), advanced by an accepted frame, and re-armed by the timeout
    /// handler so the next period is measured from there.
    ///
    /// This is the watchdog's own timer, not a record of arrivals: a frame the
    /// device marks invalid must not touch it, or a device that keeps sending
    /// invalid frames at cycle rate holds the watchdog open forever and the
    /// link never escalates.
    pub last_receive_time: Instant,
    /// Whether anything has disturbed the stretch since the last accepted
    /// frame: a watchdog timeout, or a frame the device marked invalid.
    ///
    /// The jitter figures describe the steady state and take only undisturbed
    /// intervals. `consecutive_timeouts == 0` used to serve as that test,
    /// because the interval was measured between received frames and a run of
    /// invalid ones could not open a gap. Measuring between ACCEPTED frames
    /// broke that equivalence: a run of invalid frames shorter than one
    /// watchdog period opens a gap while no timeout is ever counted.
    pub interval_disturbed: bool,
    /// Arrival of the last ACCEPTED frame, or `None` before the first one.
    /// Separate from `last_receive_time` because that one is re-armed on every
    /// watchdog period, which would cap every measured gap at one period.
    pub last_accepted_time: Option<Instant>,
    /// Current streak of consecutive watchdog timeouts.
    pub consecutive_timeouts: u32,
    /// Sum of observed cycle times, for [`CyclicStats::avg_cycle_time_us`].
    pub cycle_time_sum_us: u64,
    /// Number of observed cycles, for [`CyclicStats::avg_cycle_time_us`].
    pub cycle_count: u64,
}

impl CyclicStats {
    /// Fresh statistics with the reference defaults (min_cycle_time_us
    /// starts at 2^31, last_receive_time at now).
    pub fn new() -> CyclicStats {
        CyclicStats {
            frames_sent: 0,
            frames_received: 0,
            frames_missed: 0,
            frames_invalid: 0,
            frames_duplicate: 0,
            frames_out_of_order: 0,
            last_cycle_time_us: 0,
            max_jitter_us: 0,
            min_cycle_time_us: 1 << 31,
            max_cycle_time_us: 0,
            last_rx_interval_us: 0,
            max_rx_jitter_us: 0,
            min_rx_interval_us: 1 << 31,
            max_rx_interval_us: 0,
            rx_interval_sum_us: 0,
            rx_interval_count: 0,
            last_receive_time: Instant::now(),
            last_accepted_time: None,
            interval_disturbed: false,
            consecutive_timeouts: 0,
            cycle_time_sum_us: 0,
            cycle_count: 0,
        }
    }

    /// Average send interval (microseconds).
    pub fn avg_cycle_time_us(&self) -> u64 {
        self.cycle_time_sum_us
            .checked_div(self.cycle_count)
            .unwrap_or(0)
    }

    /// Average receive inter-arrival interval (microseconds).
    pub fn avg_rx_interval_us(&self) -> u64 {
        self.rx_interval_sum_us
            .checked_div(self.rx_interval_count)
            .unwrap_or(0)
    }

    /// Reset all statistics; last_receive_time is set to now to avoid a
    /// spurious watchdog timeout on restart.
    pub fn reset(&mut self) {
        *self = CyclicStats::new();
    }
}

impl Default for CyclicStats {
    fn default() -> CyclicStats {
        CyclicStats::new()
    }
}

// `Arc`, not `Box`: a callback is cloned out of the registry and invoked with
// no lock held, so a handler may call back into the controller.
type InputCallback = Arc<dyn Fn(u16, u16, &[u8]) + Send + Sync>;
type TimeoutCallback = Arc<dyn Fn() + Send + Sync>;
type ErrorCallback = Arc<dyn Fn(&str) + Send + Sync>;
type StateChangeCallback = Arc<dyn Fn(CyclicState, CyclicState) + Send + Sync>;
type InputStatusCallback = Arc<dyn Fn(u16, u16, u8) + Send + Sync>;

/// Latest input payload for a submodule together with the provider status
/// (IOPS) the device sent alongside it. Both live under one lock: the payload
/// only means anything while its own IOPS reports GOOD, so they must never be
/// read from different moments in time.
struct InputEntry {
    data: Vec<u8>,
    iops: u8,
}

impl InputEntry {
    fn is_good(&self) -> bool {
        self.iops & IOXS_DATA_STATE_GOOD != 0
    }
}

#[derive(Default)]
struct Callbacks {
    on_input_data: Option<InputCallback>,
    on_input_status: Option<InputStatusCallback>,
    on_timeout: Option<TimeoutCallback>,
    on_error: Option<ErrorCallback>,
    on_state_change: Option<StateChangeCallback>,
}

/// State shared between the controller handle and the TX/RX threads.
struct Shared {
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    input_iocr: IocrConfig,
    output_iocr: IocrConfig,
    max_consecutive_timeouts: u32,
    state: Mutex<CyclicState>,
    running: AtomicBool,
    /// Whether the link has ever been declared dead during this run.
    ///
    /// The state itself does not stay in FAULT: the next accepted frame pulls
    /// it back to RUNNING, so a consumer that samples the state at intervals
    /// can miss the whole episode. This is the fact that does not go away, and
    /// it lives here rather than in [`CyclicStats`] because `reset` runs on
    /// `start` and would clear it along with the counters.
    ever_faulted: AtomicBool,
    cycle_counter: Mutex<u16>,
    output_builder: Mutex<CyclicDataBuilder>,
    input_data: Mutex<HashMap<(u16, u16), InputEntry>>,
    last_rx_cycle_counter: Mutex<Option<u16>>,
    /// RX cycle-counter step: per IEC 61158-6-10 the counter increments by
    /// send_clock_factor * reduction_ratio per frame.
    rx_counter_step: u32,
    /// TX cycle-counter step (the reference's PROTO-1: SCF * RR, not +1).
    tx_counter_step: u32,
    callbacks: Mutex<Callbacks>,
    stats: Mutex<CyclicStats>,
    /// Safe output image (slot, subslot, data) applied by every stop path
    /// before the STOP frames are built; see
    /// [`CyclicController::set_safe_output`].
    safe_output: Mutex<Option<(u16, u16, Vec<u8>)>>,
    /// PNIOStatus of an AR abort the device signalled with an RTA ERROR PDU.
    /// Sticky until the next `start`: an aborted AR does not come back.
    abort_status: Mutex<Option<u32>>,
}

impl Shared {
    /// Transition to a new state (no-op if unchanged) and fire the
    /// state-change callback outside the state lock, as `_transition`.
    /// Clone registered callbacks out of the registry, so they can be invoked
    /// with no lock held.
    ///
    /// Every call site goes through here rather than reading the registry
    /// directly: holding the lock across a handler parks the receive thread
    /// the moment a handler reaches back into the controller, and that is a
    /// rule with four call sites and no compiler to enforce it.
    ///
    /// The closure may pick more than one handler, and then they are taken
    /// under the same acquisition.
    fn callbacks<T>(&self, pick: impl FnOnce(&Callbacks) -> T) -> T {
        pick(&plock(&self.callbacks))
    }

    fn transition(&self, new_state: CyclicState) {
        self.transition_if(new_state, |_| true);
    }

    /// [`Shared::transition`], but only out of a state `allowed` accepts,
    /// decided under the state lock: `stop` may move it at any moment. Returns
    /// whether the controller is in `new_state` because of this call or was in
    /// it already, and false where `allowed` refused.
    fn transition_if(
        &self,
        new_state: CyclicState,
        allowed: impl FnOnce(CyclicState) -> bool,
    ) -> bool {
        let old = {
            let mut state = plock(&self.state);
            let old = *state;
            if !allowed(old) {
                return false;
            }
            if old == new_state {
                return true;
            }
            // Decided under the state lock, so an abort arriving next to a
            // late input frame cannot be overtaken by the recovery.
            if new_state == CyclicState::Running && plock(&self.abort_status).is_some() {
                return false;
            }
            *state = new_state;
            old
        };
        if new_state == CyclicState::Fault {
            self.ever_faulted.store(true, Ordering::SeqCst);
            // Here rather than in the caller's reaction to the fault: the
            // transmit loop keeps sending, and the caller may be blocked.
            self.apply_safe_output();
        }
        if let Some(cb) = self.callbacks(|c| c.on_state_change.clone()) {
            cb(old, new_state);
        }
        true
    }

    fn emit_error(&self, message: &str) {
        if let Some(cb) = self.callbacks(|c| c.on_error.clone()) {
            cb(message);
        }
    }

    /// Advance the TX cycle counter by its step and build the next complete
    /// output Ethernet frame from the send buffer, the frame-building half
    /// of `_send_output_frame` (the TX loop / stop path does the send).
    fn next_output_frame(&self, data_status: Option<u8>) -> Vec<u8> {
        let cycle_counter = {
            let mut counter = plock(&self.cycle_counter);
            *counter = ((*counter as u32 + self.tx_counter_step) & 0xFFFF) as u16;
            *counter
        };
        let payload = {
            // Commit the double buffer and read it under one lock: this *is*
            // the TX cycle, so no caller can forget the swap.
            let mut builder = plock(&self.output_builder);
            builder.swap();
            builder.build()
        };
        let data_status = data_status.unwrap_or(
            DATA_STATUS_VALID
                | DATA_STATUS_PROVIDER_RUN
                | DATA_STATUS_STATION_OK
                | DATA_STATUS_STATE,
        );
        let frame = RtFrame {
            frame_id: self.output_iocr.frame_id,
            cycle_counter,
            data_status,
            transfer_status: 0x00,
            payload,
        };
        build_ethernet_frame(&self.dst_mac, &self.src_mac, &frame)
    }

    /// Parse and process a received raw Ethernet frame, as
    /// `_process_input_frame`: VLAN-tag skip, src-MAC and frame-id filter,
    /// stats/watchdog bookkeeping, FAULT recovery, cycle-counter tracking,
    /// IOCS acknowledgment and input-data extraction.
    fn process_input_frame(&self, data: &[u8]) {
        if data.len() < 18 {
            return;
        }

        // Filter by device MAC, then let the RT layer own the header: tagged
        // and untagged frames both arrive (Linux AF_PACKET usually strips the
        // 802.1Q tag, libpcap/BPF delivers it in-band, and a frame may carry
        // more than one), which parse_ethernet_frame already handles.
        if data[6..12] != self.dst_mac {
            return;
        }
        let Some(frame) = parse_ethernet_frame(data) else {
            return;
        };

        // Check frame ID matches our input IOCR
        if frame.frame_id != self.input_iocr.frame_id {
            return;
        }

        // Liveness decides whether this frame may feed the watchdog and the
        // state machine. A device that keeps sending frames it disowns —
        // provider stopped, data marked invalid, the frame flagged to be
        // disregarded, a transfer problem reported — must NOT keep the
        // watchdog satisfied or pull the state back to Running: otherwise
        // "link degraded to nothing usable" is indistinguishable from
        // healthy, FAULT never escalates, and the control loop's
        // abort-on-FAULT never fires. Diagnostic counters still record the
        // frame as received.
        let valid = frame_is_alive(&frame);

        {
            let now = Instant::now();
            let target_us = self.input_iocr.cycle_time_us();
            let mut stats = plock(&self.stats);
            stats.frames_received += 1;

            // Only an accepted frame is liveness. An invalid one is counted
            // and otherwise changes nothing here: it must not satisfy the
            // watchdog, and the gap it sits in is still open.
            if valid {
                if let Some(previous) = stats.last_accepted_time {
                    let interval_us = (now - previous).as_micros() as u64;
                    stats.last_rx_interval_us = interval_us;
                    // The longest gap is recorded whatever happened in it —
                    // that silence is the measurement.
                    stats.max_rx_interval_us = stats.max_rx_interval_us.max(interval_us);

                    // The jitter figures describe the steady state, so a
                    // disturbed interval is left out of them: an outage or a
                    // run of disowned frames is not a late frame.
                    if !stats.interval_disturbed {
                        stats.max_rx_jitter_us =
                            stats.max_rx_jitter_us.max(interval_us.abs_diff(target_us));
                        stats.min_rx_interval_us = stats.min_rx_interval_us.min(interval_us);
                        stats.rx_interval_sum_us += interval_us;
                        stats.rx_interval_count += 1;
                    }
                }
                stats.last_accepted_time = Some(now);
                stats.last_receive_time = now;
                stats.consecutive_timeouts = 0;
                stats.interval_disturbed = false;
            } else {
                // The stretch this frame sits in is no longer steady state.
                stats.interval_disturbed = true;
            }
        }

        // If in FAULT and we got a VALID frame, recover to RUNNING. Invalid
        // frames must not mask a dead link.
        if valid {
            self.transition_if(CyclicState::Running, |state| state == CyclicState::Fault);
        }

        // Cycle counter tracking
        self.track_cycle_counter(frame.cycle_counter);

        if !valid {
            plock(&self.stats).frames_invalid += 1;
            return;
        }

        // Set IOCS to GOOD - we received valid input data
        plock(&self.output_builder).set_all_iocs(IOXS_GOOD);

        // Extract data per IO object. Each submodule's payload is followed by
        // its IOPS byte; the device sets it BAD to disown data it is still
        // sending, so the payload is only usable while IOPS reports GOOD.
        //
        // Callbacks fire after the input lock is released (the reference calls
        // them under the lock, which the GIL makes safe; here that would
        // deadlock a callback reading input).
        // Both handlers under one acquisition, before the input lock: the
        // registry is then untouched for the rest of the frame, and the pair
        // cannot be taken from either side of a re-registration.
        let (data_cb, status_cb) =
            self.callbacks(|c| (c.on_input_data.clone(), c.on_input_status.clone()));
        let want_data = data_cb.is_some();
        let mut updates = Vec::with_capacity(if want_data {
            self.input_iocr.objects.len()
        } else {
            0
        });
        let mut status_changes = Vec::new();
        {
            let mut input_data = plock(&self.input_data);
            for obj in &self.input_iocr.objects {
                if obj.iops_offset >= frame.payload.len()
                    || obj.frame_offset + obj.data_length > frame.payload.len()
                {
                    continue;
                }
                let iops = frame.payload[obj.iops_offset];
                let key = (obj.slot, obj.subslot);
                let was_good = input_data.get(&key).is_some_and(InputEntry::is_good);
                let is_good = iops & IOXS_DATA_STATE_GOOD != 0;
                let obj_data =
                    frame.payload[obj.frame_offset..obj.frame_offset + obj.data_length].to_vec();
                if is_good != was_good {
                    status_changes.push((obj.slot, obj.subslot, iops));
                }
                // A submodule without IO data (NO_IO) is an input object of
                // length 0 for its IOPS alone: its status counts, but there is
                // no data to deliver.
                if is_good && want_data && obj.data_length > 0 {
                    updates.push((obj.slot, obj.subslot, obj_data.clone()));
                }
                input_data.insert(
                    key,
                    InputEntry {
                        data: obj_data,
                        iops,
                    },
                );
            }
        }
        if let Some(cb) = &status_cb {
            for (slot, subslot, iops) in &status_changes {
                cb(*slot, *subslot, *iops);
            }
        }
        if let Some(cb) = &data_cb {
            for (slot, subslot, obj_data) in &updates {
                cb(*slot, *subslot, obj_data);
            }
        }
    }

    /// Track a received cycle counter for gap/duplicate/out-of-order
    /// detection, as `_track_cycle_counter` (16-bit wrap-aware, step =
    /// send_clock_factor * reduction_ratio).
    fn track_cycle_counter(&self, rx_counter: u16) {
        let mut last = plock(&self.last_rx_cycle_counter);
        let Some(prev) = *last else {
            // First frame - just record
            *last = Some(rx_counter);
            return;
        };

        let step = self.rx_counter_step;
        let expected = ((prev as u32 + step) & 0xFFFF) as u16;
        let mut stats = plock(&self.stats);

        if rx_counter == prev {
            // Duplicate
            stats.frames_duplicate += 1;
        } else if rx_counter != expected {
            // Gap or out-of-order: forward distance handles 16-bit wrap
            let forward = rx_counter.wrapping_sub(prev) as u32;
            if forward > 0x8000 {
                // Counter went backwards = out of order
                stats.frames_out_of_order += 1;
            } else {
                // Gap: count how many frames were skipped
                let gap = forward
                    .checked_div(step)
                    .map_or(0, |frames| frames.saturating_sub(1));
                stats.frames_missed += gap as u64;
            }
            *last = Some(rx_counter);
        } else {
            // Normal sequential
            *last = Some(rx_counter);
        }
    }

    /// Handle a watchdog timeout event, as `_handle_watchdog_timeout`:
    /// bump counters, set IOCS to BAD, fire the timeout callback, and
    /// transition RUNNING -> FAULT after max_consecutive_timeouts (0 = never).
    fn handle_watchdog_timeout(&self) {
        let consecutive = {
            let mut stats = plock(&self.stats);
            stats.frames_missed += 1;
            stats.consecutive_timeouts += 1;
            stats.interval_disturbed = true;
            stats.consecutive_timeouts
        };

        // IOCS goes BAD only when watchdog faulting is enabled. With
        // max_consecutive_timeouts = 0 the watchdog is monitoring-only, so
        // keep the consumer status GOOD: otherwise a transient RX gap tells
        // the device to drop an output relationship that is still fine.
        if self.max_consecutive_timeouts > 0 {
            plock(&self.output_builder).set_all_iocs(IOXS_BAD);
        }

        if let Some(cb) = self.callbacks(|c| c.on_timeout.clone()) {
            cb();
        }

        // Check for FAULT transition
        if self.max_consecutive_timeouts > 0
            && consecutive >= self.max_consecutive_timeouts
            && self.transition_if(CyclicState::Fault, |state| state == CyclicState::Running)
        {
            self.emit_error(&format!(
                "Communication lost: {consecutive} consecutive watchdog timeouts"
            ));
        }
    }

    /// Record that the device aborted the AR, see
    /// [`CyclicController::ar_abort_handler`].
    fn notify_ar_abort(&self, status: u32) {
        *plock(&self.abort_status) = Some(status);
        if self.transition_if(CyclicState::Fault, |state| {
            !matches!(
                state,
                CyclicState::Idle | CyclicState::Stopping | CyclicState::Stopped
            )
        }) {
            self.emit_error(&ar_abort_message(status));
        }
    }

    /// Force the registered safe output image (if any) into the output
    /// builder's write AND send buffers, so the very next frame built —
    /// STOP frames included — carries it instead of whatever unsafe byte
    /// was last buffered.
    fn apply_safe_output(&self) {
        if let Some((slot, subslot, data)) = plock(&self.safe_output).clone() {
            let mut builder = plock(&self.output_builder);
            if let Err(e) = write_output(&mut builder, slot, subslot, &data) {
                drop(builder);
                self.emit_error(&format!("safe output not applied: {e}"));
                return;
            }
            builder.swap();
        }
    }

    /// Send the last frames of the exchange: the registered safe image in
    /// normal RUN frames, then frames with ProviderRun=STOP, as
    /// `_send_stop_frames`. Runs on the caller's thread after the TX thread
    /// has exited and handed its socket back.
    ///
    /// The RUN frames come first because a STOP frame says the provider is no
    /// longer running, so what a device does with the data in it is not ours
    /// to rely on. Only a RUN frame hands over the safe image as process data.
    ///
    /// A failed send does not end the sequence: one transient error must not
    /// cost the device the frames that follow.
    fn send_shutdown_frames(&self, mut send: impl FnMut(&[u8]) -> Result<(), String>) {
        // DATA_STATUS_PROVIDER_RUN is NOT set = STOP
        let stop_status = DATA_STATUS_VALID | DATA_STATUS_STATION_OK | DATA_STATUS_STATE;
        let cycle_time = Duration::from_micros(self.output_iocr.cycle_time_us());
        let run_frames = if plock(&self.safe_output).is_some() {
            SAFE_RUN_FRAME_COUNT
        } else {
            0
        };

        for i in 0..run_frames + STOP_FRAME_COUNT {
            if i > 0 {
                thread::sleep(cycle_time);
            }
            let frame = self.next_output_frame((i >= run_frames).then_some(stop_status));
            match send(&frame) {
                Ok(()) => plock(&self.stats).frames_sent += 1,
                Err(e) => self.emit_error(&format!("TX error during stop: {e}")),
            }
        }
    }
}

/// Buffer `data` as valid output of a submodule.
fn write_output(
    builder: &mut CyclicDataBuilder,
    slot: u16,
    subslot: u16,
    data: &[u8],
) -> Result<(), String> {
    builder.set_data(slot, subslot, data)?;
    builder.set_iops(slot, subslot, IOXS_GOOD);
    Ok(())
}

/// What an AR abort is reported as, by the controller and its callers alike.
pub fn ar_abort_message(status: u32) -> String {
    format!("AR aborted by device (PNIOStatus=0x{status:08X})")
}

/// Transmit loop - sends output frames at cycle rate, as `_tx_loop`. Owns
/// the TX socket and returns it on exit so `stop()` can send STOP frames.
fn tx_loop(shared: Arc<Shared>, mut sock: RawSocket) -> RawSocket {
    let cycle_time_us = shared.output_iocr.cycle_time_us();
    let cycle_time = Duration::from_micros(cycle_time_us);
    let mut next_send = Instant::now();
    let mut last_send = next_send;
    let mut first_frame = true;

    while shared.running.load(Ordering::SeqCst) {
        let now = Instant::now();

        if now >= next_send {
            // Transmit every cycle, FAULT included. Stopping TX expires the
            // device's DHT, which aborts the whole AR — so input frames can
            // never resume and FAULT becomes unrecoverable. IOCS is already
            // BAD in FAULT, so the device is told the data is not consumed.
            let frame = shared.next_output_frame(None);
            if let Err(e) = sock.send(&frame) {
                shared.emit_error(&format!("TX error: {e}"));
            }
            plock(&shared.stats).frames_sent += 1;

            if first_frame {
                first_frame = false;
            } else {
                // Calculate actual cycle time and jitter (skip first frame)
                let actual_us = (now - last_send).as_micros() as u64;
                let mut stats = plock(&shared.stats);
                stats.last_cycle_time_us = actual_us;
                let jitter = actual_us.abs_diff(cycle_time_us);
                if jitter > stats.max_jitter_us {
                    stats.max_jitter_us = jitter;
                }
                stats.min_cycle_time_us = stats.min_cycle_time_us.min(actual_us);
                stats.max_cycle_time_us = stats.max_cycle_time_us.max(actual_us);
                stats.cycle_time_sum_us += actual_us;
                stats.cycle_count += 1;
            }

            last_send = now;

            // Calculate next send time; if we're behind, catch up (the
            // reference additionally logs the number of missed cycles here).
            next_send += cycle_time;
            if next_send < now {
                next_send = now + cycle_time;
            }
        }

        // Sleep until just before the next cycle (100us spin margin, as the
        // reference's `next_send - perf_counter() - 0.0001`).
        let remaining = next_send.saturating_duration_since(Instant::now());
        let sleep_time = remaining.saturating_sub(Duration::from_micros(100));
        if sleep_time > Duration::ZERO {
            thread::sleep(sleep_time);
        }
    }

    sock
}

/// Whether this frame is evidence that the link is delivering usable data,
/// which is a narrower question than the DataValid bit alone.
///
/// A frame counts only when the provider says it is running, the data is
/// marked valid, the transfer reports no problem, and the frame is not
/// flagged to be disregarded. Each of those is a way for a device to keep
/// sending at cycle rate while delivering nothing: the frames arrive, so the
/// wire is fine, but treating them as proof of life would hold the receive
/// watchdog open against a link that has stopped carrying data.
///
/// Deliberately not part of the test: the station-problem indicator and the
/// primary/backup state. A device with a diagnosis pending still sends usable
/// process data, and refusing its frames would turn any pending diagnosis
/// into a dead link; primary versus backup belongs to a redundancy
/// arrangement this controller does not take part in.
///
/// This lives here rather than beside the bit predicates in `rt`, because it
/// is not a fact about the frame. It is this controller's policy on what it
/// will accept as proof of life, and a different consumer of the same frame —
/// a redundant-AR controller, say — would answer it differently.
fn frame_is_alive(frame: &RtFrame) -> bool {
    frame.is_valid() && frame.is_running() && !frame.is_ignored() && frame.transfer_status == 0
}

/// The watchdog half of one receive-loop pass: when nothing has satisfied the
/// timer for a whole period, count a timeout and re-arm for the next one.
///
/// Split out of [`rx_loop`] so the escalation can be exercised on its own,
/// without the loop and its capture around it.
fn check_receive_watchdog(shared: &Shared, watchdog: Duration) {
    let elapsed = plock(&shared.stats).last_receive_time.elapsed();
    if elapsed > watchdog {
        shared.handle_watchdog_timeout();
        plock(&shared.stats).last_receive_time = Instant::now();
    }
}

/// Receive loop - processes input frames from the device, as `_rx_loop`.
/// Uses the 1 ms recv timeout (the reference's rx socket timeout) to check
/// the watchdog and the run flag between frames.
fn rx_loop(shared: Arc<Shared>, mut sock: impl PacketSource) {
    let watchdog = Duration::from_micros(shared.input_iocr.watchdog_time_us());
    plock(&shared.stats).last_receive_time = Instant::now();

    while shared.running.load(Ordering::SeqCst) {
        match sock.recv_frame(Duration::from_millis(1)) {
            Ok(Some(data)) => shared.process_input_frame(&data),
            Ok(None) => {}
            Err(e) => {
                // Leaving the loop ends the only thing that watches this
                // link. Without the transition the controller would keep
                // reporting RUNNING for the rest of the session while no
                // frame is ever received again and no watchdog ever runs:
                // permanently deaf, and saying it is fine. A caller polling
                // the state, and the abort that hangs off it, would never
                // learn. The socket is gone either way, so FAULT is the
                // truthful state, not a pessimistic one.
                if shared.running.load(Ordering::SeqCst) {
                    shared.emit_error(&format!("RX error: {e}"));
                    // `stop` moves the state to Stopping before it clears the
                    // run flag, so a socket torn down in that window would
                    // otherwise be recorded as a fault on an orderly shutdown.
                    // Starting counts as up: this thread runs before `start`
                    // reports RUNNING.
                    shared.transition_if(CyclicState::Fault, |state| {
                        !matches!(state, CyclicState::Stopping | CyclicState::Stopped)
                    });
                }
                break;
            }
        }

        // Every pass, not only the ones where the socket went idle. The
        // capture is filtered on the PROFINET EtherType alone, so every frame
        // from every station on the segment — and our own transmissions —
        // arrives here and is discarded in software. Checking the watchdog
        // only when nothing arrived made the time to escalate a function of
        // foreign traffic: a busy segment, or a short enough cycle, and the
        // check never ran at all.
        check_receive_watchdog(&shared, watchdog);
    }
}

/// RT_CLASS_1 cyclic data exchange controller (CyclicController): TX thread
/// sends output data at the configured rate, RX thread receives and
/// validates input data, a watchdog escalates to FAULT after consecutive
/// timeouts, and IOCS bytes acknowledge received input.
pub struct CyclicController {
    /// Network interface name (e.g., "en7").
    pub interface: String,
    shared: Arc<Shared>,
    tx_thread: Option<JoinHandle<RawSocket>>,
    rx_thread: Option<JoinHandle<()>>,
}

impl CyclicController {
    /// New controller in IDLE state. Errors if the output cycle time is
    /// below 1 ms (the `std::thread::sleep` pacing of the TX loop cannot
    /// reliably do sub-millisecond cycles, matching the reference's guard).
    /// `max_consecutive_timeouts` of 0 means never enter FAULT.
    pub fn new(
        interface: &str,
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        input_iocr: IocrConfig,
        output_iocr: IocrConfig,
        max_consecutive_timeouts: u32,
    ) -> Result<CyclicController, String> {
        if output_iocr.cycle_time_ms() < 1.0 {
            return Err(format!(
                "Cycle time {:.2}ms is below 1ms — not reliably achievable \
                 with thread-sleep pacing",
                output_iocr.cycle_time_ms()
            ));
        }

        let rx_counter_step =
            input_iocr.send_clock_factor as u32 * input_iocr.reduction_ratio as u32;
        let tx_counter_step =
            output_iocr.send_clock_factor as u32 * output_iocr.reduction_ratio as u32;

        // Initialize all IOPS to good
        let mut output_builder = CyclicDataBuilder::new(output_iocr.clone());
        output_builder.set_all_iops(IOXS_GOOD);

        Ok(CyclicController {
            interface: interface.to_string(),
            shared: Arc::new(Shared {
                src_mac,
                dst_mac,
                input_iocr,
                output_iocr,
                max_consecutive_timeouts,
                state: Mutex::new(CyclicState::Idle),
                running: AtomicBool::new(false),
                ever_faulted: AtomicBool::new(false),
                cycle_counter: Mutex::new(0),
                output_builder: Mutex::new(output_builder),
                input_data: Mutex::new(HashMap::new()),
                last_rx_cycle_counter: Mutex::new(None),
                rx_counter_step,
                tx_counter_step,
                callbacks: Mutex::new(Callbacks::default()),
                stats: Mutex::new(CyclicStats::new()),
                safe_output: Mutex::new(None),
                abort_status: Mutex::new(None),
            }),
            tx_thread: None,
            rx_thread: None,
        })
    }

    /// Controller MAC address.
    pub fn src_mac(&self) -> [u8; 6] {
        self.shared.src_mac
    }

    /// Device MAC address.
    pub fn dst_mac(&self) -> [u8; 6] {
        self.shared.dst_mac
    }

    /// IOCR config for input data (device -> controller).
    pub fn input_iocr(&self) -> &IocrConfig {
        &self.shared.input_iocr
    }

    /// IOCR config for output data (controller -> device).
    pub fn output_iocr(&self) -> &IocrConfig {
        &self.shared.output_iocr
    }

    /// Current controller state.
    pub fn state(&self) -> CyclicState {
        *plock(&self.shared.state)
    }

    /// Whether the link has been declared dead at any point since [`start`].
    ///
    /// [`CyclicController::state`] answers what is true now, which for a fault
    /// is a poor question: the next accepted frame pulls the state back to
    /// running, so a consumer polling at intervals can watch a link die and
    /// come back without ever seeing it. This answers what happened.
    ///
    /// [`start`]: CyclicController::start
    pub fn ever_faulted(&self) -> bool {
        self.shared.ever_faulted.load(Ordering::SeqCst)
    }

    /// True if the controller is currently running.
    pub fn is_running(&self) -> bool {
        self.state() == CyclicState::Running
    }

    /// Snapshot of the current statistics.
    pub fn stats(&self) -> CyclicStats {
        plock(&self.shared.stats).clone()
    }

    /// Current TX cycle counter value.
    pub fn cycle_counter(&self) -> u16 {
        *plock(&self.shared.cycle_counter)
    }

    /// Last received cycle counter, if any frame has been tracked yet.
    pub fn last_rx_cycle_counter(&self) -> Option<u16> {
        *plock(&self.shared.last_rx_cycle_counter)
    }

    /// Transition to a new state (no-op if unchanged), firing the
    /// state-change callback. Public port of `_transition`, also the hook
    /// tests use to drive the state machine without sockets.
    pub fn transition(&self, new_state: CyclicState) {
        self.shared.transition(new_state)
    }

    /// Set output data for the next cycle (any thread; double-buffered).
    /// Errors if the controller is in FAULT or STOPPED state.
    pub fn set_output_data(&self, slot: u16, subslot: u16, data: &[u8]) -> Result<(), String> {
        // Checked with the builder held: a transition to a locked state writes
        // the safe image after changing the state, so it either refuses this
        // write or overwrites it.
        let mut builder = plock(&self.shared.output_builder);
        let state = self.state();
        if output_writes_locked(state) {
            return Err(format!("Cannot set output data in {state} state"));
        }
        write_output(&mut builder, slot, subslot, data)
    }

    /// Put the image registered with [`CyclicController::set_safe_output`] on
    /// the wire from the next cycle on.
    ///
    /// Allowed in FAULT, where [`CyclicController::set_output_data`] is not,
    /// so a shutdown can command it whatever state it finds.
    pub fn drive_safe_output(&self) -> Result<(), String> {
        let Some((slot, subslot, data)) = plock(&self.shared.safe_output).clone() else {
            return Err("no safe output image registered".to_string());
        };
        let state = self.state();
        if matches!(state, CyclicState::Stopping | CyclicState::Stopped) {
            return Err(format!("Cannot drive the safe output in {state} state"));
        }
        write_output(
            &mut plock(&self.shared.output_builder),
            slot,
            subslot,
            &data,
        )
    }

    /// PNIOStatus of an AR abort signalled by the device, or None. While it is
    /// set the controller stays in FAULT, even if frames keep arriving.
    pub fn abort_status(&self) -> Option<u32> {
        *plock(&self.shared.abort_status)
    }

    /// Handler for an AR abort by the device (RTA ERROR PDU), for
    /// [`crate::alarm_listener::AlarmListener::add_abort_callback`]. It takes
    /// the PNIOStatus, enters FAULT whatever `max_consecutive_timeouts` says
    /// and reports through [`CyclicController::on_error`]; without it nobody
    /// would learn that the AR the frames go into is gone.
    pub fn ar_abort_handler(&self) -> impl Fn(u32) + Send + Sync + 'static {
        let shared = Arc::clone(&self.shared);
        move |status| shared.notify_ar_abort(status)
    }

    /// Latest input data from the device for a slot/subslot, or None if
    /// nothing was received yet or the device marked the payload BAD.
    ///
    /// Data whose IOPS is BAD must not be used: the device is saying the
    /// payload is not valid (module pulled, sensor faulted) while still
    /// sending the stale bytes. Use [`Self::get_input_data_allow_bad`] to see
    /// them anyway, or [`Self::get_input_status`] for the raw IOPS.
    pub fn get_input_data(&self, slot: u16, subslot: u16) -> Option<Vec<u8>> {
        plock(&self.shared.input_data)
            .get(&(slot, subslot))
            .filter(|entry| entry.is_good())
            .map(|entry| entry.data.clone())
    }

    /// Latest input data regardless of the provider status.
    pub fn get_input_data_allow_bad(&self, slot: u16, subslot: u16) -> Option<Vec<u8>> {
        plock(&self.shared.input_data)
            .get(&(slot, subslot))
            .map(|entry| entry.data.clone())
    }

    /// Raw provider status (IOPS) the device sent for a submodule (0x80 =
    /// GOOD), or None if nothing was received yet.
    pub fn get_input_status(&self, slot: u16, subslot: u16) -> Option<u8> {
        plock(&self.shared.input_data)
            .get(&(slot, subslot))
            .map(|entry| entry.iops)
    }

    /// Whether the device currently reports GOOD provider status.
    pub fn is_input_good(&self, slot: u16, subslot: u16) -> bool {
        plock(&self.shared.input_data)
            .get(&(slot, subslot))
            .is_some_and(InputEntry::is_good)
    }

    /// Register the callback for input data updates, invoked from the RX
    /// thread as `callback(slot, subslot, data)` per received data object.
    /// Objects of length 0 (submodules without IO data) are not delivered;
    /// their IOPS still reaches [`CyclicController::on_input_status`].
    pub fn on_input<F: Fn(u16, u16, &[u8]) + Send + Sync + 'static>(&self, callback: F) {
        plock(&self.shared.callbacks).on_input_data = Some(Arc::new(callback));
    }

    /// Register the callback for provider-status (IOPS) transitions, invoked
    /// from the RX thread as `callback(slot, subslot, iops)` whenever a
    /// submodule flips between GOOD and BAD. That is how a device disowns its
    /// input data without dropping the AR — the frames keep arriving with
    /// stale payload — so this is the only notification there is.
    pub fn on_input_status<F: Fn(u16, u16, u8) + Send + Sync + 'static>(&self, callback: F) {
        plock(&self.shared.callbacks).on_input_status = Some(Arc::new(callback));
    }

    /// Register the callback for watchdog timeouts.
    pub fn on_timeout<F: Fn() + Send + Sync + 'static>(&self, callback: F) {
        plock(&self.shared.callbacks).on_timeout = Some(Arc::new(callback));
    }

    /// Register the callback for communication errors.
    pub fn on_error<F: Fn(&str) + Send + Sync + 'static>(&self, callback: F) {
        plock(&self.shared.callbacks).on_error = Some(Arc::new(callback));
    }

    /// Register the callback for state transitions.
    pub fn on_state_change<F: Fn(CyclicState, CyclicState) + Send + Sync + 'static>(
        &self,
        callback: F,
    ) {
        plock(&self.shared.callbacks).on_state_change = Some(Arc::new(callback));
    }

    /// Parse and process a received raw Ethernet frame. Socket-free port of
    /// `_process_input_frame`, called by the RX loop and unit tests.
    pub fn process_input_frame(&self, data: &[u8]) {
        self.shared.process_input_frame(data)
    }

    /// Track a received cycle counter for gap/duplicate/out-of-order
    /// detection. Socket-free port of `_track_cycle_counter`.
    pub fn track_cycle_counter(&self, rx_counter: u16) {
        self.shared.track_cycle_counter(rx_counter)
    }

    /// Handle a watchdog timeout event. Socket-free port of
    /// `_handle_watchdog_timeout`, called by the RX loop and unit tests.
    pub fn handle_watchdog_timeout(&self) {
        self.shared.handle_watchdog_timeout()
    }

    /// Advance the TX cycle counter and build the next output Ethernet frame
    /// from the send buffer (the frame-building half of
    /// `_send_output_frame`; the TX loop sends what this returns).
    pub fn next_output_frame(&self, data_status: Option<u8>) -> Vec<u8> {
        self.shared.next_output_frame(data_status)
    }

    /// Start cyclic data exchange: create the separate TX/RX sockets
    /// (PROFINET-filtered, like the reference's paired raw sockets) and
    /// spawn the TX/RX threads. Bench-validated (needs a live interface and
    /// capture privileges).
    pub fn start(&mut self) -> Result<(), String> {
        let state = self.state();
        if !matches!(
            state,
            CyclicState::Idle | CyclicState::Stopped | CyclicState::Fault
        ) {
            return Err(format!("Cannot start from {state} state"));
        }
        if state == CyclicState::Idle {
            // Clearing it below would hide an AR that is already gone.
            if let Some(status) = self.abort_status() {
                return Err(format!("{} before start", ar_abort_message(status)));
            }
        }

        *plock(&self.shared.abort_status) = None;
        self.shared.transition(CyclicState::Starting);
        self.shared.running.store(true, Ordering::SeqCst);
        plock(&self.shared.stats).reset();
        self.shared.ever_faulted.store(false, Ordering::SeqCst);
        *plock(&self.shared.last_rx_cycle_counter) = None;

        // Create separate TX and RX sockets
        let tx_sock = RawSocket::open(&self.interface, Some(ETHERTYPE_PROFINET))?;
        let rx_sock = RawSocket::open(&self.interface, Some(ETHERTYPE_PROFINET))?;

        // Swap initial data into send buffer
        plock(&self.shared.output_builder).swap();

        let shared = Arc::clone(&self.shared);
        self.tx_thread = Some(
            thread::Builder::new()
                .name(format!("CyclicTX-{}", self.interface))
                .spawn(move || tx_loop(shared, tx_sock))
                .map_err(|e| format!("failed to spawn TX thread: {e}"))?,
        );

        let shared = Arc::clone(&self.shared);
        self.rx_thread = Some(
            thread::Builder::new()
                .name(format!("CyclicRX-{}", self.interface))
                .spawn(move || rx_loop(shared, rx_sock))
                .map_err(|e| format!("failed to spawn RX thread: {e}"))?,
        );

        self.finish_start();
        Ok(())
    }

    /// Report RUNNING, unless a thread already left STARTING for FAULT.
    fn finish_start(&self) {
        self.shared
            .transition_if(CyclicState::Running, |state| state == CyclicState::Starting);
    }

    /// Register the safe output image (typically an all-zero control
    /// byte). Every stop path — [`CyclicController::stop`],
    /// [`CyclicController::stop_safe`], and the panic-unwind `Drop` — forces
    /// this image into the frame buffer and sends it in RUN frames BEFORE the
    /// STOP frames go out, so a stop can never latch a stale unsafe byte on
    /// the device (a device holds the last output state it received).
    ///
    /// Entering FAULT applies it as well, at once. It stays in effect when the
    /// link recovers, until the next [`CyclicController::set_output_data`].
    pub fn set_safe_output(&self, slot: u16, subslot: u16, data: &[u8]) {
        *plock(&self.shared.safe_output) = Some((slot, subslot, data.to_vec()));
    }

    /// [`CyclicController::stop`], but forcing `data` into `slot`/`subslot`
    /// first: the STOP frames carry the caller-supplied safe bytes, not
    /// whatever was last buffered.
    pub fn stop_safe(&mut self, slot: u16, subslot: u16, data: &[u8]) {
        self.set_safe_output(slot, subslot, data);
        self.stop();
    }

    /// Stop cyclic exchange gracefully, in the reference's BUG-1 order:
    /// signal the threads to exit, join the TX thread and take back its
    /// socket, send the safe image in RUN frames and then the STOP frames
    /// (ProviderRun cleared) on it, then join the RX thread. Applies the
    /// registered safe output image (see
    /// [`CyclicController::set_safe_output`]) before anything else, even when
    /// not running.
    pub fn stop(&mut self) {
        self.shared.apply_safe_output();
        if !self.shared.running.load(Ordering::SeqCst) {
            return;
        }

        self.shared.transition(CyclicState::Stopping);

        // 1. Signal threads to exit BEFORE sending stop frames
        self.shared.running.store(false, Ordering::SeqCst);

        // 2.+3. Wait for the TX thread first — it hands its socket back, so
        // the STOP frames go out with no concurrent socket access or cycle
        // counter mutation.
        if let Some(handle) = self.tx_thread.take() {
            if let Ok(mut sock) = handle.join() {
                self.shared.send_shutdown_frames(|frame| sock.send(frame));
            }
        }

        // 4. Wait for the RX thread (its 1 ms recv timeout sees the run
        // flag; no socket close needed to unblock it). Sockets drop here.
        if let Some(handle) = self.rx_thread.take() {
            let _ = handle.join();
        }

        self.shared.transition(CyclicState::Stopped);
    }
}

impl fmt::Debug for CyclicController {
    /// The reference's `__repr__`: interface, frame ids, state.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CyclicController({}, out_id=0x{:04X}, in_id=0x{:04X}, {})",
            self.interface,
            self.shared.output_iocr.frame_id,
            self.shared.input_iocr.frame_id,
            self.state()
        )
    }
}

impl Drop for CyclicController {
    /// Stop on drop, the reference's context-manager `__exit__`.
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    //! In-crate tests for the safe-stop path: they reach the private
    //! `Shared` buffers to prove what the STOP frames would actually carry,
    //! which the public API deliberately does not expose.

    use super::*;
    use crate::rt::{IoDataObject, DATA_STATUS_IGNORE, IOCR_TYPE_INPUT, IOCR_TYPE_OUTPUT};

    fn iocr(iocr_type: u16, frame_id: u16) -> IocrConfig {
        IocrConfig {
            iocr_type,
            iocr_reference: 1,
            frame_id,
            send_clock_factor: 32,
            reduction_ratio: 32,
            phase: 0,
            watchdog_factor: 3,
            data_length: 40,
            objects: vec![IoDataObject {
                slot: 1,
                subslot: 1,
                frame_offset: 0,
                data_length: 4,
                iops_offset: 4,
                iocs_offset: None,
            }],
        }
    }

    fn controller() -> CyclicController {
        CyclicController::new(
            "eth0",
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            iocr(IOCR_TYPE_INPUT, 0xC001),
            iocr(IOCR_TYPE_OUTPUT, 0xC000),
            3,
        )
        .unwrap()
    }

    /// The slot 1/1 data bytes of the SEND buffer — what the next TX or
    /// STOP frame would carry on the wire.
    fn send_bytes(c: &CyclicController) -> Vec<u8> {
        plock(&c.shared.output_builder).build()[0..4].to_vec()
    }

    /// The DataStatus a healthy provider sends, the same combination our own
    /// TX path uses for a running frame.
    const ALIVE: u8 =
        DATA_STATUS_VALID | DATA_STATUS_PROVIDER_RUN | DATA_STATUS_STATION_OK | DATA_STATUS_STATE;

    /// An Ethernet+RT input frame from the device, alive or disowned.
    fn device_frame(alive: bool) -> Vec<u8> {
        // Disowned here means the data is not marked valid, the plainest of
        // the several ways a device can keep sending without delivering.
        device_frame_with(
            if alive {
                ALIVE
            } else {
                ALIVE & !DATA_STATUS_VALID
            },
            0,
        )
    }

    /// An Ethernet+RT input frame carrying an exact status pair.
    fn device_frame_with(data_status: u8, transfer_status: u8) -> Vec<u8> {
        let rt = RtFrame {
            frame_id: 0xC001,
            cycle_counter: 1,
            data_status,
            transfer_status,
            payload: vec![0x80, 0x00, 0x00, 0x00, 0x80],
        };
        let mut f = Vec::new();
        f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst: us
        f.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]); // src: device
        f.extend_from_slice(&ETHERTYPE_PROFINET.to_be_bytes());
        f.extend_from_slice(&rt.to_bytes());
        f
    }

    #[test]
    fn invalid_frames_do_not_feed_the_watchdog_or_clear_fault() {
        let c = controller();
        // Pretend the RX watchdog already escalated.
        c.shared.transition(CyclicState::Fault);
        plock(&c.shared.stats).consecutive_timeouts = 3;

        // A device that keeps sending INVALID frames (provider stopped, data
        // BAD/substitute) must not look like a live link: otherwise FAULT
        // never sticks and the control loop's abort-on-FAULT never fires.
        c.process_input_frame(&device_frame(false));
        assert_eq!(
            plock(&c.shared.stats).consecutive_timeouts,
            3,
            "an invalid frame must not reset the watchdog"
        );
        assert_eq!(
            c.state(),
            CyclicState::Fault,
            "an invalid frame must not clear FAULT"
        );
        assert_eq!(plock(&c.shared.stats).frames_invalid, 1);

        // A valid frame is genuine liveness: watchdog reset + recovery.
        c.process_input_frame(&device_frame(true));
        assert_eq!(plock(&c.shared.stats).consecutive_timeouts, 0);
        assert_eq!(c.state(), CyclicState::Running);
    }

    #[test]
    fn an_invalid_frame_does_not_re_arm_the_receive_watchdog() {
        // `consecutive_timeouts` is not what the watchdog reads. The rx loop
        // compares `last_receive_time` against the watchdog period, so that is
        // the field an invalid frame must leave alone — otherwise a device
        // streaming invalid frames at cycle rate keeps the timer from ever
        // expiring and the escalation to FAULT never happens at all.
        let c = controller();
        let armed = Instant::now() - Duration::from_secs(1);
        plock(&c.shared.stats).last_receive_time = armed;

        c.process_input_frame(&device_frame(false));
        assert_eq!(
            plock(&c.shared.stats).last_receive_time,
            armed,
            "an invalid frame must not re-arm the watchdog timer"
        );
        assert_eq!(plock(&c.shared.stats).last_accepted_time, None);

        c.process_input_frame(&device_frame(true));
        assert!(
            plock(&c.shared.stats).last_receive_time > armed,
            "a valid frame re-arms it"
        );
    }

    #[test]
    fn the_longest_gap_survives_a_watchdog_timeout() {
        let c = controller();

        // Drive the real sequence rather than hand-setting the outcome: an
        // accepted frame, then the watchdog firing twice, then the frame that
        // ends the outage. What this pins is that the timeout re-arms
        // `last_receive_time` and leaves `last_accepted_time` alone — the
        // invariant the whole measurement rests on, and the one a plausible
        // wrong implementation breaks without any test noticing.
        c.process_input_frame(&device_frame(true));
        plock(&c.shared.stats).last_accepted_time =
            Some(Instant::now() - Duration::from_millis(500));

        c.handle_watchdog_timeout();
        c.handle_watchdog_timeout();

        c.process_input_frame(&device_frame(true));

        let stats = plock(&c.shared.stats);
        assert!(
            stats.max_rx_interval_us >= 500_000,
            "the gap spanning the outage must be recorded, got {}us",
            stats.max_rx_interval_us
        );
        assert!(
            stats.last_rx_interval_us >= 500_000,
            "the last interval is the one that ended the outage"
        );
        // The steady-state figures stay out of it: an outage is not jitter.
        assert_eq!(stats.rx_interval_count, 0, "no interval counts as steady");
        assert_eq!(stats.max_rx_jitter_us, 0);
    }

    #[test]
    fn the_ways_a_device_can_send_without_delivering_are_all_disowned() {
        // Each of these keeps frames arriving at cycle rate while the device
        // is not actually delivering usable data. None may satisfy the
        // watchdog. The provider-stop case is the one our own TX path sends
        // when it shuts down, so it is not hypothetical.
        for (name, frame) in [
            (
                "provider stopped",
                device_frame_with(ALIVE & !DATA_STATUS_PROVIDER_RUN, 0),
            ),
            (
                "data not valid",
                device_frame_with(ALIVE & !DATA_STATUS_VALID, 0),
            ),
            (
                "frame flagged to be disregarded",
                device_frame_with(ALIVE | DATA_STATUS_IGNORE, 0),
            ),
            ("transfer problem reported", device_frame_with(ALIVE, 0x01)),
        ] {
            let c = controller();
            let armed = Instant::now() - Duration::from_secs(1);
            plock(&c.shared.stats).last_receive_time = armed;

            c.process_input_frame(&frame);

            assert_eq!(
                plock(&c.shared.stats).last_receive_time,
                armed,
                "{name}: must not re-arm the watchdog"
            );
            assert_eq!(plock(&c.shared.stats).frames_invalid, 1, "{name}: counted");
        }
    }

    #[test]
    fn a_pending_station_problem_is_still_a_live_link() {
        // A device with a diagnosis pending goes on delivering process data.
        // Refusing its frames would turn every pending diagnosis into a dead
        // link, so the station-problem indicator is deliberately not part of
        // the liveness test.
        let c = controller();
        let armed = Instant::now() - Duration::from_secs(1);
        plock(&c.shared.stats).last_receive_time = armed;

        c.process_input_frame(&device_frame_with(ALIVE & !DATA_STATUS_STATION_OK, 0));

        assert!(
            plock(&c.shared.stats).last_receive_time > armed,
            "a pending diagnosis must not look like a dead link"
        );
    }

    #[test]
    fn a_fault_is_remembered_after_the_link_recovers() {
        // The state does not stay in FAULT — the next accepted frame pulls it
        // back — so a consumer polling the state can watch a link die and come
        // back without ever seeing it. The controller remembers.
        let c = controller();
        c.shared.transition(CyclicState::Running);
        assert!(!c.ever_faulted());

        c.shared.transition(CyclicState::Fault);
        c.process_input_frame(&device_frame(true));

        assert_eq!(c.state(), CyclicState::Running, "the link recovered");
        assert!(c.ever_faulted(), "and the fault is still on the record");
    }

    #[test]
    fn a_callback_may_call_back_into_the_controller() {
        // The registry lock is released before a handler runs, so a handler
        // that touches the controller does not deadlock the receive thread.
        // Held across the call, this test hangs rather than fails.
        let c = controller();
        c.shared.transition(CyclicState::Running);

        // The timeout handler reaches back into the controller, which takes
        // the same registry lock again. `Mutex` is not reentrant, so holding
        // it across the call would park the thread here forever.
        let shared = Arc::clone(&c.shared);
        c.on_timeout(move || shared.emit_error("re-entered from a handler"));

        let reached = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&reached);
        c.on_error(move |_| flag.store(true, Ordering::SeqCst));

        c.handle_watchdog_timeout();

        assert!(
            reached.load(Ordering::SeqCst),
            "the re-entrant call went through"
        );
    }

    /// A capture that hands over exactly what a test scripts.
    ///
    /// It also moves time: each call back-dates the watchdog's timer, so a
    /// period of silence can be expressed without a test sleeping through one.
    struct ScriptedSource {
        shared: Arc<Shared>,
        /// Returned on every call until `passes` runs out.
        step: Box<dyn FnMut() -> Result<Option<Vec<u8>>, String> + Send>,
        passes: usize,
        age: Duration,
    }

    impl PacketSource for ScriptedSource {
        fn recv_frame(&mut self, _timeout: Duration) -> Result<Option<Vec<u8>>, String> {
            if self.passes == 0 {
                self.shared.running.store(false, Ordering::SeqCst);
                return Ok(None);
            }
            self.passes -= 1;
            plock(&self.shared.stats).last_receive_time = Instant::now() - self.age;
            (self.step)()
        }
    }

    #[test]
    fn a_receive_error_while_starting_is_not_covered_by_running() {
        let c = controller();
        c.shared.transition(CyclicState::Starting);
        c.shared.running.store(true, Ordering::SeqCst);
        let source = ScriptedSource {
            shared: Arc::clone(&c.shared),
            step: Box::new(|| Err("gone".to_string())),
            passes: 1,
            age: Duration::ZERO,
        };
        rx_loop(Arc::clone(&c.shared), source);
        assert_eq!(c.state(), CyclicState::Fault);

        c.finish_start();
        assert_eq!(c.state(), CyclicState::Fault);
        assert!(c.ever_faulted());
    }

    #[test]
    fn a_start_without_an_error_ends_in_running() {
        let c = controller();
        c.shared.transition(CyclicState::Starting);
        c.finish_start();
        assert_eq!(c.state(), CyclicState::Running);
    }

    #[test]
    fn a_source_that_never_goes_idle_still_reaches_fault() {
        // The decision under test belongs to the loop, not to the escalation:
        // the watchdog must be consulted on every pass and not only when the
        // capture handed over nothing. This source never hands over nothing —
        // which is what a short cycle, or any other station on the segment,
        // produces — so a loop that only checks when idle never escalates and
        // this test hangs in RUNNING until the script runs out.
        let c = controller(); // faults after 3 consecutive timeouts
        c.shared.transition(CyclicState::Running);
        c.shared.running.store(true, Ordering::SeqCst);

        let frame = device_frame(false);
        let source = ScriptedSource {
            shared: Arc::clone(&c.shared),
            step: Box::new(move || Ok(Some(frame.clone()))),
            passes: 3,
            age: Duration::from_secs(1),
        };

        rx_loop(Arc::clone(&c.shared), source);

        assert_eq!(c.state(), CyclicState::Fault);
        assert_eq!(plock(&c.shared.stats).frames_invalid, 3);
    }

    #[test]
    fn a_receive_error_ends_the_loop_in_fault() {
        let c = controller();
        c.shared.transition(CyclicState::Running);
        c.shared.running.store(true, Ordering::SeqCst);

        let source = ScriptedSource {
            shared: Arc::clone(&c.shared),
            step: Box::new(|| Err("capture handle gone".to_string())),
            passes: 1,
            age: Duration::ZERO,
        };

        rx_loop(Arc::clone(&c.shared), source);

        assert_eq!(
            c.state(),
            CyclicState::Fault,
            "a loop that cannot receive must not leave the link reported as running"
        );
    }

    #[test]
    fn a_socket_torn_down_by_the_shutdown_is_not_reported() {
        // `stop` clears the run flag while the loop is blocked in the capture,
        // and tearing the handle down is what makes that call return an error.
        // Both have to happen with the loop running, or the guard that keeps
        // quiet about it is never reached: entering with the flag already
        // clear means the loop body does not execute at all.
        let c = controller();
        c.shared.transition(CyclicState::Stopping);
        c.shared.running.store(true, Ordering::SeqCst);

        let said = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&said);
        c.on_error(move |_| flag.store(true, Ordering::SeqCst));

        let shared = Arc::clone(&c.shared);
        let source = ScriptedSource {
            shared: Arc::clone(&c.shared),
            step: Box::new(move || {
                shared.running.store(false, Ordering::SeqCst);
                Err("capture handle gone".to_string())
            }),
            passes: 1,
            age: Duration::ZERO,
        };

        rx_loop(Arc::clone(&c.shared), source);

        assert!(
            !said.load(Ordering::SeqCst),
            "an orderly stop is not an error"
        );
        assert_eq!(c.state(), CyclicState::Stopping);
        assert!(!c.ever_faulted());
    }

    #[test]
    fn a_link_that_was_already_stopping_does_not_fault() {
        // The second guard: the error is worth reporting — the caller asked
        // for a stop, not for the handle to break — but a link that was no
        // longer running cannot die, and faulting here would put an orderly
        // shutdown on the record as a failure.
        let c = controller();
        c.shared.transition(CyclicState::Stopping);
        c.shared.running.store(true, Ordering::SeqCst);

        let said = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&said);
        c.on_error(move |_| flag.store(true, Ordering::SeqCst));

        let source = ScriptedSource {
            shared: Arc::clone(&c.shared),
            step: Box::new(|| Err("capture handle gone".to_string())),
            passes: 1,
            age: Duration::ZERO,
        };

        rx_loop(Arc::clone(&c.shared), source);

        assert!(said.load(Ordering::SeqCst), "the error is still reported");
        assert_eq!(c.state(), CyclicState::Stopping);
        assert!(!c.ever_faulted());
    }

    #[test]
    fn a_device_that_disowns_its_data_still_escalates_to_fault() {
        // The end-to-end claim: a device sending at cycle rate with its data
        // marked invalid must reach FAULT. Every frame arrives, so the receive
        // loop never sees an idle socket — which is why the watchdog check
        // cannot live in the idle branch.
        let c = controller(); // faults after 3 consecutive timeouts
        c.shared.transition(CyclicState::Running);
        let watchdog = Duration::from_millis(10);

        for _ in 0..3 {
            // A period's worth of time has passed, and the device spent it
            // sending frames it disowns.
            plock(&c.shared.stats).last_receive_time = Instant::now() - Duration::from_millis(50);
            c.process_input_frame(&device_frame(false));
            check_receive_watchdog(&c.shared, watchdog);
        }

        assert_eq!(c.state(), CyclicState::Fault);
        assert_eq!(plock(&c.shared.stats).frames_invalid, 3);
    }

    #[test]
    fn a_run_of_disowned_frames_stays_out_of_the_jitter_figures() {
        // A run of invalid frames shorter than one watchdog period counts no
        // timeout at all, so `consecutive_timeouts` stays 0. It still opens a
        // gap between the accepted frames on either side, and feeding that gap
        // to the jitter figures would report an outage as steady-state jitter.
        let c = controller();
        c.process_input_frame(&device_frame(true));
        plock(&c.shared.stats).last_accepted_time =
            Some(Instant::now() - Duration::from_millis(200));

        c.process_input_frame(&device_frame(false));
        c.process_input_frame(&device_frame(true));

        let stats = plock(&c.shared.stats);
        assert_eq!(stats.consecutive_timeouts, 0, "no timeout was involved");
        assert!(
            stats.max_rx_interval_us >= 200_000,
            "the gap is still the longest one seen"
        );
        assert_eq!(
            stats.rx_interval_count, 0,
            "a disturbed interval is not steady-state jitter"
        );
        assert_eq!(stats.max_rx_jitter_us, 0);
    }

    #[test]
    fn stop_image_is_immutable_once_shutdown_started() {
        // Once a shutdown has begun, stop() has already applied the safe
        // output and the STOP frames will carry it. A late
        // write must not be able to put a command byte back into that image,
        // so writes are locked from Stopping onwards — not only once Stopped.
        assert!(
            output_writes_locked(CyclicState::Stopping),
            "the STOP image must be immutable while stopping"
        );
        assert!(output_writes_locked(CyclicState::Fault));
        assert!(output_writes_locked(CyclicState::Stopped));
        // Healthy states still accept commands.
        assert!(!output_writes_locked(CyclicState::Idle));
        assert!(!output_writes_locked(CyclicState::Starting));
        assert!(!output_writes_locked(CyclicState::Running));
    }

    #[test]
    fn stop_safe_forces_safe_bytes_before_stop_frames() {
        let mut c = controller();
        c.set_output_data(1, 1, &[0x01, 0xAA, 0xBB, 0xCC]).unwrap();
        // Promote into the send buffer, as the TX loop would: the unsafe
        // safe byte is now what a plain stop's STOP frames would carry.
        plock(&c.shared.output_builder).swap();
        assert_eq!(send_bytes(&c), [0x01, 0xAA, 0xBB, 0xCC]);
        c.stop_safe(1, 1, &[0x00, 0x00, 0x00, 0x00]);
        assert_eq!(
            send_bytes(&c),
            [0x00; 4],
            "STOP frames must carry the safe image, not the last buffered byte"
        );
    }

    #[test]
    fn drop_path_applies_registered_safe_output() {
        let mut c = controller();
        c.set_output_data(1, 1, &[0x01; 4]).unwrap();
        plock(&c.shared.output_builder).swap();
        c.set_safe_output(1, 1, &[0x00; 4]);
        // stop() is exactly what Drop runs; it must force the registered
        // safe image even on a controller that is not running.
        c.stop();
        assert_eq!(send_bytes(&c), [0x00; 4]);
    }

    #[test]
    fn output_path_survives_poisoned_output_builder() {
        let mut c = controller();
        c.set_output_data(1, 1, &[0x01; 4]).unwrap();
        plock(&c.shared.output_builder).swap();
        // Poison the output-builder mutex the way a panicking peer thread
        // would: unwind while holding the guard.
        let shared = Arc::clone(&c.shared);
        let _ = thread::spawn(move || {
            let _guard = shared.output_builder.lock().unwrap();
            panic!("poison the output builder");
        })
        .join();
        assert!(c.shared.output_builder.is_poisoned());
        // The safety-critical write path must still command the safe value
        // instead of panicking on the poisoned lock.
        c.set_output_data(1, 1, &[0x00; 4]).unwrap();
        c.stop_safe(1, 1, &[0x00; 4]);
        assert_eq!(send_bytes(&c), [0x00; 4]);
    }

    #[test]
    fn the_safe_image_reaches_the_wire_in_fault() {
        let c = controller();
        c.set_safe_output(1, 1, &[0; 4]);
        c.set_output_data(1, 1, &[1; 4]).unwrap();
        c.shared.transition(CyclicState::Running);
        c.shared.next_output_frame(None);
        assert_eq!(send_bytes(&c), [1; 4]);

        // Entering FAULT is enough, whether or not the caller reacts to it.
        c.shared.transition(CyclicState::Fault);
        assert_eq!(send_bytes(&c), [0; 4]);
        assert!(c.set_output_data(1, 1, &[1; 4]).is_err());
        c.drive_safe_output().unwrap();
        c.shared.next_output_frame(None);
        assert_eq!(send_bytes(&c), [0; 4]);
    }

    /// (first data byte, ProviderRun set) of every frame of a shutdown whose
    /// sends all return `outcome`.
    fn shutdown_frames(c: &CyclicController, outcome: Result<(), String>) -> Vec<(u8, bool)> {
        let mut seen = Vec::new();
        c.shared.send_shutdown_frames(|frame| {
            // Ethernet header with the VLAN tag (18), then the RT frame.
            let rt = RtFrame::from_bytes(&frame[18..]).unwrap();
            seen.push((
                rt.payload[0],
                rt.data_status & DATA_STATUS_PROVIDER_RUN != 0,
            ));
            outcome.clone()
        });
        seen
    }

    #[test]
    fn a_stop_sends_the_safe_image_in_run_frames_before_the_stop_frames() {
        let c = controller();
        c.set_safe_output(1, 1, &[0; 4]);
        c.set_output_data(1, 1, &[1; 4]).unwrap();
        c.shared.apply_safe_output();
        let mut expected = vec![(0, true); SAFE_RUN_FRAME_COUNT];
        expected.extend(vec![(0, false); STOP_FRAME_COUNT]);
        assert_eq!(shutdown_frames(&c, Ok(())), expected);
        // A failing send costs its own frame, not the rest of the sequence.
        assert_eq!(shutdown_frames(&c, Err("busy".to_string())), expected);
    }

    #[test]
    fn a_stop_without_a_safe_image_sends_only_stop_frames() {
        let c = controller();
        c.set_output_data(1, 1, &[1; 4]).unwrap();
        assert_eq!(
            shutdown_frames(&c, Ok(())),
            vec![(1, false); STOP_FRAME_COUNT]
        );
    }

    #[test]
    fn an_ar_abort_faults_for_good_and_is_reported() {
        let c = controller();
        let errors = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&errors);
        c.on_error(move |msg| plock(&sink).push(msg.to_string()));
        c.shared.transition(CyclicState::Running);

        c.ar_abort_handler()(0xCF81_FD05);
        assert_eq!(c.state(), CyclicState::Fault);
        assert_eq!(c.abort_status(), Some(0xCF81_FD05));
        assert_eq!(
            *plock(&errors),
            ["AR aborted by device (PNIOStatus=0xCF81FD05)"]
        );
        // A frame still in flight must not make the dead AR look alive.
        c.process_input_frame(&device_frame(true));
        assert_eq!(c.state(), CyclicState::Fault);
    }

    #[test]
    fn an_ar_abort_before_start_refuses_the_start() {
        let mut c = controller();
        c.ar_abort_handler()(0xCF81_FD05);
        assert_eq!(c.state(), CyclicState::Idle);
        let err = c.start().unwrap_err();
        assert!(err.contains("0xCF81FD05"), "{err}");
    }
}
