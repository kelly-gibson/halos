//! Purely transactional `StepEffects` staging buffer (`SENTINELPROC-CONTRACT §4`,
//! `EXEC-MODEL-SPEC §5.2`, `ARCH-QA-LOG QA-019`).
//!
//! Every mutation produced during one VM step (`globals`, hoisted stackless frame
//! slots, policy `TopologyActionBatch`, USDT `TraceRecord`s, `ScratchMap` ops,
//! and `AggregationTableV2` emissions) is staged strictly inside [`StepEffects`]
//! and committed **if and only if** the step returns `Ok(...)`. On any [`crate::VmError`],
//! `StepEffects` is dropped uncommitted, leaving all caller/VM state bit-for-bit unchanged.

use core::num::NonZeroU64;

use halos_abi::{TopologyAction, TopologyActionBatch, TraceLevel, TraceRecord};
use halos_trace::{AggKey, AggregationTableV2, DEFAULT_SCRATCH_MAP_CAP, NUM_SCRATCH_MAPS, ScratchMap};

use crate::vm::VmError;

/// Maximum persistent global state slots per VM instance (`SENTINELPROC-CONTRACT §4.1`).
pub const MAX_GLOBALS: usize = 64;

/// Maximum local variable slots per call frame (`SENTINELPROC-CONTRACT §4.1`).
pub const MAX_LOCALS: usize = 64;

/// Maximum hoisted `i64` continuation slots in `UnitKind::SentinelProcStackless`
/// (`128 * 8 = 1024 B`, `SENTINELPROC-CONTRACT §4.1`).
pub const MAX_FRAME_SLOTS: usize = 128;

/// Maximum staged `NativeTrace` emissions per VM step.
pub const MAX_STEP_TRACES: usize = 8;

/// Maximum staged `ScratchMap` mutations per `TraceProbe` VM step.
pub const MAX_STEP_SCRATCH_OPS: usize = 16;

/// Maximum staged `AggregationTableV2` emissions per `TraceProbe` VM step.
pub const MAX_STEP_EMISSIONS: usize = 16;

/// Staged `DTrace` aggregation sample emission (`SENTINELPROC-CONTRACT §4.1`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ProbeSampleEmission {
    Count {
        agg_id: u16,
        key: AggKey,
        delta: u64,
    },
    Quantize {
        agg_id: u16,
        key: AggKey,
        value: u64,
    },
    LQuantize {
        agg_id: u16,
        key: AggKey,
        value: u64,
        base: u64,
        step: u32,
        steps: u8,
    },
    Scalar {
        agg_id: u16,
        scalar_op: u8,
        key: AggKey,
        value: u64,
    },
}

impl ProbeSampleEmission {
    const PLACEHOLDER: Self = Self::Count {
        agg_id: 0,
        key: AggKey { k0: 0, k1: 0 },
        delta: 0,
    };
}

/// Staged `ScratchMap` mutation (`SENTINELPROC-CONTRACT §4.1`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ScratchOp {
    Set { map_id: u8, key: u64, val: u64 },
    Delete { map_id: u8, key: u64 },
    /// Staged capacity-exhaustion drop recorded when `ScratchSet` cannot insert
    /// into a full `ScratchMap` (prevents phantom read-your-own-writes while
    /// keeping `ScratchMap::drops` transactional on step commit vs rollback).
    RecordDrop { map_id: u8 },
}

impl ScratchOp {
    const PLACEHOLDER: Self = Self::Delete { map_id: 0, key: 0 };
}

const EMPTY_TRACE: TraceRecord = TraceRecord {
    event_id: 0,
    level: TraceLevel::Info,
    arg_count: 0,
    timestamp: 0,
    args: [0; 4],
};

/// Complete per-step transactional write-set of `halos-rune-vm`
/// (`SENTINELPROC-CONTRACT §4.1`).
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct StepEffects {
    pub globals_staging: [i64; MAX_GLOBALS],
    pub frame_slot_writes: [Option<i64>; MAX_FRAME_SLOTS],
    pub actions: TopologyActionBatch,
    pub traces: [TraceRecord; MAX_STEP_TRACES],
    pub trace_count: u8,
    pub scratch_ops: [ScratchOp; MAX_STEP_SCRATCH_OPS],
    pub scratch_op_count: u8,
    pub probe_emissions: [ProbeSampleEmission; MAX_STEP_EMISSIONS],
    pub probe_emission_count: u8,
}

impl StepEffects {
    /// Zero-initialized staging buffer suitable for static / `.bss` engine storage
    /// (e.g. inside `StacklessProcEngine` to keep `CorePollStack` usage tiny).
    pub const EMPTY: Self = Self::init_from(&[0i64; MAX_GLOBALS]);

    /// Initialize an isolated staging buffer seeded with a snapshot of committed `globals`.
    #[inline]
    pub const fn init_from(globals: &[i64; MAX_GLOBALS]) -> Self {
        Self {
            globals_staging: *globals,
            frame_slot_writes: [None; MAX_FRAME_SLOTS],
            actions: TopologyActionBatch::empty(),
            traces: [EMPTY_TRACE; MAX_STEP_TRACES],
            trace_count: 0,
            scratch_ops: [ScratchOp::PLACEHOLDER; MAX_STEP_SCRATCH_OPS],
            scratch_op_count: 0,
            probe_emissions: [ProbeSampleEmission::PLACEHOLDER; MAX_STEP_EMISSIONS],
            probe_emission_count: 0,
        }
    }

    /// Reset this staging buffer in place from committed `globals` with zero large
    /// stack temporaries (critical for stackless actors running on the 16 KiB
    /// `CorePollStack`).
    #[inline]
    pub fn reset_from(&mut self, globals: &[i64; MAX_GLOBALS]) {
        self.globals_staging.copy_from_slice(globals);
        self.frame_slot_writes.fill(None);
        self.actions.action_count = 0;
        self.actions.actions.fill(None);
        self.trace_count = 0;
        self.scratch_op_count = 0;
        self.probe_emission_count = 0;
    }

    /// Stage one [`TopologyAction`], failing closed with [`VmError::EffectsOverflow`]
    /// if `MAX_TOPOLOGY_ACTIONS` (`16`) would be exceeded.
    #[inline]
    pub fn push_action(&mut self, action: TopologyAction) -> Result<(), VmError> {
        self.actions
            .push(action)
            .map_err(|_| VmError::EffectsOverflow)
    }

    /// Stage one [`TraceRecord`], failing closed with [`VmError::EffectsOverflow`]
    /// if [`MAX_STEP_TRACES`] (`8`) would be exceeded.
    #[inline]
    pub fn push_trace(&mut self, rec: TraceRecord) -> Result<(), VmError> {
        let idx = self.trace_count as usize;
        if idx >= MAX_STEP_TRACES {
            return Err(VmError::EffectsOverflow);
        }
        self.traces[idx] = rec;
        self.trace_count += 1;
        Ok(())
    }

    /// Stage one [`ScratchOp`], failing closed with [`VmError::EffectsOverflow`]
    /// if [`MAX_STEP_SCRATCH_OPS`] (`16`) would be exceeded.
    #[inline]
    pub fn push_scratch_op(&mut self, op: ScratchOp) -> Result<(), VmError> {
        let idx = self.scratch_op_count as usize;
        if idx >= MAX_STEP_SCRATCH_OPS {
            return Err(VmError::EffectsOverflow);
        }
        self.scratch_ops[idx] = op;
        self.scratch_op_count += 1;
        Ok(())
    }

    /// Stage one [`ProbeSampleEmission`], failing closed with [`VmError::EffectsOverflow`]
    /// if [`MAX_STEP_EMISSIONS`] (`16`) would be exceeded.
    #[inline]
    pub fn push_probe_emission(&mut self, emission: ProbeSampleEmission) -> Result<(), VmError> {
        let idx = self.probe_emission_count as usize;
        if idx >= MAX_STEP_EMISSIONS {
            return Err(VmError::EffectsOverflow);
        }
        self.probe_emissions[idx] = emission;
        self.probe_emission_count += 1;
        Ok(())
    }

    /// Active slice of staged USDT traces.
    #[inline]
    pub fn traces(&self) -> &[TraceRecord] {
        let n = (self.trace_count as usize).min(MAX_STEP_TRACES);
        &self.traces[..n]
    }

    /// Active slice of staged `ScratchMap` operations.
    #[inline]
    pub fn scratch_ops(&self) -> &[ScratchOp] {
        let n = (self.scratch_op_count as usize).min(MAX_STEP_SCRATCH_OPS);
        &self.scratch_ops[..n]
    }

    /// Active slice of staged `AggregationTableV2` emissions.
    #[inline]
    pub fn probe_emissions(&self) -> &[ProbeSampleEmission] {
        let n = (self.probe_emission_count as usize).min(MAX_STEP_EMISSIONS);
        &self.probe_emissions[..n]
    }

    /// Commit staged hoisted frame slot writes into mutable `frame_bytes`
    /// (`slot[s]` at `[s * 8 .. (s + 1) * 8]`, zero user `FrameHeader`).
    pub fn commit_frame_writes(&self, frame_bytes: &mut [u8], frame_slots: u16) {
        let count = (frame_slots as usize).min(MAX_FRAME_SLOTS);
        for (slot, maybe_val) in self.frame_slot_writes[..count].iter().enumerate() {
            if let Some(val) = *maybe_val {
                let off = slot * 8;
                if let Some(dst) = frame_bytes.get_mut(off..off + 8) {
                    dst.copy_from_slice(&val.to_le_bytes());
                }
            }
        }
    }

    /// Commit staged `ScratchOp`s into `[ScratchMap<256>; 4]` atomically.
    pub fn commit_scratch_ops(&self, maps: &mut [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS]) {
        for &op in self.scratch_ops() {
            match op {
                ScratchOp::Set { map_id, key, val } => {
                    if let Some(map) = maps.get_mut(map_id as usize) {
                        let _ = map.set(key, val);
                    }
                }
                ScratchOp::Delete { map_id, key } => {
                    if let Some(map) = maps.get_mut(map_id as usize) {
                        let _ = map.delete(key);
                    }
                }
                ScratchOp::RecordDrop { map_id } => {
                    if let Some(map) = maps.get_mut(map_id as usize) {
                        map.record_drop();
                    }
                }
            }
        }
    }

    /// Commit staged `ProbeSampleEmission`s into `AggregationTableV2` atomically.
    pub fn commit_probe_emissions(&self, agg: &mut AggregationTableV2) {
        for &em in self.probe_emissions() {
            match em {
                ProbeSampleEmission::Count { agg_id, key, delta } => {
                    let _ = agg.record_count(agg_id, key, delta);
                }
                ProbeSampleEmission::Quantize { agg_id, key, value } => {
                    let _ = agg.record_quantize(agg_id, key, value);
                }
                ProbeSampleEmission::LQuantize {
                    agg_id,
                    key,
                    value,
                    base,
                    step,
                    steps,
                } => {
                    if let Some(nz_step) = NonZeroU64::new(u64::from(step)) {
                        let _ =
                            agg.record_lquantize(agg_id, key, value, base, nz_step, u16::from(steps));
                    }
                }
                ProbeSampleEmission::Scalar {
                    agg_id,
                    scalar_op: _,
                    key,
                    value,
                } => {
                    let _ = agg.record_scalar(agg_id, key, value);
                }
            }
        }
    }
}
