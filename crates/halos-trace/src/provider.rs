//! Static SDT/USDT probe providers (`ProbeProvider`) and stable numeric
//! probe identifiers (`probe_id`) for HALOS HTrace (`HTRACE-SPEC-v0_6_0.md §2`).
//!
//! Hardware W^X is strictly preserved: probe sites are compiled statically into
//! `.text` and gated by a relaxed atomic load against the active
//! [`ProbeProvider`] bitmask (zero runtime `.text` patching).

/// Hand-rolled `const fn` bitflags identifying HTrace static probe providers.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct ProbeProvider(u32);

impl ProbeProvider {
    /// No providers enabled (default boot state; zero tracing overhead).
    pub const NONE: Self = Self(0);
    /// Ring-0 syscall exit latency and status probes (`0x0100..`).
    pub const SYSCALL: Self = Self(1 << 0);
    /// Tier-A inline and Tier-B bulk IPC send/receive/park probes (`0x0200..`).
    pub const IPC: Self = Self(1 << 1);
    /// O(1) bitmap scheduler dispatch and cooperative yield probes (`0x0300..`).
    pub const SCHED: Self = Self(1 << 2);
    /// Capability mint, restart rebind, and denial audit probes (`0x0400..`).
    pub const CAP: Self = Self(1 << 3);
    /// Ring-3 hardware fault and Sentinel-Core recovery probes (`0x0500..`).
    pub const FAULT: Self = Self(1 << 4);
    /// Process lifecycle (create, construct, activate, suspend, destroy, capture) probes (`0x0600..`).
    pub const LIFECYCLE: Self = Self(1 << 5);
    /// User-space statically defined tracepoints emitted via `OpSelector::Trace` (`0x0700..`).
    pub const USDT: Self = Self(1 << 6);
    /// Hardware IOMMU SLPT map/unmap, `IoQueue` submit, and MSI-X/IOAPIC `CAP_IRQ` probes (`0x0800..`).
    pub const IO: Self = Self(1 << 7);
    /// All 8 defined HTrace probe providers (`0xFF`).
    pub const ALL: Self = Self(0xFF);

    /// Returns the raw underlying `u32` bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Construct from a raw `u32` bitmask, rejecting any undefined bits.
    #[inline]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL.0) != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    /// Construct from a raw `u32` bitmask, truncating any undefined bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Returns `true` if every provider bit in `other` is enabled in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if any provider bit in `other` is enabled in `self`.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Returns `true` if `self` is a subset of `other`.
    #[inline]
    pub const fn is_subset_of(self, other: Self) -> bool {
        other.contains(self)
    }

    /// Bitwise union of two provider masks.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection of two provider masks.
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Bitwise set difference (`self \ other`).
    #[inline]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Returns `true` if no providers are enabled.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Canonical lowercase provider name for single-bit masks.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SYSCALL => "syscall",
            Self::IPC => "ipc",
            Self::SCHED => "sched",
            Self::CAP => "cap",
            Self::FAULT => "fault",
            Self::LIFECYCLE => "lifecycle",
            Self::USDT => "usdt",
            Self::IO => "io",
            Self::NONE => "none",
            Self::ALL => "all",
            _ => "multi",
        }
    }
}

/// Stable numeric `probe_id` constants partitioned by [`ProbeProvider`] namespace.
pub mod probe_id {
    use super::ProbeProvider;

    // ── SYSCALL provider (0x0100..) ──
    /// Syscall entry probe (reserved for paired entry/exit consumers).
    pub const SYSCALL_ENTRY: u16 = 0x0100;
    /// Syscall exit probe (`arg0 = selector, arg1 = status, arg2 = elapsed_cycles, arg3 = ret_val`).
    pub const SYSCALL_EXIT: u16 = 0x0101;

    // ── IPC provider (0x0200..) ──
    /// Endpoint send probe (`arg0 = slot, arg1 = payload_len, arg2 = tag, arg3 = status`).
    pub const IPC_SEND: u16 = 0x0200;
    /// Endpoint receive probe (`arg0 = slot, arg1 = bytes_copied, arg2 = tag, arg3 = status`).
    pub const IPC_RECV: u16 = 0x0201;
    /// Endpoint blocking park probe (`arg0 = slot, arg1 = user_buf_cap`).
    pub const IPC_PARK: u16 = 0x0202;
    /// Endpoint multi-slot wait probe (`arg0 = wait_slot_mask, arg1 = ready_slot_mask, arg2 = timeout_tsc, arg3 = status`).
    pub const IPC_WAIT: u16 = 0x0203;

    // ── SCHED provider (0x0300..) ──
    /// Scheduler dispatch / context switch (`arg0 = epoch, arg1 = is_stackless`).
    pub const SCHED_SWITCH: u16 = 0x0300;
    /// Cooperative process yield (`arg0 = epoch`).
    pub const SCHED_YIELD: u16 = 0x0301;
    /// Stackless `PollPark` quiescent suspension (`arg0 = epoch, arg1 = next_state, arg2 = wait_slot_mask`).
    pub const SCHED_POLL_PARK: u16 = 0x0302;

    // ── CAP provider (0x0400..) ──
    /// Capability minted (`arg0 = cap_invoke_sub_sel, arg1 = target_pid, arg2 = target_epoch, arg3 = subject_or_slot`).
    pub const CAP_MINT: u16 = 0x0400;
    /// Process CSpace atomic slot mutation (`arg0 = target_pid, arg1 = target_epoch, arg2 = mutated_count`).
    pub const CAP_SLOT_MUTATE: u16 = 0x0401;
    /// Transitional alias for [`CAP_SLOT_MUTATE`] (`QA-027 §4`).
    pub const CAP_REBIND: u16 = CAP_SLOT_MUTATE;
    /// Capability validation/scope/rights denial (`arg0 = slot_raw, arg1 = syscall_status, arg2 = op_or_sub_sel`).
    pub const CAP_DENY: u16 = 0x0402;

    // ── FAULT provider (0x0500..) ──
    /// Ring-3 hardware exception (`arg0 = fault_kind, arg1 = rip, arg2 = cr2, arg3 = error_code`).
    pub const FAULT_RING3: u16 = 0x0500;
    /// Kernel Sentinel-Core recovery event (`arg0 = faulted_epoch, arg1 = new_epoch, arg2 = success_flag`).
    pub const FAULT_CORE_RECOVERY: u16 = 0x0501;
    /// Hardware IOMMU DMA/MSI fault (`arg0 = pci_bdf_u32, arg1 = fault_iova, arg2 = is_write, arg3 = reason_code`).
    pub const FAULT_IOMMU_DMA: u16 = 0x0502;

    // ── LIFECYCLE provider (0x0600..) ──
    /// Process shell reserved (`arg0 = epoch, arg1 = creator_pid`).
    pub const LIFECYCLE_CREATE: u16 = 0x0600;
    /// Address space constructed (`arg0 = epoch, arg1 = image_module_id`).
    pub const LIFECYCLE_CONSTRUCT: u16 = 0x0601;
    /// Process activated on run queue (`arg0 = epoch, arg1 = entry_endpoint`).
    pub const LIFECYCLE_ACTIVATE: u16 = 0x0602;
    /// Process suspended (`arg0 = epoch`).
    pub const LIFECYCLE_SUSPEND: u16 = 0x0603;
    /// Process destroyed and frames reclaimed (`arg0 = old_epoch, arg1 = next_epoch`).
    pub const LIFECYCLE_DESTROY: u16 = 0x0604;
    /// Stackless continuation frame captured (`arg0 = epoch, arg1 = captured_bytes`).
    pub const LIFECYCLE_CAPTURE: u16 = 0x0605;

    // ── USDT provider (0x0700..) ──
    /// Ring-3 USDT probe emitted via `OpSelector::Trace` (`flags = level, arg0 = event_id, arg1..arg3 = args[0..3]`).
    pub const USDT_USER: u16 = 0x0700;

    // ── IO provider (0x0800..) ──
    /// Hardware IOMMU SLPT DMA mapping (`arg0 = pci_bdf_u32, arg1 = iova, arg2 = byte_len, arg3 = dma_perm`).
    pub const IO_DMA_MAP: u16 = 0x0800;
    /// Hardware IOMMU SLPT DMA unmap (`arg0 = pci_bdf_u32, arg1 = iova, arg2 = byte_len, arg3 = 0`).
    pub const IO_DMA_UNMAP: u16 = 0x0801;
    /// Hardware `CAP_IRQ` interrupt delivery (`arg0 = pci_bdf_u32, arg1 = idt_vector, arg2 = signal_bit, arg3 = notify_ep_id`).
    pub const IO_IRQ_DELIVER: u16 = 0x0802;

    /// Map a numeric `probe_id` back to its owning [`ProbeProvider`].
    #[inline]
    pub const fn provider_for(id: u16) -> ProbeProvider {
        match id >> 8 {
            0x01 => ProbeProvider::SYSCALL,
            0x02 => ProbeProvider::IPC,
            0x03 => ProbeProvider::SCHED,
            0x04 => ProbeProvider::CAP,
            0x05 => ProbeProvider::FAULT,
            0x06 => ProbeProvider::LIFECYCLE,
            0x07 => ProbeProvider::USDT,
            0x08 => ProbeProvider::IO,
            _ => ProbeProvider::NONE,
        }
    }

    /// Canonical `provider:probe` name for stable display and replay tooling.
    #[inline]
    pub const fn name(id: u16) -> &'static str {
        match id {
            SYSCALL_ENTRY => "syscall:entry",
            SYSCALL_EXIT => "syscall:exit",
            IPC_SEND => "ipc:send",
            IPC_RECV => "ipc:recv",
            IPC_PARK => "ipc:park",
            IPC_WAIT => "ipc:wait",
            SCHED_SWITCH => "sched:switch",
            SCHED_YIELD => "sched:yield",
            SCHED_POLL_PARK => "sched:poll_park",
            CAP_MINT => "cap:mint",
            CAP_SLOT_MUTATE => "cap:slot_mutate",
            CAP_DENY => "cap:deny",
            FAULT_RING3 => "fault:ring3",
            FAULT_CORE_RECOVERY => "fault:core_recovery",
            FAULT_IOMMU_DMA => "fault:iommu_dma",
            LIFECYCLE_CREATE => "lifecycle:create",
            LIFECYCLE_CONSTRUCT => "lifecycle:construct",
            LIFECYCLE_ACTIVATE => "lifecycle:activate",
            LIFECYCLE_SUSPEND => "lifecycle:suspend",
            LIFECYCLE_DESTROY => "lifecycle:destroy",
            LIFECYCLE_CAPTURE => "lifecycle:capture",
            USDT_USER => "usdt:user",
            IO_DMA_MAP => "io:dma_map",
            IO_DMA_UNMAP => "io:dma_unmap",
            IO_IRQ_DELIVER => "io:irq_deliver",
            _ => "unknown:probe",
        }
    }
}
