# HALOS v0.6.0 Hardware I/O, PCIe ECAM, Mandatory IOMMU & Mediated `IoQueue` Specification (`IOMMU-IO-SPEC-v0_6_0`)

**Status:** Normative (HALOS v0.6.0 Architecture Freeze)  
**Supersedes:** `HALOS-PRODUCTION-ROADMAP.md` §M4 (I/O & IOMMU clauses), `src/arch/pci.rs`, `src/kernel/io_caps.rs`, `crates/halos-abi/src/storage.rs` (`VirtioPciInfo` / `DmaAllocInfo`)  
**Scope:** ACPI `MCFG`/`DMAR`/`IVRS` platform discovery, multi-bus PCIe ECAM & 64-bit BAR mapping, hardware `IommuDomain` SLPT & opaque `IoVa` isolation, fail-closed `require-iommu` enforcement, kernel-mediated `CSpaceKind::IoQueue` for vIOMMU-less microVMs (Firecracker), MSI-X/IOAPIC asynchronous `CAP_IRQ` delivery, and the VirtIO 1.2 user-space driver suite (`virtio-blk`, `virtio-console`, `virtio-rng`, `virtio-net`).

---

## 1. Threat Model & Non-Negotiable Architectural Invariants

In HALOS v0.6.0, every device driver (`virtio-blk`, `virtio-console`, `virtio-rng`, `virtio-net`) executes as an unprivileged Ring-3 process inside an isolated hardware address space (`CR3`) and failure domain (`DomainPolicy`). A compromised or crashing Ring-3 driver is assumed to execute arbitrary instructions, issue arbitrary `SYSCALL` arguments, and write arbitrary bit patterns to any user-mapped MMIO register or DMA buffer.

To prevent a Ring-3 PCIe driver from escalating to Ring-0 TCB equivalence via unrestricted Bus Master DMA or interrupt injection, the following invariants are **mandatory and fail-closed**:

1. **Pure Slot-Capability ABI (Zero `Capability(u128)` Wire Tokens):** All hardware I/O authority resides strictly inside kernel-owned `CSpace` slots as MAC-free typed `KernelCap` variants (`KernelCap::DeviceIo(OwnedDeviceGrant)` and `KernelCap::IoQueue(OwnedIoQueueGrant)`) carrying full 64-bit `NonZeroEpoch` generations and RAII `Drop` reclamation. Ring 3 addresses capabilities exclusively by `CapSlot(u32)` index; `Capability(u128)` bearer tokens and 24-bit BLAKE3 MACs do not exist on any I/O syscall or IPC boundary.
2. **Zero Host Physical Address (`PhysFrame` / `PhysAddr`) Exposure in Ring 3:** Ring 0 **MUST NEVER** disclose any host physical address (`PhysFrame`, BAR physical base, or page-table physical address) to Ring 3. `DmaAllocInfo { user_va, phys_addr }` is deleted. Direct DMA drivers receive opaque second-level I/O virtual addresses (`IoVa`) backed by hardware IOMMU page tables; mediated `IoQueue` drivers address buffers by relative `(pool_offset, byte_len)` inside a kernel-pinned pool.
3. **Mandatory Fail-Closed Hardware IOMMU (`require-iommu`, Default Enabled):** Under the production profile (`cfg(feature = "require-iommu")`, enabled by default), minting `KernelCap::DeviceIo` with `IoClass::DMA` or enabling `PCI_CMD_BUS_MASTER` for any `PciBdf` **MUST** fail closed with `SyscallStatus::PermissionDenied` unless an initialized, active hardware IOMMU translation unit (`Intel VT-d` DRHD, `AMD-Vi` IOMMU, or `virtio-iommu`) translates all upstream transactions from that `PciBdf` (and any requester-ID alias behind a PCIe-to-PCI bridge) through a dedicated, default-deny `IommuDomain`.
4. **Cleanly Bounded `CSpaceKind::IoQueue` for vIOMMU-less MicroVMs:** On hypervisors without guest vIOMMU hardware (e.g., Firecracker `--enable-pci`), Ring-3 VirtIO drivers operate exclusively through `KernelCap::IoQueue(OwnedIoQueueGrant)`. Ring 0 retains exclusive supervisor ownership of VirtIO `COMMON_CFG` and hardware descriptor/avail/used rings, validating and pinning every descriptor buffer strictly within the driver's own `RegionBacking::IoQueuePool` frames. Ring 3 never touches raw physical DMA descriptors and can never trigger DMA outside its own `RegionBacking` memory.
5. **100% Unified `ProcessMemory.regions` Accounting:** The hardcoded constants `USER_IO_MMIO_BASE` (`0x0000_7FFF_E000_0000`) and `USER_IO_DMA_BASE` (`0x0000_7FFF_D000_0000`) and the `uaccess` MMIO VA blacklist are retired. Every user MMIO BAR mapping (`RegionBacking::MmioBar`), pinned IOMMU DMA buffer (`RegionBacking::DmaPinned`), and mediated bounce/queue pool (`RegionBacking::IoQueuePool`) is allocated by the process VA allocator and recorded in `ProcessMemory.regions`. `ValidatedUserSlice` resolves user syscall buffers exclusively against RAM-backed regions (`RegionBacking::Ram`), structurally excluding `RegionBacking::MmioBar` from kernel `memcpy` side effects by type construction.
6. **MSI-X Table Isolation & Interrupt Remapping:** Ring 0 **MUST NEVER** map PCIe MSI-X Table pages (`msix_table_bar`, `msix_table_offset`) into Ring 3. All MSI-X / IOAPIC routing registers are programmed exclusively by Ring 0 via `cap_invoke::IO_BIND_IRQ`, paired with hardware Interrupt Remapping (`VT-d IR` / `AMD-Vi IR`) whenever supported by platform silicon/VMM.
7. **Deterministic Synchronous SLPT Teardown (`leaked_frames == 0`, Zero Frame Quarantine):** Dropping `OwnedDeviceGrant` disables `PCI_CMD_BUS_MASTER`, clears the device's IOMMU Context/Device-Table entry, completes a synchronous hardware IOTLB invalidation barrier, unmaps user PTEs via a single batched `PublishedRoot` TLB shootdown, and immediately returns all `OwnedPhysFrame`s to `FrameAllocator` — eliminating the 5 ms IRQ-disabled busy-wait spin and post-mortem DMA frame quarantine leak under hardware IOMMU isolation.

---

## 2. Typed PCIe Topology, ACPI `MCFG` ECAM & 64-Bit BAR Mapping

### 2.1 Typed `PciBdf` Addressing & Device Registry

The hardcoded `VIRTIO_BLK_DEVICE_ID = 0` constant and singleton `VIRTIO_BLK_DEV` are replaced by canonical PCIe Segment/Bus/Device/Function addressing (`crates/halos-abi::io`):

```rust
/// Canonical PCIe Segment / Bus / Device / Function hardware address.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct PciBdf {
    /// PCIe Segment Group (`0..=65535`, from ACPI `MCFG` / `DMAR` / `IVRS`).
    pub segment: u16,
    /// PCIe Bus number (`0..=255`).
    pub bus: u8,
    /// Packed `(dev << 3) | (func & 0x07)` (`dev` in `0..32`, `func` in `0..8`).
    pub dev_func: u8,
}

impl PciBdf {
    #[inline]
    pub const fn new(segment: u16, bus: u8, dev: u8, func: u8) -> Option<Self> {
        if dev >= 32 || func >= 8 {
            return None;
        }
        Some(Self {
            segment,
            bus,
            dev_func: (dev << 3) | func,
        })
    }

    #[inline]
    pub const fn dev(self) -> u8 {
        self.dev_func >> 3
    }

    #[inline]
    pub const fn func(self) -> u8 {
        self.dev_func & 0x07
    }

    /// Bijective 32-bit packing for syscall registers and IOMMU lookup keys:
    /// `bits 31..16 = segment`, `bits 15..8 = bus`, `bits 7..3 = dev`, `bits 2..0 = func`.
    #[inline]
    pub const fn to_u32(self) -> u32 {
        ((self.segment as u32) << 16)
            | ((self.bus as u32) << 8)
            | (self.dev_func as u32)
    }

    #[inline]
    pub const fn from_u32(raw: u32) -> Self {
        Self {
            segment: (raw >> 16) as u16,
            bus: ((raw >> 8) & 0xFF) as u8,
            dev_func: (raw & 0xFF) as u8,
        }
    }

    /// 16-bit Requester ID (`(bus << 8) | dev_func`) within `self.segment`.
    #[inline]
    pub const fn requester_id(self) -> u16 {
        ((self.bus as u16) << 8) | (self.dev_func as u16)
    }
}
```

### 2.2 Lifting the 4 GiB ACPI & MMIO Limit

`src/arch/acpi.rs` and `src/arch/pci.rs` **MUST NOT** reject physical addresses `>= 4 GiB` (`DIRECT_MAP_LIMIT`):

- **Higher-Half Physical Direct-Map (`PHYS_MAP_BASE = 0xFFFF_8000_0000_0000`, 64 TiB):** Covers all usable RAM and firmware/ACPI tables (`RSDP`, `XSDT`, `MADT`, `MCFG`, `DMAR`, `IVRS`) up to the processor's architectural physical address limit (`max_phys_addr = 1u64 << cpuid_maxphyaddr()`, queried via `CPUID.80000008H:EAX[7:0]`, fallback `39` bits / `512 GiB` if leaf absent).
- **Kernel MMIO Remap Window (`MMIO_WINDOW_BASE = 0xFFFF_C000_0000_0000 .. 0xFFFF_CFFF_FFFF_FFFF`, 16 TiB):** Maps non-RAM hardware registers (LAPIC, IOAPIC, PCIe ECAM, VT-d DRHD, AMD-Vi MMIO, and supervisor VirtIO/MSI-X control pages) with `Present | Writable | PageCacheDisable | PageWriteThrough | NoExecute` (`UC-` / strong uncacheable semantics) and cross-core kernel PML4 synchronization.

### 2.3 ACPI `MCFG` Discovery & Multi-Bus PCIe ECAM Enumeration

During early boot (`src/arch/acpi.rs` → `src/arch/pci.rs`), the kernel discovers and enumerates PCIe functions as follows:

1. **ACPI `MCFG` Parsing:**
   - Scan `XSDT` (or `RSDT`) for signature `b"MCFG"` (checksum-verified, length `>= 44`).
   - After the 36-byte SDT header + 8 reserved bytes (`offset 44`), parse up to `MAX_ECAM_REGIONS = 8` 16-byte allocation entries:

     | Offset | Size | Field | Validation Rule |
     |---:|---:|---|---|
     | `0x00` | 8 | `ecam_phys_base: u64` | Page-aligned (`% 4096 == 0`), non-zero |
     | `0x08` | 2 | `pci_segment: u16` | Segment group ID |
     | `0x0A` | 1 | `start_bus: u8` | First bus covered |
     | `0x0B` | 1 | `end_bus: u8` | `end_bus >= start_bus` |
     | `0x0C` | 4 | `reserved: u32` | Ignored on read |

   - Byte span of an ECAM region is `((end_bus as u64 - start_bus as u64 + 1) << 20)` (`1 MiB` per bus = `32 devs × 8 funcs × 4 KiB` extended config space).
   - **Physical Disjointness Gate:** Reject any `MCFG` entry whose `[ecam_phys_base, ecam_end)` wraps `u64`, exceeds `max_phys_addr`, or overlaps any `BootInfo` usable RAM region, boot module, LAPIC, IOAPIC, or IOMMU register bank.
2. **Configuration Space Accessor Hierarchy:**
   - **Primary (PCIe ECAM):** For any `(segment, bus, dev, func)` covered by a validated `MCFG` region, `ecam_fn_phys = ecam_phys_base + (((bus - start_bus) as u64) << 20) + ((dev as u64) << 15) + ((func as u64) << 12)`. Map the 4 KiB function configuration page on demand into `MMIO_WINDOW_BASE` (`UC + NX`), enabling full 4,096-byte PCIe Extended Configuration Space (`0x000..=0xFFF`) with lock-free read access and per-function RMW serialization on `COMMAND` (`0x04`).
   - **Legacy Fallback (`0xCF8`/`0xCFC`):** Used **only** for `segment == 0` when no valid `MCFG` table exists (e.g., minimal legacy PVH VMs). Traverses **all buses `0..=255`** by starting at Root Bus `0` (checking Multi-Function Host Bridge at `00:00.0..7` for multiple root buses) and recursively descending PCI-to-PCI bridges (`Header Type & 0x7F == 0x01`, reading `Secondary Bus` at `0x19` and `Subordinate Bus` at `0x1A`).
3. **Bounded Kernel `PciDeviceRegistry` (`MAX_PCI_FUNCTIONS = 64`):**
   - Records every discovered function's `PciBdf`, `(vendor_id, device_id, class_code, subclass, prog_if, revision_id)`, requester-ID alias info (whether behind a non-PCIe conventional bridge for IOMMU `DevScope`/alias mapping), validated Memory BARs (`bars: [Option<PciMemoryBar>; 6]`), VirtIO 1.0/1.2 vendor capability offsets (`COMMON_CFG`, `NOTIFY_CFG`, `ISR_CFG`, `DEVICE_CFG`, `PCI_CFG`), MSI-X capability (`msix_cap_off`, `table_bar`, `table_offset`, `table_size`, `pba_bar`, `pba_offset`), PCIe Capability (`pcie_cap_off`, `has_flr: bool`), and exclusive `owner: Option<(NonZeroPid, NonZeroEpoch)>`.
   - At boot enumeration, Ring 0 clears `PCI_CMD_BUS_MASTER` (`bit 2 = 0`) and sets `PCI_CMD_INTX_DISABLE` (`bit 10 = 1`) on every enumerated non-bridge endpoint before any Ring-3 process executes.

### 2.4 64-Bit BAR Sizing & Physical Safety Rules (Firecracker & Cloud Hypervisor Compatibility)

Firecracker (`--enable-pci`) and Cloud Hypervisor place 64-bit VirtIO MMIO BARs above `4 GiB` (e.g., `0x0000_0001_0000_0000+`) and may place VirtIO `COMMON_CFG`/`NOTIFY_CFG`/`ISR_CFG`/`DEVICE_CFG` in one 64-bit BAR (e.g., BAR 2 or BAR 4) and the MSI-X Table/PBA in another BAR (e.g., BAR 0 or BAR 1).

A Memory BAR (`bar_lo & 0x01 == 0`) is valid iff ALL of the following hold:

1. **Alignment & Size:** `phys_base != 0`, `bar_size >= 4096`, `bar_size <= MAX_PCI_BAR_BYTES` (`64 MiB`), `bar_size.is_power_of_two()`, and `(phys_base & (bar_size - 1)) == 0`.
2. **Full Physical Width Support:** `bar_end = phys_base.checked_add(bar_size)` succeeds and `bar_end <= max_phys_addr` (**no `4 GiB` `DIRECT_MAP_LIMIT` ceiling** and **no `MAX_PHYS_FRAMES` floor**).
3. **Strict Non-Overlap:** `[phys_base, bar_end)` is strictly disjoint from all E820/UEFI usable RAM ranges, kernel image frames, boot modules, ACPI tables, ECAM windows, LAPIC/IOAPIC windows, and VT-d/AMD-Vi MMIO register ranges.
4. **Multi-BAR VirtIO & Mandatory MSI-X Page Exclusion:**
   - VirtIO 1.2 capabilities (`COMMON_CFG`, `NOTIFY_CFG`, `ISR_CFG`, `DEVICE_CFG`) MAY reference up to 2 distinct validated Memory BARs on the same `PciBdf`.
   - **MSI-X Page Exclusion Invariant:** Let `msix_pages` be the half-open 4 KiB page interval covering the PCIe MSI-X Table (`[table_off & !0xFFF, align_up(table_off + table_entries * 16, 4096))` in `table_bar`) and PBA (`[pba_off & !0xFFF, align_up(pba_off + pba_bytes, 4096))` in `pba_bar`).
     - Under `KernelCap::DeviceIo` (`IO_MAP_MMIO`), Ring 0 maps every 4 KiB page of the requested BAR into Ring 3 **EXCEPT** `msix_pages`, which remain **unmapped (`Present = 0`)** in the user `CR3` and mapped exclusively in Ring-0 `MMIO_WINDOW_BASE`.
     - If a malformed/hostile device places `COMMON_CFG`, `NOTIFY_CFG`, `ISR_CFG`, or `DEVICE_CFG` inside the same 4 KiB page as the MSI-X Table, `IO_MAP_MMIO` **MUST** fail closed with `SyscallStatus::PermissionDenied`.

---

## 3. Hardware IOMMU Architecture (`IommuDomain`, `SLPT` & `IoVa`)

### 3.1 Platform IOMMU Discovery & Initialization State Machine

Ring 0 initializes hardware IOMMU translation (`src/arch/iommu/`) **before** constructing `sentinel-core`:

```mermaid
stateDiagram-v2
    [*] --> ProbeAcpi
    ProbeAcpi --> InitVtd : ACPI DMAR Valid
    ProbeAcpi --> InitAmdVi : ACPI IVRS Valid
    ProbeAcpi --> InitVirtioIommu : PCI 1AF4:1057 Valid
    ProbeAcpi --> NoHardwareIommu : Absent / Disabled
    InitVtd --> ActiveTranslating : All DRHDs TES=1 (& IRES=1)
    InitAmdVi --> ActiveTranslating : All IOMMUs IommuEn=1
    InitVirtioIommu --> ActiveTranslating : Probe & Attach Ready
    InitVtd --> HardwareFaultHalted : Corrupt DMAR / Timeout
    InitAmdVi --> HardwareFaultHalted : Corrupt IVRS / Timeout
    NoHardwareIommu --> MediatedOnlyMode : require-iommu=true (DMA Cap Denied, IoQueue Allowed)
```

#### 3.1.1 Intel VT-d (`ACPI DMAR`)
1. Parse `DMAR` header (`host_address_width`, `flags`) and iterate remapping structures:
   - **Type `0` (`DRHD`):** Record `segment`, `flags` (`INCLUDE_PCI_ALL`), `register_base_addr` (mapped `4 KiB` UC+NX in `MMIO_WINDOW_BASE`), and `DeviceScope` entries. `INCLUDE_PCI_ALL == 0` units match explicit `DeviceScope` BDFs; the `INCLUDE_PCI_ALL == 1` unit claims all remaining functions on `segment`.
   - **Type `1` (`RMRR`):** Legacy firmware reserved regions (e.g., BIOS USB SMI). HALOS **never** binds `KernelCap::DeviceIo` to any `PciBdf` listed in an `RMRR` scope (`SyscallStatus::PermissionDenied`), keeping every Ring-3 driver `IommuDomain` 100% empty at creation.
2. Verify `CAP_REG` & `ECAP_REG`: require 4-level (`SAGAW bit 2`, 48-bit AGAW) or 3-level (`SAGAW bit 1`, 39-bit AGAW) second-level translation support and `4 KiB` page granularity.
3. Allocate zeroed `RootTable` (`4 KiB`) and per-bus `ContextTable`s (`4 KiB`) from `FrameAllocator`: all 256 Context Entries per bus start at `Present = 0` (**all ungranted PCIe DMA faults immediately in hardware**).
4. Program `RTADDR_REG`, issue `GCMD.SRTP`, poll `GSTS.RTPS == 1`, invalidate global context cache (`CCMD_REG.CIRG = Global`) and global IOTLB (`IOTLB_REG.IIRG = Global`).
5. Initialize **Queued Invalidation (`QI`)** (`4 KiB` ring in `IQA_REG`, `GCMD.QIE = 1`, `GSTS.QIES == 1`) when `ECAP.QI == 1`.
6. Initialize **Interrupt Remapping (`IR`)** when `ECAP.IR == 1`: allocate `4 KiB` `IRTE` table (`256` entries, all `Present = 0` initially), write `IRTA_REG` (`EIME` matching x2APIC/xAPIC mode), set `GCMD.SIRTP`, enable `GCMD.IRE = 1` (`GSTS.IRES == 1`), and clear `GCMD.CFI = 0` (**blocking unremapped Compatibility-Format MSI injection**).
7. Enable DMA remapping: set `GCMD.TE = 1` and verify `GSTS.TES == 1` within bounded `10 ms` APIC calibration window (panicking boot if firmware claims `DMAR` but hardware fails `TES`).
8. Enable primary fault reporting (`FECTL_REG` -> Ring-0 `IOMMU_FAULT_VECTOR`, logging `FRCD_REG` source `PciBdf`, faulting `IoVa`, and read/write type into HTrace `fault:iommu_dma` `0x0502`, and faulting the owning driver process with `FaultKind::DmaViolation = 7`).

#### 3.1.2 AMD-Vi (`ACPI IVRS`)
1. Parse `IVRS` (`IVHD` blocks `0x10`, `0x11`, `0x40`): validate `mmio_base` (`16 KiB` UC+NX in `MMIO_WINDOW_BASE`), `pci_segment`, `iommu_bdf`, and device table entries / alias mappings.
2. Allocate zeroed `DeviceTable` (`65,536 × 32 B = 2 MiB` contiguous or segment-bounded per `IVHD` max BDF), `CommandBuffer` (`4 KiB`), and `EventLog` (`4 KiB`).
3. Initialize every Device Table Entry (`DTE`) to `V = 1, TV = 1, Mode = 0 (all DMA blocked), I = 1, IG = 1` (**default deny DMA and unremapped interrupts**).
4. Issue `INVALIDATE_DEVTAB_ENTRY (All)` + `INVALIDATE_IOMMU_PAGES (All)` + `COMPLETION_WAIT` and set `Control::IommuEn = 1`.

#### 3.1.3 Paravirtual `virtio-iommu` (`PCI 0x1AF4:0x1057`)
- When `DMAR` and `IVRS` are absent and PCI enumeration discovers `0x1AF4:0x1057` (`VIRTIO_IOMMU_F_MAP_UNMAP`, `VIRTIO_IOMMU_F_INPUT_RANGE`, `VIRTIO_IOMMU_F_BYPASS_CONFIG`), Ring 0 claims the `virtio-iommu` function exclusively as a supervisor device (`bypass = 0` global default deny), configures **both** Queue `0` (`requestq`) and Queue `1` (`eventq` when `COMMON_NUM_QUEUES >= 2`, required by VirtIO 1.2 §5.13.2 & Cloud Hypervisor `v55.0`; verifying `(COMMON_DEVICE_STATUS & DEVICE_NEEDS_RESET) == 0` after `STATUS_DRIVER_OK`, `QA-037 §2`), and implements `IommuBackend` via synchronous Ring-0 `ATTACH`, `DETACH`, `MAP`, and `UNMAP` virtqueue commands.

### 3.2 `IommuDomain`, Second-Level Page Tables (`SLPT`) & Opaque `IoVa`

Each `OwnedDeviceGrant` owns an isolated `IommuDomain` (`MAX_IOMMU_DOMAINS = 32`, hardware `domain_id: NonZeroU16` in `1..=32`):

```rust
/// Opaque 4 KiB-aligned I/O Virtual Address valid ONLY inside a specific device's `IommuDomain`.
/// Never equal to or derived from host `PhysFrame` addresses.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct IoVa(pub u64);

/// Directional hardware IOMMU SLPT permission enforced per DMA grant.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum DmaPerm {
    /// Device reads RAM; device writes fault in IOMMU (`SLPT: R=1, W=0`).
    DevRead = 1,
    /// Device writes RAM; device reads fault in IOMMU (`SLPT: R=0, W=1`).
    DevWrite = 2,
    /// Device reads and writes RAM (`SLPT: R=1, W=1`; e.g. virtqueue rings).
    Bidirectional = 3,
}
```

#### Normative `IoVa` & `SLPT` Rules
1. **Deterministic Guarded IOVA Arena:** Each `IommuDomain` allocates IOVAs from `[IOVA_ARENA_BASE = 0x0000_0001_0000_0000, IOVA_ARENA_END = 0x0000_007F_FFFF_F000)` (`>= 4 GiB` avoids legacy 32-bit PCI MSI window `0xFEE0_0000..=0xFEF0_0000` entirely!). Every allocated `[iova, iova + byte_len)` range is preceded and followed by at least **one unmapped 4 KiB IOVA guard page** so off-by-one DMA overruns fault deterministically in the IOMMU.
2. **MSI Aperture Reservation (`0xFEE0_0000..0xFEF0_0000`):** No `IommuDomain` `SLPT` may ever map IOVAs overlapping `0x0000_0000_FEE0_0000 .. 0x0000_0000_FF00_0000`, preventing DMA-to-MSI spoofing even on platforms lacking Interrupt Remapping.
3. **Scatter-Gather Contiguous IOVA over Disjoint `OwnedPhysFrame`s:** `IO_ALLOC_DMA` allocates `num_pages` (`1..=MAX_DMA_PAGES_PER_GRANT`, where `MAX_DMA_PAGES_PER_GRANT = 64` = `256 KiB`) individual `4 KiB` `OwnedPhysFrame`s from `FrameAllocator` (zero physical contiguity required!) and maps them sequentially at:
   - User virtual range `[user_va, user_va + num_pages * 4096)` (`Protection::ReadWrite`, `RegionBacking::DmaPinned`), and
   - Device IOVA range `[iova, iova + num_pages * 4096)` in `IommuDomain`'s `SLPT` with exact `DmaPerm` (`VT-d SLPT bit 0 = Read, bit 1 = Write`; `AMD-Vi PTE bit 61 = IR, bit 62 = IW`) followed by `clflushopt`/`sfence` (when `ECAP.C == 0` non-coherent IOMMU page walk!) and IOTLB page-selective invalidation.
4. **Budget Accounting:** Every `4 KiB` DMA frame and intermediate `SLPT` page-table frame is charged to the owning process's `ResourceBudget` (`max_dma_pages: u32`) and linked through `FrameMeta` (`FrameState::DmaPinned = 5` / `FrameState::PageTable = 3`; `HALOS-MEMORY-SPEC-v0_6_0.md §4.2`).

### 3.3 `OwnedDeviceGrant::drop()` Deterministic Reclamation Sequence

When the last `KernelCap::DeviceIo(OwnedDeviceGrant)` for `PciBdf` is dropped (process fault, `DestroyProcess`, or `SlotOp::Revoke`), Ring 0 executes the following **non-spinning, lock-ordered** sequence:

1. **Quiesce Upstream Bus Master & Interrupts:** Under per-function config lock, clear `PCI_CMD_BUS_MASTER` (`bit 2 = 0`), set `PCI_CMD_INTX_DISABLE` (`bit 10 = 1`), and set `MSIX_CTRL.MASKALL = 1` (reclaiming all bound `IrqRouteTable` vectors).
2. **Revoke IOMMU Root Translation & Flush IOTLB Synchronously (`IommuDomain::unmap_and_flush_iotlb`):**
   - Clear `ContextEntry.Present = 0` (VT-d) or set `DTE.Mode = 0` (AMD-Vi).
   - Submit Context-Cache Invalidation + Domain-Selective IOTLB Invalidation (+ Dev-IOTLB if ATS enabled) + Wait Descriptor (`QI` / `COMPLETION_WAIT`) and poll completion (`<= 100 µs` typical, interrupts **enabled** on preemptible teardown path; zero 5 ms IRQ-disabled spins).
   - **Hardware Guarantee:** Upon completion of the IOMMU invalidation wait barrier, the IOMMU hardware guarantees zero pending or future DMA transactions from `PciBdf` can read or write any host RAM frame.
3. **Device-Level Reset:** Issue PCIe Function-Level Reset (`PCIe DevCtrl.BCR_FLR = 1` if `has_flr`) or write `0` to supervisor-mapped VirtIO `COMMON_CFG.device_status`.
4. **Reclaim User PTEs, SLPT Frames & DMA Frames (`leaked_frames == 0`):**
   - Unmap `RegionBacking::MmioBar` and `RegionBacking::DmaPinned` from `PublishedRoot` (coalesced into the single teardown `active_cpus` TLB shootdown on process exit).
   - Transition every leaf DMA frame's `halos_kmem::FrameMeta.state` from `FrameState::DmaPinned (5)` to `FrameState::UserRam (4)` (`HALOS-MEMORY-SPEC-v0_6_0.md §4.2`), then pass leaf frames (`FrameState::UserRam`) and intermediate `SLPT` page-table frames (`FrameState::PageTable`) to `FrameAllocator::free_frame`. **Zero frames are ever quarantined.**

---

## 4. `CSpaceKind::IoQueue` (`IoQueueCap`) for vIOMMU-less MicroVMs (Firecracker)

### 4.1 Motivation & Isolation Boundary

Firecracker (`firecracker --enable-pci` or VirtIO-MMIO) provides lightweight KVM microVMs without emulated Intel VT-d, AMD-Vi, or `virtio-iommu`. Under HALOS's `require-iommu` invariant, granting `KernelCap::DeviceIo` with `IoClass::DMA` on Firecracker **fails closed (`PermissionDenied`)**.

Instead, `Sentinel-Core` installs **`KernelCap::IoQueue(OwnedIoQueueGrant)` (`ExpectedCapKind::IoQueue = 8`)** via `SlotMutation { op: SlotOp::Replace(CapGrantSpec::MintIoQueue { bdf, queue_index, max_descriptors }) }` during `ConstructAddressSpace` / `RebindCapabilities` (`SENTINEL-SPEC-v0_6_0.md §3.4–§3.5`, gated by `DomainPolicy.allow_io_queue == true`). `IoQueue` confines VirtIO 1.0/1.2 transport inside Ring 0 while keeping 100% of protocol parsing, block/network/console state machines, and IPC servicing in unprivileged Ring 3:

```
┌─────────────────────────────────────────────────────────────────────────┐
│ Unprivileged Ring-3 Driver (`virtio-blk` / `virtio-console` / `-net`)   │
│  - Reads/writes payloads inside mapped `RegionBacking::IoQueuePool` VA  │
│  - Submits `(pool_offset, byte_len, IoBufFlags)` via `IO_QUEUE_SUBMIT`  │
│  - NEVER sees `PhysAddr`; NEVER maps `COMMON_CFG` or `VirtqDesc` rings  │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ SYSCALL (`CapInvoke` on `IoQueueCap`)
┌───────────────────────────────────▼─────────────────────────────────────┐
│ Ring-0 `IoQueue` Mediator (`src/kernel/io_queue.rs`, ~350 LOC)          │
│  1. Validates `pool_offset + byte_len <= pool_len` & buffer ownership   │
│  2. Translates `pool_offset -> host_pa` from pinned `IoQueuePool` table │
│  3. Writes `VirtqDesc` in kernel-private RAM, updates `VirtqAvail`,     │
│     executes `fence(SeqCst)`, and rings supervisor `NOTIFY_CFG` MMIO    │
│  4. Drains `VirtqUsed` completions & routes MSI-X/IOAPIC IRQ to driver  │
└─────────────────────────────────────────────────────────────────────────┘
```

### 4.2 `IoQueue` Security Rules & Lifecycle

1. **Supported Hardware Targets:** `CapGrantSpec::MintIoQueue` succeeds **only** for verified VirtIO 1.0/1.2 PCIe functions (`vendor_id == 0x1AF4`, `device_id` in `0x1000..=0x107F`, Modern `COMMON_CFG` + `NOTIFY_CFG` + `ISR_CFG` + `DEVICE_CFG` present) or verified PVH/ACPI VirtIO-MMIO (`magic == *b"virt"`, `version == 2`) transports not already claimed by a conflicting driver process, and requires `target_domain.policy.allow_io_queue == true`.
2. **Feature Allowlist:** During `IO_QUEUE_SETUP`, Ring 0 masks the driver's requested 64-bit feature bits against `KERNEL_SAFE_VIRTIO_FEATURES`:
   - Mandatory: `VIRTIO_F_VERSION_1 (bit 32)` (rejects legacy unaligned/32-bit PFN VirtIO 0.95 layout).
   - Permitted transport bits: `VIRTIO_RING_F_EVENT_IDX (29)`, `VIRTIO_F_IN_ORDER (35)`, plus device-specific non-transport bits (`0..24`, `50..63`).
   - Stripped/Forbidden in `IoQueue`: `VIRTIO_RING_F_INDIRECT_DESC (28)` (prevents Ring 3 from embedding raw physical descriptor tables inside data buffers!) and `VIRTIO_F_ACCESS_PLATFORM (33)` when `!iommu::is_active()` (when `iommu::is_active()` is `true`, Ring 0 establishes a kernel-owned `IommuDomain` mapping only the kernel virtqueue rings and `IoQueuePool` frames and negotiates `VIRTIO_F_ACCESS_PLATFORM (33)` when offered; `QA-028 §4`).
3. **Zero-Copy Pool Validation & In-Flight Ownership Bitmap:**
   - `IO_QUEUE_SETUP` allocates:
     - Kernel-only virtqueue ring pages (`VirtqDesc`, `VirtqAvail`, `VirtqUsed` in `PHYS_MAP_BASE`, unmapped in Ring 3) for `1..=MAX_IO_QUEUES_PER_DEV` (`4` queues max, `queue_size <= 256` power of two), and
     - User-mapped `RegionBacking::IoQueuePool` (`pool_pages` in `1..=64` = `4 KiB .. 256 KiB`, zeroed `OwnedPhysFrame`s with `FrameState::IoQueuePool = 8` mapped `ReadWrite + NX` into `ProcessMemory.regions`, all charged to `ResourceBudget.max_dma_pages`).
   - Ring 0 tracks per-descriptor `in_flight: bool` and `req_cookie: u64`. Each `IoQueueBufSeg { pool_offset: u32, byte_len: u32, flags: u16 }` in a submitted chain (`1..=8` segments per chain, `1..=32` chains per `IO_QUEUE_SUBMIT` batch) is validated so `byte_len > 0` and `pool_offset.checked_add(byte_len) <= pool_byte_len`. Because `IoQueuePool` pages are mapped exclusively to this single driver process (and never shared with Ring 0 or other processes), even if a buggy driver mutates a pool page mid-flight, DMA reads/writes are 100% confined to `IoQueuePool` physical frames!
4. **Teardown (`OwnedIoQueueGrant::drop()`):**
   - Masks MSI-X / IOAPIC IRQ, clears `PCI_CMD_BUS_MASTER`, writes `0` to `COMMON_CFG.device_status`, and verifies `device_status == 0` read-back (bounded non-IRQ-masked poll up to `2 ms` via `RDTSC`).
   - Unmaps `RegionBacking::IoQueuePool` via `PublishedRoot` single-batch shootdown.
   - If `device_status == 0 && bus_master_off` succeeded, transitions `IoQueuePool` frames from `FrameState::IoQueuePool (8)` to `FrameState::UserRam (4)` and immediately frees all kernel virtqueue ring frames and `IoQueuePool` frames (`leaked_frames == 0`). If a defective VMM fails hardware reset without an IOMMU, **only** that grant's `IoQueuePool` + ring frames transition to `FrameState::VmmResetQuarantined (9)` (protecting system integrity without ever risking host RAM UAF).

---

## 5. `CAP_IRQ` Asynchronous Interrupt Delivery (`MSI-X` & `IOAPIC`)

### 5.1 Kernel Interrupt Routing Architecture

To eliminate the 50M-iteration MMIO polling loop in `virtio-blk`, `IoClass::IRQ` (and `IoQueue`) routes hardware device interrupts into Ring-3 IPC endpoints compatible with `OpSelector::EndpointWait` and `PollPark`:

1. **Vector Pool (`0x50..=0xDF`, 144 Vectors):** Managed by `IrqRouteTable` (`src/arch/irq_route.rs`). Each allocated vector binds `(PciBdf, irq_source_idx: u16)` to an `IrqTarget`:
   - `notify_ep: EndpointHandle` (an endpoint marked `EndpointMode::IrqNotification` or hybrid IPC+Notification), and
   - `signal_bit: u8` (`0..64`, ORed into `Endpoint.irq_pending_bits: AtomicU64`).
2. **Transport Priority:**
   - **Tier 1 — PCIe MSI-X (Default):** Ring 0 allocates one IDT vector per bound virtqueue/config interrupt (or 1 shared vector multiplexing `signal_bit`s), programs the device's MSI-X Table entry in Ring-0 MMIO space (via VT-d `IRTE` / AMD-Vi `IRTE` Remappable Format when active, else physical APIC `0xFEE0_0000 | (dest_apic_id << 12)`), unmasks the vector in `MSIX_TABLE[i].vector_ctrl = 0`, sets `MSIX_CTRL.ENABLE = 1, MASKALL = 0`, and sets `PCI_CMD_INTX_DISABLE = 1`.
   - **Tier 2 — Legacy IOAPIC GSI / PCI INTx (Fallback Only):** Used only when MSI-X is absent. Ring 0 resolves legacy pin routing (`ACPI PRT` / standard `pirq` swizzle + `MADT` ISO overrides), programs the IOAPIC redirection entry, and marks the route `TriggerMode::Level`.
3. **Wait-Free Ring-0 ISR (`irq_device_dispatch`):**
   - Executed in `< 150 cycles` with zero allocation:
     1. If `TriggerMode::Level` (IOAPIC fallback), mask the IOAPIC redirection table entry immediately before `LAPIC EOI`.
     2. Atomically `fetch_or(1u64 << route.signal_bit, Ordering::Release)` into `notify_ep.irq_pending_bits` and increment `route.irq_count`.
     3. Emit HTrace `io:irq_deliver` (`0x0802`) if `GLOBAL_ACTIVE_PROVIDERS` includes `ProbeProvider::IO`.
     4. If a Ring-3 driver is parked watching `notify_ep` via `OpSelector::EndpointWait` (`ParkedWaitSet`) or stackless `OpSelector::PollPark` (`QuiescentAwait`), atomically drain `notify_ep.irq_pending_bits` (`swap(0, Ordering::AcqRel)`) into that wakeup delivery and transition the driver to `Runnable` on its target `PerCpu.local_runq` (sending `IPI_RESCHEDULE` if on a remote idle core). (`ParkedRecv` waiters await an `IpcMessage` payload and are never woken by `irq_pending_bits`; `QA-027 §2`.)
     5. Issue `LAPIC EOI`.
4. **Driver Wakeup & Two-Pass `EndpointWait` / `PollPark` Consumption (`QA-027 §2`):**
   - If the driver was `Running`/`Runnable` when the ISR fired (no `ParkedWaitSet`/`QuiescentAwait` waiter woken), `notify_ep.irq_pending_bits` remains latched. When the driver subsequently calls `OpSelector::EndpointWait(wait_slot_mask, timeout_tsc)` or `OpSelector::PollPark`, Ring 0 first validates **all** bits of `wait_slot_mask` with zero side effects (and checks `deferred_suspend` in `PollPark` before draining), then in Pass 2 unconditionally `swap(0, Ordering::AcqRel)`s `notify_ep.irq_pending_bits` on every open watched endpoint (`ready |= 1 << s` iff `!ep.is_mailbox_empty() || irq_drained != 0`), returning immediate `ready_slot_mask` readiness without parking and eliminating lost-wakeup and infinite-ready races across both MSI-X (`Edge`) and IOAPIC (`Level`).

---

## 6. Normative Syscall & Wire ABI (`halos-abi::io`)

### 6.1 `ProcessMemory` Region Backing Extensions (`halos-abi::memory`)

```rust
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum Protection {
    None = 0,          // Guard pages (Present = 0; replaces ReadOnly lie!)
    ReadOnly = 1,      // P=1, W=0, NX=1
    ReadWrite = 2,     // P=1, W=1, NX=1
    ReadExecute = 3,   // P=1, W=0, NX=0
}

/// Summary of `RegionBacking` variants (`HALOS-MEMORY-SPEC-v0_6_0.md §4.4` carries full `frame_head`/`page_count` fields):
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum RegionBacking {
    /// Normal anonymous / ELF segment RAM (eligible for `ValidatedUserSlice` `PHYS_MAP_BASE` copy).
    Ram,
    /// Unmapped guard region (`Protection::None`).
    Guard,
    /// PCIe MMIO BAR (`PWT | PCD | NX`; NEVER eligible for `ValidatedUserSlice` `uaccess`, NEVER freed to `FrameAllocator`).
    MmioBar { bdf: PciBdf, bar_index: u8 },
    /// Hardware-IOMMU-mapped DMA RAM (`Protection::ReadWrite`, `FrameState::DmaPinned`, `IoVa`-bound in `IommuDomain`).
    DmaPinned { bdf: PciBdf, iova_base: IoVa, perm: DmaPerm },
    /// Kernel-mediated `IoQueue` zero-copy pool (`Protection::ReadWrite`, `FrameState::IoQueuePool`, pinned in `OwnedIoQueueGrant`).
    IoQueuePool { bdf: PciBdf },
    /// Kernel-preserved `TopologyStateRegion` (`FrameState::KernelStatic`, mapped in `SupervisorCore` across Core epochs).
    TopologyState,
}
```

### 6.2 Capability Installation (`CapGrantSpec`) & `OpSelector::CapInvoke` Sub-Selectors (`0x10..=0x19`)

Hardware I/O capabilities (`ExpectedCapKind::DeviceIo = 7`, `ExpectedCapKind::IoQueue = 8`) are minted into driver `CSpace` slots exclusively via `CreateProcess`, `ConstructAddressSpace`, and `RebindCapabilities` (`SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf, iommu_domain, rights })` and `SlotOp::Replace(CapGrantSpec::MintIoQueue { bdf, queue_index, max_descriptors })`; `SENTINEL-SPEC-v0_6_0.md §3.5`), verified against `DomainPolicy.allowed_io_classes` / `DomainPolicy.allow_io_queue` and `.note.halos` `CSpaceLayout`.

Runtime driver invocations use `RAX = OpSelector::CapInvoke (0x02)`, `RDI = cap_slot`, `RSI = sub_sel` (`0x10..=0x19`), args in `RDX, R10, R8, R9`, returning `(RAX = value, RDX = SyscallStatus)` (`SENTINEL-SPEC-v0_6_0.md` Table 5.2b):

| `RSI` | Constant | Required Cap (`RDI`) | Register Arguments (`RDX, R10, R8, R9`) | Return (`RAX`) & Semantics |
|---:|---|---|---|---|
| `0x10` | `IO_MAP_MMIO` | `DeviceIo(IoClass::MMIO)` | `rdx = bar_idx` (`0..=5`), `r10 = out_info_ptr`, `r8 = out_info_cap` (`>= 48`) | Maps validated PCIe BAR (excluding MSI-X Table/PBA pages) into `ProcessMemory.regions` (`RegionBacking::MmioBar`), enables `PCI_CMD_MEMORY_SPACE` (and `PCI_CMD_BUS_MASTER` **iff** `IoClass::DMA` is held with active `IommuDomain`), writes 48-byte `PciBarMapInfo` to `out_info_ptr`. Returns `mmio_base_va`. |
| `0x11` | `IO_ALLOC_DMA` | `DeviceIo(IoClass::DMA)` | `rdx = num_pages` (`1..=64`), `r10 = dma_perm` (`DmaPerm` `1..=3`), `r8 = out_grant_ptr`, `r9 = out_grant_cap` (`>= 32`) | Allocates `num_pages` zeroed `OwnedPhysFrame`s (`FrameState::DmaPinned`), maps into `CR3` (`RegionBacking::DmaPinned`) and `IommuDomain` `SLPT` at guarded `IoVa`, writes 32-byte `DmaGrantInfo` (**zero `PhysAddr`!**). Returns `iova.0`. |
| `0x12` | `IO_FREE_DMA` | `DeviceIo(IoClass::DMA)` | `rdx = region_id` | Unmaps the DMA region (`DmaGrantInfo.region_id`) from `SLPT` + synchronous IOTLB flush + `PublishedRoot` TLB shootdown, transitions frames `DmaPinned -> UserRam`, frees `OwnedPhysFrame`s. Returns `pages_freed`. |
| `0x13` | `IO_BIND_IRQ` | `DeviceIo(IoClass::IRQ)` or `IoQueue` | `rdx = irq_src_idx` (`0..N` or `0` for INTx), `r10 = notify_ep_slot`, `r8 = signal_bit` (`0..63`) | Programs Ring-0 MSI-X / IOAPIC + Interrupt Remapping route into `notify_ep_slot`. Returns allocated IDT vector (`0x50..=0xDF`). |
| `0x14` | `IO_ACK_IRQ` | `DeviceIo(IoClass::IRQ)` or `IoQueue` | `rdx = irq_src_idx` | Unmasks level-triggered IOAPIC GSI; O(1) no-op for MSI-X. Returns `0`. |
| `0x15` | `IO_RESET_DEVICE` | `DeviceIo(IoClass::MMIO)` | `rdx = 0` | Performs hardware FLR / VirtIO `device_status = 0` reset while keeping `IommuDomain` intact. Returns `0`. |
| `0x16` | `IO_QUEUE_SETUP` | `IoQueue` | `rdx = setup_req_ptr`, `r10 = setup_req_len` (`32`), `r8 = out_info_ptr`, `r9 = out_info_cap` (`>= 32`) | Resets VirtIO device, negotiates safe feature intersection, allocates kernel virtqueues + user `RegionBacking::IoQueuePool`, sets `DRIVER_OK`, writes `IoQueueSetupInfo`. Returns `pool_user_va`. |
| `0x17` | `IO_QUEUE_SUBMIT` | `IoQueue` | `rdx = queue_idx`, `r10 = chains_ptr`, `r8 = chain_count` (`1..=32`), `r9 = flags` (`bit 0 = NO_DOORBELL`) | Validates `(pool_offset, byte_len, buf_flags)` chains in Ring 0, populates kernel `VirtqDesc` + `VirtqAvail` for `queue_idx`, rings `NOTIFY_CFG` doorbell. Returns `submitted_chains`. |
| `0x18` | `IO_QUEUE_COMPLETE` | `IoQueue` | `rdx = queue_idx`, `r10 = out_cqe_ptr`, `r8 = max_cqes` (`1..=64`) | Drains completed `IoQueueCqe { req_cookie: u64, bytes_written: u32, status: u32 }` (`16 B` each) from kernel `VirtqUsed[queue_idx]`. Returns `drained_count`. |
| `0x19` | `IO_READ_DEVICE_CFG` | `DeviceIo(MMIO)` or `IoQueue` | `rdx = cfg_offset` (`<= 256`), `r10 = dst_ptr`, `r8 = byte_len` (`1..=64`) | Safely copies read-only VirtIO `DEVICE_CFG[cfg_offset..+byte_len]` into user RAM without exposing `COMMON_CFG` or MSI-X registers. Returns `byte_len`. |

### 6.3 Exact Wire Record Layouts (Little-Endian, Zero Padding)

#### `PciBarMapInfo` (`48` bytes LE — replaces 40-byte `VirtioPciInfo`)
| Offset | Size | Field | Description |
|---:|---:|---|---|
| `0x00` | 8 | `mmio_base_va: u64` | Dynamic user VA assigned in `ProcessMemory.regions` |
| `0x08` | 8 | `bar_size: u64` | Mapped BAR byte span |
| `0x10` | 8 | `region_id: u64` | Assigned `RegionId` in `ProcessMemory.regions` |
| `0x18` | 4 | `common_cfg_off: u32` | `u32::MAX` if not in this BAR, else byte offset |
| `0x1C` | 4 | `notify_cfg_off: u32` | `u32::MAX` if not in this BAR, else byte offset |
| `0x20` | 4 | `notify_off_multiplier: u32` | Doorbell multiplier from `VIRTIO_PCI_CAP_NOTIFY_CFG` |
| `0x24` | 4 | `isr_cfg_off: u32` | `u32::MAX` if not in this BAR, else byte offset |
| `0x28` | 4 | `device_cfg_off: u32` | `u32::MAX` if not in this BAR, else byte offset |
| `0x2C` | 2 | `vendor_id: u16` | PCI Vendor ID (`0x1AF4`) |
| `0x2E` | 2 | `device_id: u16` | PCI Device ID (`0x1041..=0x1058`) |

#### `DmaGrantInfo` (`32` bytes LE — replaces `DmaAllocInfo`, ZERO `PhysAddr`)
| Offset | Size | Field | Description |
|---:|---:|---|---|
| `0x00` | 8 | `region_id: u64` | `RegionId` for `IO_FREE_DMA` |
| `0x08` | 8 | `user_va: u64` | Mapped Ring-3 virtual address (`ReadWrite + NX`) |
| `0x10` | 8 | `iova: u64` | Opaque `IoVa` programmed into device DMA descriptors |
| `0x18` | 4 | `byte_len: u32` | `num_pages * 4096` |
| `0x1C` | 1 | `perm: u8` | `DmaPerm` (`1 = DevRead`, `2 = DevWrite`, `3 = Bidirectional`) |
| `0x1D` | 3 | `reserved: [u8; 3]` | Must be `[0; 3]` |

#### `IoQueueSetupReq` (`32` bytes LE, naturally aligned `#[repr(C)]`) & `IoQueueSetupInfo` (`32` bytes LE)
- **`IoQueueSetupReq`:** `requested_features: u64 (0x00)`, `pool_pages: u32 (0x08)`, `notify_ep_slot: u32 (0x0C, u32::MAX = manual IO_BIND_IRQ, 0..64 = auto-bind irq_src_idx 0..queue_count to signal_bit 0..queue_count; QA-028 §4)`, `queue_count: u16 (0x10)`, `flags: u16 (0x12, must be 0)`, `queue_sizes: [u16; 4] (0x14)`, `reserved: u32 (0x1C, must be 0)` (`size_of::<IoQueueSetupReq>() == 32` with zero implicit padding).
- **`IoQueueSetupInfo`:** `negotiated_features: u64 (0x00)`, `pool_user_va: u64 (0x08)`, `pool_byte_len: u32 (0x10)`, `pool_region_id: u32 (0x14)`, `actual_queue_sizes: [u16; 4] (0x18)`.

#### `IoQueueChainWire` (`16 + 12 * seg_count` bytes LE) & `IoQueueCqe` (`16` bytes LE)
- **`IoQueueChainHeader` (`16` bytes):** `req_cookie: u64 (0x00)`, `seg_count: u16 (0x08, 1..=8)`, `flags: u16 (0x0A)`, `reserved: u32 (0x0C)`, followed by `seg_count` × **`IoQueueBufSeg` (`12` bytes)**: `pool_offset: u32 (0x00)`, `byte_len: u32 (0x04)`, `buf_flags: u32 (0x08, 1 = DEV_READ, 2 = DEV_WRITE)`.
- **`IoQueueCqe` (`16` bytes):** `req_cookie: u64 (0x00)`, `bytes_written: u32 (0x08)`, `status: u32 (0x0C, 0 = Ok)`.

---

## 7. Normative VirtIO 1.2 User-Space Driver Suite

All VirtIO drivers share `crates/halos-virtio` (`#![no_std]`, `#![forbid(unsafe_code)]` protocol state machines; transport trait `VirtqueueTransport` implemented identically over IOMMU `DeviceIo` and mediated `IoQueue`) and place 100% of driver/transport/IPC logic in `#![forbid(unsafe_code)]` `src/driver.rs` (`QA-029 §1`). Each driver ELF declares a unified dual-transport `.note.halos` `CSpaceLayout` (`CapSlot(0) = HeapGrant`, `CapSlot(1) = EndpointRecv`, `CapSlot(2) = EndpointSend`, `CapSlot(3) = optional DeviceIo(MMIO|DMA|IRQ)`, `CapSlot(4) = optional IoQueue`, `CapSlot(5) = mandatory self-owned irq_notify_ep`; `QA-029 §2`) so **the exact same `services/virtio-*` ELF binaries run unmodified on bare-metal/QEMU VT-d/AMD-Vi (`HardwareIommu` -> `CapSlot(3)`) and vIOMMU-less Firecracker (`ParavirtIoQueue` -> `CapSlot(4)`)** while `Sentinel-Core` enforces `HardwareIommu` strictly fail-closed under `require-iommu`!

### 7.1 `services/virtio-blk` (`PCI 0x1AF4:0x1042` / `0x1001`)
- **Features:** `VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM` (whenever offered by the device) `| VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_RING_F_EVENT_IDX`.
- **Execution Loop:** Event-driven over `OpSelector::EndpointWait` waiting simultaneously on `client_req_ep` (`BLK_REQ_TAG = 0x7001`) and `irq_notify_ep` (`CAP_IRQ` MSI-X vector) — **zero busy-spin loops**.
- **Pipelined Multi-Slot I/O (`QA-027 §1a`):** Supports up to `MAX_BLK_INFLIGHT = 32` concurrent tagged `BlkReqHeader { req_id: u64, op: BlkOp, block_idx: u64 }` requests (`20` bytes LE header) paired with symmetric `20`-byte LE `BlkRespHeader { req_id: u64, status: u32, capacity_blocks: u64 }` responses for out-of-order completion correlation (`BlkOp::{Read = 1, Write = 2, Flush = 3, Capacity = 4}`; **`FaultTrigger = 0xFF` is compiled out of all default/production/release builds** and gated strictly behind `#[cfg(feature = "fault-injection")]` per `SENTINEL-SPEC-v0_6_0.md §6` and `QA-022 §5`).
- **Directional DMA Hygiene:** Under `DeviceIo`, `VirtioBlkReqHdr` (16 B) and `Write` payload frames use `DmaPerm::DevRead`, while `Read` payload frames and 1-byte `status` regions use `DmaPerm::DevWrite`.

### 7.2 `services/virtio-console` (`PCI 0x1AF4:0x1043` / `0x1003`)
- **Purpose:** High-bandwidth, zero-Ring-0-UART structured output & **primary binary `HTRACE02` streaming transport** (`HTRACE-SPEC-v0_6_0 §6`).
- **Queues & Ports (`QA-033 §2a`, `QA-037 §4b`):** Queries `COMMON_NUM_QUEUES` dynamically across mapped VirtIO BARs (`qcount = 6` when `num_queues >= 6` multiport, else `qcount = 2` single-port) before binding MSI-X vectors. When `VIRTIO_CONSOLE_F_MULTIPORT` is negotiated (QEMU), initializes `receiveq0`/`transmitq0` + `control_rxq`/`control_txq` + `receiveq1`/`transmitq1`, keeping `htrace_port_id = None` until `"halos.htrace.v2"` is discovered via `VIRTIO_CONSOLE_PORT_NAME` (keeping Port 0 isolated). When `!multiport` (2-queue single-port console, e.g. Cloud Hypervisor `--console file=...,iommu=virtio`), binds `htrace_port_id = Some(0)` directly onto `(receiveq0, transmitq0)` (`port_state(0).is_added() == false` so `aux` bit `29` stays `0`). Primary `CapSlot(1..=2)` connects `services/trace-svc`; optional `CapSlot(6..=7)` (`SLOT_FLAG_OPTIONAL`) serves Port-0 control/qualification clients while rejecting `ConsoleOp::WriteHtrace` on secondary slots so the `HTRACE02` stream remains 100% pure binary `HTRACE02`.
- **IPC Interface (`CONSOLE_REQ_TAG = 0x7201`, `CONSOLE_RESP_TAG = 0x7202`; `QA-029 §3`):** 20-byte LE `ConsoleReqHeader { req_id: u64, op: ConsoleOp /* QueryPorts=1, WritePort=2, WriteHtrace=3, ReadPort=4 */, port_id: u32, flags: u32 }` (+ Tier-B payload `<= 61,440 B`) and 20-byte LE `ConsoleRespHeader { req_id: u64, status: u32, port_id: u32, aux: u32 }`, transmitting non-blocking DMA chains with `CAP_IRQ` TX-completion reclamation. Never invokes `OpSelector::Trace` or kernel COM1 PIO.

### 7.3 `services/virtio-rng` (`PCI 0x1AF4:0x1044` / `0x1005`)
- **Purpose:** Continuous host-backed CSPRNG entropy replenishment (`receiveq0`, `DmaPerm::DevWrite` `4 KiB` buffer).
- **Protocol (`RNG_REQ_TAG = 0x7301`, `RNG_RESP_TAG = 0x7302`; `QA-029 §3`):** Fills a `4 KiB` domain-local BLAKE3 sponge pool via `CAP_IRQ` completions and serves 12-byte LE `RngReqHeader { req_id: u64, op: RngOp /* GetEntropy=1 */, byte_len: u16 /* 1..=256 */ }` -> 16-byte LE `RngRespHeader { req_id: u64, status: u32, byte_len: u32 }` + `byte_len` CSPRNG bytes over authenticated Tier-A IPC with automatic per-caller key derivation (`halos_hash::derive_key` keyed by `RecvMeta.sender_domain`), ensuring zero cross-domain RNG state sharing.

### 7.4 `services/virtio-net` (`PCI 0x1AF4:0x1041` / `0x1000`)
- **Features:** `VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM` (when offered) `| VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | VIRTIO_NET_F_MRG_RXBUF | VIRTIO_RING_F_EVENT_IDX`.
- **Directional SLPT Enforcement & IPC (`NET_REQ_TAG = 0x7401`, `NET_RESP_TAG = 0x7402`; `QA-029 §3`):** Allocates strictly disjoint `DmaPerm::DevWrite` RX ring buffers (`receiveq0`) and `DmaPerm::DevRead` TX ring buffers (`transmitq0`), serving 16-byte LE `NetReqHeader { req_id: u64, op: NetOp /* QueryInfo=1, TxFrame=2, PollRx=3 */, flags: u32 }` (+ Ethernet frame `<= 1522 B`) and 24-byte LE `NetRespHeader { req_id: u64, status: u32, link_up: u8, has_mac: u8, mac: [u8; 6], frame_len: u32 }` (+ optional RX frame).

---

## 8. Verification & Qualification Exit Gates

1. **Fail-Closed `require-iommu` & Adversarial Rogue-DMA Gate (`QEMU -machine q35,accel=kvm,kernel-irqchip=split -device intel-iommu,intremap=on,caching-mode=on` + `virtio-blk-pci,disable-legacy=on,iommu_platform=on` + AMD-Vi; `QA-028`):**
   - Boot without IOMMU under `require-iommu` (`HALOS_IOMMU=off`): `CapGrantSpec::MintDeviceIo { rights: IoClass::DMA, .. }` returns `SyscallStatus::PermissionDenied` (`100%` fail-closed), while non-DMA `DeviceIo(MMIO|IRQ)` (`PCI_CMD_BUS_MASTER = 0`) and `MintIoQueue` remain operational (`QA-028 §1`).
   - Boot with VT-d enabled: inject a rogue Ring-3 `virtio-blk` test binary that programs (a) kernel `.text` physical address, (b) another process's `HEAP` physical address, (c) an unmapped `IoVa` guard page, and (d) a `DmaPerm::DevRead` `IoVa` as a `BlkOp::Read` (`DevWrite`) target. Hardware VT-d blocks **100%** of illegal DMA transfers, raises `IOMMU_FAULT_VECTOR` (`fault:iommu_dma`), isolates the owning `(pid, epoch)` via the 3-way SMP `0x42` protocol (`QA-028 §3`, without disturbing any bystander process) with `FaultKind::DmaViolation (7)` (`SENTINEL-SPEC-v0_6_0.md §5.6`), restarts under `epoch + 1`, and confirms zero target memory mutation and `leaked_frames == 0`.
2. **Firecracker (`--enable-pci`) & Cloud Hypervisor (`iommu=virtio`) Live KVM Gate (`QA-037 §3–§4`):**
   - Boot the identical signed `halos` PVH kernel ELF on real **Firecracker** (`v1.19.0+`, `--enable-pci`, no vIOMMU) with `firecracker.toml` (`CSpaceKind::IoQueue`, `X86_64 | ALLOW_PARAVIRT_IOQUEUE = 0x05`), proving negative fail-closed rejection (`HardwareIommuRequired`) of the `HardwareIommu` production bundle (`0x03`) and live `vfs-svc` -> `virtio-blk` -> `IoQueue` formatting of BLAKE3 `SuperblockV2` (`b"HLOSVFS2"`) on the host disk image; and boot on real **Cloud Hypervisor** (`v55.0+`, `--cpus boot=4`, per-device `iommu=virtio`) with `cloud-hypervisor.toml` (`CSpaceKind::DeviceIo`, `X86_64 | REQ_HARDWARE_IOMMU = 0x03`), proving both live `virtio-iommu` `SuperblockV2` disk formatting and single-port `virtio-console` binary `HTRACE02` streaming verified offline by `halos-trace-replay --expect-profile cloud-hypervisor` — with zero driver binary forks.
3. **Zero-Spin `CAP_IRQ` & MSI-X Isolation Gate:**
   - Verify `IO_MAP_MMIO` leaves MSI-X Table pages unmapped (`#PF` on Ring-3 read/write attempt), `virtio-blk` executes `10,000` random 4 KiB I/Os driven exclusively by MSI-X `CAP_IRQ` + `OpSelector::EndpointWait` (`0` polling spins), and 1,000 driver crash/restart cycles reclaim `100%` of IDT vectors, SLPT frames, and DMA frames (`leaked_frames == 0`).
