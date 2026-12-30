//! Canonical zero-dependency `HALOS_BUNDLE` v2 PVH initrd archive format
//! (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1.1`, `ARCH-QA-LOG QA-022 §1`).
//!
//! Little-endian, fixed-header binary archive format carrying immutable boot
//! ELF images (`BundleKind::ElfImage`), host-pre-parsed boot manifests
//! (`BundleKind::BootManifest`), AOT-compiled Rune bytecode units
//! (`BundleKind::RuneUnit`), and the canonical declarative `SystemBootManifest`
//! (`BundleKind::SystemTopology`, `"system.topology"`) so Ring-0 kernel `Init`
//! never embeds an ELF parser, filename sniffing, or Rune compiler.
//!
//! # Wire Layout (`HALOS_BUNDLE` v2)
//!
//! - Header (`56` bytes, `[0..56]`):
//!   - `0..8`:   `magic` = `b"HLOSBNDL"`
//!   - `8..12`:  `version` (`u32` LE) = `2` (legacy v1 rejected fail-closed)
//!   - `12..16`: `entry_count` (`u32` LE, `<= MAX_BUNDLE_ENTRIES = 32`)
//!   - `16..24`: `total_size` (`u64` LE, exact archive byte length)
//!   - `24..56`: `bundle_blake3` (`[u8; 32]`, keyed/domain-separated BLAKE3 over
//!     `bytes[0..24]` || `bytes[56..total_size]` with [`BUNDLE_HASH_DOMAIN`])
//! - Entry table (`entry_count * 84` bytes, starting at offset `56`):
//!   - `0..32`:  `name` (`[u8; 32]`, non-empty UTF-8, NUL-padded with strictly zero tail)
//!   - `32..36`: `kind` (`u32` LE: `1` = `ElfImage`, `2` = `BootManifest`,
//!     `3` = `RuneUnit`, `4` = `SystemTopology`)
//!   - `36..44`: `offset` (`u64` LE, byte offset from archive start)
//!   - `44..52`: `len` (`u64` LE, payload byte length)
//!   - `52..84`: `entry_blake3` (`[u8; 32]`, unkeyed BLAKE3 over entry payload)
//! - Payloads (non-overlapping slices at `[offset..offset + len)` after entry table).

/// 8-byte archive magic (`"HLOSBNDL"`).
pub const BUNDLE_MAGIC: [u8; 8] = *b"HLOSBNDL";

/// Current `HALOS_BUNDLE` format version (`2`; legacy v1 fails closed).
pub const BUNDLE_VERSION: u32 = 2;

/// Exact encoded byte length of [`BundleHeader`].
pub const BUNDLE_HEADER_SIZE: usize = 56;

/// Exact encoded byte length of one [`BundleEntry`].
pub const BUNDLE_ENTRY_SIZE: usize = 84;

/// Fixed NUL-padded UTF-8 name buffer size per entry.
pub const BUNDLE_NAME_SIZE: usize = 32;

/// Maximum number of entries permitted in a single `HALOS_BUNDLE` v2 archive.
pub const MAX_BUNDLE_ENTRIES: usize = 32;

/// Domain-separation context string for whole-bundle BLAKE3 integrity verification.
pub const BUNDLE_HASH_DOMAIN: &str = "HALOS v0.6.0 boot bundle";

/// Canonical bundle entry name for the declarative [`crate::SystemBootManifest`].
pub const SYSTEM_TOPOLOGY_ENTRY_NAME: &str = "system.topology";

/// Canonical bundle entry name for the Ring-3 `sentinel-core` ELF image.
pub const SENTINEL_CORE_ELF_ENTRY_NAME: &str = "sentinel-core.elf";

/// Canonical bundle entry name for the host-pre-parsed `sentinel-core` boot manifest.
pub const SENTINEL_CORE_MANIFEST_ENTRY_NAME: &str = "sentinel-core.manifest";

/// Kind of payload carried by a [`BundleEntry`].
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum BundleKind {
    /// Raw ELF64 program image (`EI_OSABI == HALOS_ELF_OSABI`).
    ElfImage = 1,
    /// Host-pre-parsed wire-encoded `ManifestBuf` for Ring-0 launch of `sentinel-core`.
    BootManifest = 2,
    /// Ahead-of-time compiled BLAKE3-verified `HRNEUNIT` v2 Rune bytecode unit.
    RuneUnit = 3,
    /// Canonical wire-encoded `SystemBootManifest` (`"system.topology"`).
    SystemTopology = 4,
}

impl BundleKind {
    /// Decode a raw little-endian `u32` discriminant into a [`BundleKind`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::ElfImage),
            2 => Some(Self::BootManifest),
            3 => Some(Self::RuneUnit),
            4 => Some(Self::SystemTopology),
            _ => None,
        }
    }
}

/// Validation and encoding errors for `HALOS_BUNDLE` v2 archives.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BundleError {
    /// Input slice is shorter than required by header, entry table, or `total_size`.
    Truncated,
    /// Destination buffer is too small to serialize header or entry.
    BufferTooSmall,
    /// Header magic did not match [`BUNDLE_MAGIC`].
    BadMagic,
    /// Header version did not match [`BUNDLE_VERSION`] (`2`).
    UnsupportedVersion(u32),
    /// `entry_count` exceeded [`MAX_BUNDLE_ENTRIES`].
    TooManyEntries(u32),
    /// `total_size` did not match archive length or was smaller than header + entry table.
    InvalidTotalSize,
    /// Entry kind discriminant did not match any known [`BundleKind`].
    InvalidEntryKind(u32),
    /// Entry name was empty, invalid UTF-8, embedded NUL before non-NUL, or > 32 bytes.
    InvalidEntryName,
    /// Two entries in the same archive shared the same name.
    DuplicateEntryName,
    /// Entry payload range lies inside header/table or past `total_size`.
    EntryOutOfBounds,
    /// Two entries have overlapping payload byte ranges.
    OverlappingEntries,
    /// Integer arithmetic overflowed while validating archive bounds.
    Overflow,
    /// Bootable `HALOS_BUNDLE` v2 lacked `"system.topology"` (`BundleKind::SystemTopology`)
    /// or contained more than one `SystemTopology` entry (`BOOT-SUPPLY-CHAIN-SPEC §1.1`).
    MissingOrDuplicateSystemTopology,
    /// Bootable `HALOS_BUNDLE` v2 lacked a mandatory `"sentinel-core.elf"` (`ElfImage`)
    /// or `"sentinel-core.manifest"` (`BootManifest`) non-empty entry (`QA-022 §1`).
    MissingRequiredBootEntry,
}

/// Decoded 56-byte `HALOS_BUNDLE` archive header.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BundleHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub entry_count: u32,
    pub total_size: u64,
    pub bundle_blake3: [u8; 32],
}

impl BundleHeader {
    /// Zero-initialized placeholder header for `.bss` scratch [`BundleView`] storage.
    pub const EMPTY: Self = Self {
        magic: [0u8; 8],
        version: 0,
        entry_count: 0,
        total_size: 0,
        bundle_blake3: [0u8; 32],
    };
}

/// Decoded 84-byte `HALOS_BUNDLE` entry descriptor.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BundleEntry {
    pub name: [u8; BUNDLE_NAME_SIZE],
    pub kind: BundleKind,
    pub offset: u64,
    pub len: u64,
    pub entry_blake3: [u8; 32],
}

impl BundleEntry {
    /// Placeholder zero-initialized entry for fixed-size stack arrays.
    pub const EMPTY: Self = Self {
        name: [0u8; BUNDLE_NAME_SIZE],
        kind: BundleKind::ElfImage,
        offset: 0,
        len: 0,
        entry_blake3: [0u8; 32],
    };

    /// Return the validated UTF-8 entry name without trailing NUL padding.
    pub fn name_str(&self) -> Result<&str, BundleError> {
        decode_name(&self.name)
    }
}

/// Encode a UTF-8 entry name into a NUL-padded 32-byte field.
///
/// Rejects empty names, names longer than 32 bytes, and names containing NUL bytes.
pub fn encode_name(name: &str) -> Result<[u8; BUNDLE_NAME_SIZE], BundleError> {
    let raw = name.as_bytes();
    if raw.is_empty() || raw.len() > BUNDLE_NAME_SIZE || raw.contains(&0) {
        return Err(BundleError::InvalidEntryName);
    }
    let mut out = [0u8; BUNDLE_NAME_SIZE];
    out[..raw.len()].copy_from_slice(raw);
    Ok(out)
}

/// Validate and slice a NUL-padded UTF-8 name buffer.
pub(crate) fn decode_name(buf: &[u8; BUNDLE_NAME_SIZE]) -> Result<&str, BundleError> {
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(BUNDLE_NAME_SIZE);
    if nul_pos == 0 {
        return Err(BundleError::InvalidEntryName);
    }
    if buf[nul_pos..].iter().any(|&b| b != 0) {
        return Err(BundleError::InvalidEntryName);
    }
    core::str::from_utf8(&buf[..nul_pos]).map_err(|_| BundleError::InvalidEntryName)
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = bytes.get(off..end)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let s = bytes.get(off..end)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Parse and validate the 56-byte [`BundleHeader`] at the start of `bytes`.
pub fn parse_bundle_header(bytes: &[u8]) -> Result<BundleHeader, BundleError> {
    if bytes.len() < BUNDLE_HEADER_SIZE {
        return Err(BundleError::Truncated);
    }
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&bytes[0..8]);
    if magic != BUNDLE_MAGIC {
        return Err(BundleError::BadMagic);
    }
    let version = read_u32_le(bytes, 8).ok_or(BundleError::Truncated)?;
    if version != BUNDLE_VERSION {
        return Err(BundleError::UnsupportedVersion(version));
    }
    let entry_count = read_u32_le(bytes, 12).ok_or(BundleError::Truncated)?;
    if (entry_count as usize) > MAX_BUNDLE_ENTRIES {
        return Err(BundleError::TooManyEntries(entry_count));
    }
    let total_size = read_u64_le(bytes, 16).ok_or(BundleError::Truncated)?;
    let mut bundle_blake3 = [0u8; 32];
    bundle_blake3.copy_from_slice(&bytes[24..56]);

    Ok(BundleHeader {
        magic,
        version,
        entry_count,
        total_size,
        bundle_blake3,
    })
}

/// Parse and validate one 84-byte [`BundleEntry`] at the start of `bytes`.
pub fn parse_bundle_entry(bytes: &[u8]) -> Result<BundleEntry, BundleError> {
    if bytes.len() < BUNDLE_ENTRY_SIZE {
        return Err(BundleError::Truncated);
    }
    let mut name = [0u8; BUNDLE_NAME_SIZE];
    name.copy_from_slice(&bytes[0..32]);
    let _ = decode_name(&name)?;

    let raw_kind = read_u32_le(bytes, 32).ok_or(BundleError::Truncated)?;
    let kind = BundleKind::from_u32(raw_kind).ok_or(BundleError::InvalidEntryKind(raw_kind))?;
    let offset = read_u64_le(bytes, 36).ok_or(BundleError::Truncated)?;
    let len = read_u64_le(bytes, 44).ok_or(BundleError::Truncated)?;
    let mut entry_blake3 = [0u8; 32];
    entry_blake3.copy_from_slice(&bytes[52..84]);

    Ok(BundleEntry {
        name,
        kind,
        offset,
        len,
        entry_blake3,
    })
}

/// Encode a 56-byte [`BundleHeader`] into `dst[..BUNDLE_HEADER_SIZE]`.
pub fn write_header(dst: &mut [u8], header: &BundleHeader) -> Result<(), BundleError> {
    if dst.len() < BUNDLE_HEADER_SIZE {
        return Err(BundleError::BufferTooSmall);
    }
    if header.magic != BUNDLE_MAGIC {
        return Err(BundleError::BadMagic);
    }
    if header.version != BUNDLE_VERSION {
        return Err(BundleError::UnsupportedVersion(header.version));
    }
    if (header.entry_count as usize) > MAX_BUNDLE_ENTRIES {
        return Err(BundleError::TooManyEntries(header.entry_count));
    }
    dst[0..8].copy_from_slice(&header.magic);
    dst[8..12].copy_from_slice(&header.version.to_le_bytes());
    dst[12..16].copy_from_slice(&header.entry_count.to_le_bytes());
    dst[16..24].copy_from_slice(&header.total_size.to_le_bytes());
    dst[24..56].copy_from_slice(&header.bundle_blake3);
    Ok(())
}

/// Encode an 84-byte [`BundleEntry`] into `dst[..BUNDLE_ENTRY_SIZE]`.
pub fn write_entry(dst: &mut [u8], entry: &BundleEntry) -> Result<(), BundleError> {
    if dst.len() < BUNDLE_ENTRY_SIZE {
        return Err(BundleError::BufferTooSmall);
    }
    let _ = decode_name(&entry.name)?;
    dst[0..32].copy_from_slice(&entry.name);
    dst[32..36].copy_from_slice(&(entry.kind as u32).to_le_bytes());
    dst[36..44].copy_from_slice(&entry.offset.to_le_bytes());
    dst[44..52].copy_from_slice(&entry.len.to_le_bytes());
    dst[52..84].copy_from_slice(&entry.entry_blake3);
    Ok(())
}

/// Zero-copy, structurally validated view over a `HALOS_BUNDLE` byte slice.
///
/// Guarantees:
/// - Header magic, version, entry count, and exact `total_size` match `bytes`.
/// - Every entry has a unique valid UTF-8 name, valid [`BundleKind`], and
///   overflow-checked payload range strictly inside `[table_end, total_size]`.
/// - No two entries overlap in payload byte offsets.
#[derive(Copy, Clone, Debug)]
pub struct BundleView<'a> {
    bytes: &'a [u8],
    header: BundleHeader,
    entries: [BundleEntry; MAX_BUNDLE_ENTRIES],
}

impl<'a> BundleView<'a> {
    /// Empty placeholder view for static `.bss` scratch storage (zero 3 KiB stack frames).
    pub const EMPTY: Self = Self {
        bytes: &[],
        header: BundleHeader::EMPTY,
        entries: [BundleEntry::EMPTY; MAX_BUNDLE_ENTRIES],
    };

    /// Parse and structurally validate a `HALOS_BUNDLE` archive directly into `self`
    /// without returning a multi-KiB [`BundleView`] by value.
    #[inline(never)]
    pub fn parse_into(&mut self, bytes: &'a [u8]) -> Result<(), BundleError> {
        let header = parse_bundle_header(bytes)?;
        let count = header.entry_count as usize;

        let table_bytes = count
            .checked_mul(BUNDLE_ENTRY_SIZE)
            .ok_or(BundleError::Overflow)?;
        let data_start = BUNDLE_HEADER_SIZE
            .checked_add(table_bytes)
            .ok_or(BundleError::Overflow)?;

        let total_size = usize::try_from(header.total_size).map_err(|_| BundleError::Overflow)?;
        if total_size < data_start {
            return Err(BundleError::InvalidTotalSize);
        }
        if bytes.len() < total_size {
            return Err(BundleError::Truncated);
        }
        if bytes.len() != total_size {
            return Err(BundleError::InvalidTotalSize);
        }

        let mut ranges = [(0u64, 0u64); MAX_BUNDLE_ENTRIES];

        for i in 0..count {
            let entry_off = BUNDLE_HEADER_SIZE
                .checked_add(i * BUNDLE_ENTRY_SIZE)
                .ok_or(BundleError::Overflow)?;
            let entry = parse_bundle_entry(&bytes[entry_off..entry_off + BUNDLE_ENTRY_SIZE])?;

            let end = entry
                .offset
                .checked_add(entry.len)
                .ok_or(BundleError::Overflow)?;
            if entry.offset < data_start as u64 || end > header.total_size {
                return Err(BundleError::EntryOutOfBounds);
            }

            let entry_name = entry.name_str()?;
            for prev in &self.entries[..i] {
                if prev.name_str()? == entry_name {
                    return Err(BundleError::DuplicateEntryName);
                }
            }
            for &(prev_start, prev_end) in &ranges[..i] {
                if entry.offset < prev_end && prev_start < end {
                    return Err(BundleError::OverlappingEntries);
                }
            }

            self.entries[i] = entry;
            ranges[i] = (entry.offset, end);
        }

        self.bytes = bytes;
        self.header = header;
        Ok(())
    }

    /// Parse and structurally validate a `HALOS_BUNDLE` archive without allocation.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, BundleError> {
        let mut view = Self::EMPTY;
        view.parse_into(bytes)?;
        Ok(view)
    }

    /// Validated archive header.
    #[inline]
    pub const fn header(&self) -> &BundleHeader {
        &self.header
    }

    /// Active entry descriptors in archive order.
    #[inline]
    pub fn entries(&self) -> &[BundleEntry] {
        &self.entries[..self.header.entry_count as usize]
    }

    /// Full raw archive slice (`total_size` bytes).
    #[inline]
    pub const fn raw_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Header prefix bytes covered by whole-bundle BLAKE3 (`bytes[0..24]`).
    #[inline]
    pub fn header_prefix_bytes(&self) -> &'a [u8] {
        &self.bytes[0..24]
    }

    /// Entry-table + payload bytes covered by whole-bundle BLAKE3 (`bytes[56..total_size]`).
    #[inline]
    pub fn body_bytes(&self) -> &'a [u8] {
        &self.bytes[BUNDLE_HEADER_SIZE..]
    }

    /// Zero-copy payload slice for an entry belonging to this archive.
    #[inline]
    pub fn entry_data(&self, entry: &BundleEntry) -> &'a [u8] {
        let start = usize::try_from(entry.offset).unwrap_or(self.bytes.len());
        let len = usize::try_from(entry.len).unwrap_or(0);
        let end = start.saturating_add(len);
        &self.bytes[start..end]
    }

    /// Look up an entry by exact UTF-8 name, returning its descriptor and payload slice.
    pub fn find(&self, name: &str) -> Option<(BundleEntry, &'a [u8])> {
        for &entry in self.entries() {
            if entry.name_str().ok() == Some(name) {
                return Some((entry, self.entry_data(&entry)));
            }
        }
        None
    }

    /// Look up the canonical [`BundleKind::SystemTopology`] entry (`"system.topology"`).
    pub fn find_system_topology(&self) -> Option<(BundleEntry, &'a [u8])> {
        self.find(SYSTEM_TOPOLOGY_ENTRY_NAME)
            .filter(|(e, _)| e.kind == BundleKind::SystemTopology)
    }

    /// Enforce mandatory bootable `HALOS_BUNDLE` v2 well-formedness
    /// (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1.1`, `QA-022 §1`):
    ///
    /// 1. Every entry has non-zero payload length (`len > 0`).
    /// 2. Exactly **one** entry has `kind == BundleKind::SystemTopology`, with
    ///    canonical name `"system.topology"` (`MissingOrDuplicateSystemTopology` otherwise).
    /// 3. `"sentinel-core.elf"` (`BundleKind::ElfImage`) and
    ///    `"sentinel-core.manifest"` (`BundleKind::BootManifest`) are both present
    ///    (`MissingRequiredBootEntry` otherwise).
    pub fn validate_bootable_v2(&self) -> Result<(), BundleError> {
        let mut topo_count = 0usize;
        let mut topo_canonical_name = false;
        let mut has_core_elf = false;
        let mut has_core_manifest = false;

        for &entry in self.entries() {
            if entry.len == 0 {
                return Err(BundleError::EntryOutOfBounds);
            }
            let name = entry.name_str()?;
            match entry.kind {
                BundleKind::SystemTopology => {
                    topo_count += 1;
                    if name == SYSTEM_TOPOLOGY_ENTRY_NAME {
                        topo_canonical_name = true;
                    }
                }
                BundleKind::ElfImage if name == SENTINEL_CORE_ELF_ENTRY_NAME => {
                    has_core_elf = true;
                }
                BundleKind::BootManifest if name == SENTINEL_CORE_MANIFEST_ENTRY_NAME => {
                    has_core_manifest = true;
                }
                _ => {}
            }
        }

        if topo_count != 1 || !topo_canonical_name {
            return Err(BundleError::MissingOrDuplicateSystemTopology);
        }
        if !has_core_elf || !has_core_manifest {
            return Err(BundleError::MissingRequiredBootEntry);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_two_entry_bundle(buf: &mut [u8]) -> usize {
        let p1 = b"\x7fELF-mock-sentinel-core";
        let p2 = b"manifest-wire-bytes-1234";
        let data_start = BUNDLE_HEADER_SIZE + 2 * BUNDLE_ENTRY_SIZE;
        let off1_usize = data_start;
        let off2_usize = off1_usize + p1.len();
        let total = off2_usize + p2.len();
        let off1 = off1_usize as u64;
        let off2 = off2_usize as u64;

        let hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 2,
            total_size: total as u64,
            bundle_blake3: [0xAB; 32],
        };
        let e1 = BundleEntry {
            name: encode_name("sentinel-core").unwrap(),
            kind: BundleKind::ElfImage,
            offset: off1,
            len: p1.len() as u64,
            entry_blake3: [0x11; 32],
        };
        let e2 = BundleEntry {
            name: encode_name("sentinel-core.manifest").unwrap(),
            kind: BundleKind::BootManifest,
            offset: off2,
            len: p2.len() as u64,
            entry_blake3: [0x22; 32],
        };

        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(
            &mut buf[BUNDLE_HEADER_SIZE..BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE],
            &e1,
        )
        .unwrap();
        write_entry(
            &mut buf[BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE..data_start],
            &e2,
        )
        .unwrap();
        buf[off1_usize..off1_usize + p1.len()].copy_from_slice(p1);
        buf[off2_usize..off2_usize + p2.len()].copy_from_slice(p2);
        total
    }

    #[test]
    fn bundle_round_trip_encode_decode_and_find() {
        let mut buf = [0u8; 512];
        let total = build_two_entry_bundle(&mut buf);

        let view = BundleView::parse(&buf[..total]).expect("valid 2-entry bundle");
        assert_eq!(view.header().magic, BUNDLE_MAGIC);
        assert_eq!(view.header().version, BUNDLE_VERSION);
        assert_eq!(view.header().entry_count, 2);
        assert_eq!(view.header().total_size, total as u64);
        assert_eq!(view.header().bundle_blake3, [0xAB; 32]);
        assert_eq!(view.entries().len(), 2);
        assert_eq!(view.header_prefix_bytes().len(), 24);
        assert_eq!(view.body_bytes().len(), total - BUNDLE_HEADER_SIZE);

        let (e1, d1) = view.find("sentinel-core").expect("find elf");
        assert_eq!(e1.kind, BundleKind::ElfImage);
        assert_eq!(e1.entry_blake3, [0x11; 32]);
        assert_eq!(d1, b"\x7fELF-mock-sentinel-core");

        let (e2, d2) = view
            .find("sentinel-core.manifest")
            .expect("find manifest");
        assert_eq!(e2.kind, BundleKind::BootManifest);
        assert_eq!(e2.entry_blake3, [0x22; 32]);
        assert_eq!(d2, b"manifest-wire-bytes-1234");

        assert!(view.find("missing").is_none());
    }

    #[test]
    fn bundle_rejects_bad_magic_version_truncation_and_excess_count() {
        let mut buf = [0u8; 512];
        let total = build_two_entry_bundle(&mut buf);

        // Truncated header
        assert_eq!(
            BundleView::parse(&buf[..BUNDLE_HEADER_SIZE - 1]).unwrap_err(),
            BundleError::Truncated
        );

        // Truncated payload
        assert_eq!(
            BundleView::parse(&buf[..total - 1]).unwrap_err(),
            BundleError::Truncated
        );

        // Extra trailing bytes (size mismatch)
        assert_eq!(
            BundleView::parse(&buf[..=total]).unwrap_err(),
            BundleError::InvalidTotalSize
        );

        // Bad magic
        let mut bad = buf;
        bad[0] ^= 0xFF;
        assert_eq!(
            BundleView::parse(&bad[..total]).unwrap_err(),
            BundleError::BadMagic
        );

        // Unsupported version (legacy v1 MUST be rejected fail-closed)
        let mut bad_ver = buf;
        bad_ver[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            BundleView::parse(&bad_ver[..total]).unwrap_err(),
            BundleError::UnsupportedVersion(1)
        );
        bad_ver[8..12].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            BundleView::parse(&bad_ver[..total]).unwrap_err(),
            BundleError::UnsupportedVersion(3)
        );

        // Excess entry count (> MAX_BUNDLE_ENTRIES)
        let mut too_many = buf;
        let excess = u32::try_from(MAX_BUNDLE_ENTRIES).unwrap() + 1;
        too_many[12..16].copy_from_slice(&excess.to_le_bytes());
        assert_eq!(
            BundleView::parse(&too_many[..total]).unwrap_err(),
            BundleError::TooManyEntries(excess)
        );
    }

    #[test]
    fn bundle_rejects_overlapping_oob_overflow_duplicate_and_bad_names() {
        let mut buf = [0u8; 512];
        let total = build_two_entry_bundle(&mut buf);

        // Overlapping entries: move entry 2 offset back by 1 byte into entry 1
        let mut overlap = buf;
        let e2_off_pos = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE + 36;
        let orig_e2_off = u64::from_le_bytes(overlap[e2_off_pos..e2_off_pos + 8].try_into().unwrap());
        overlap[e2_off_pos..e2_off_pos + 8].copy_from_slice(&(orig_e2_off - 1).to_le_bytes());
        assert_eq!(
            BundleView::parse(&overlap[..total]).unwrap_err(),
            BundleError::OverlappingEntries
        );

        // Entry pointing into header/entry table
        let mut in_table = buf;
        let e1_off_pos = BUNDLE_HEADER_SIZE + 36;
        in_table[e1_off_pos..e1_off_pos + 8].copy_from_slice(&16u64.to_le_bytes());
        assert_eq!(
            BundleView::parse(&in_table[..total]).unwrap_err(),
            BundleError::EntryOutOfBounds
        );

        // Offset + len overflow
        let mut overflow = buf;
        let e1_len_pos = BUNDLE_HEADER_SIZE + 44;
        overflow[e1_len_pos..e1_len_pos + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            BundleView::parse(&overflow[..total]).unwrap_err(),
            BundleError::Overflow
        );

        // Duplicate entry name
        let mut dup = buf;
        let name1 = encode_name("sentinel-core").unwrap();
        dup[BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE..BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE + 32]
            .copy_from_slice(&name1);
        assert_eq!(
            BundleView::parse(&dup[..total]).unwrap_err(),
            BundleError::DuplicateEntryName
        );

        // Non-zero byte after NUL in name
        let mut dirty_name = buf;
        dirty_name[BUNDLE_HEADER_SIZE + 31] = b'X';
        assert_eq!(
            BundleView::parse(&dirty_name[..total]).unwrap_err(),
            BundleError::InvalidEntryName
        );

        // Invalid entry kind
        let mut bad_kind = buf;
        bad_kind[BUNDLE_HEADER_SIZE + 32..BUNDLE_HEADER_SIZE + 36]
            .copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(
            BundleView::parse(&bad_kind[..total]).unwrap_err(),
            BundleError::InvalidEntryKind(99)
        );

        // encode_name rejections
        assert_eq!(encode_name("").unwrap_err(), BundleError::InvalidEntryName);
        assert_eq!(
            encode_name("bad\0name").unwrap_err(),
            BundleError::InvalidEntryName
        );
        assert_eq!(
            encode_name("012345678901234567890123456789012").unwrap_err(),
            BundleError::InvalidEntryName
        );
    }

    #[test]
    fn bundle_round_trip_rune_unit_and_system_topology_kinds() {
        assert_eq!(BundleKind::from_u32(3), Some(BundleKind::RuneUnit));
        assert_eq!(BundleKind::from_u32(4), Some(BundleKind::SystemTopology));
        assert_eq!(BundleKind::from_u32(5), None);
        assert_eq!(BUNDLE_VERSION, 2);
        assert_eq!(MAX_BUNDLE_ENTRIES, 32);
        assert_eq!(BUNDLE_HASH_DOMAIN, "HALOS v0.6.0 boot bundle");

        let p_elf = b"\x7fELF-sentinel-core-v2";
        let p_man = b"manifest-wire-bytes-v2";
        let p_topo = b"HTOPOMAN-mock-topology";
        let p_unit = b"HRNEUNIT-mock-policy-unit";

        let entries_spec = [
            (SENTINEL_CORE_ELF_ENTRY_NAME, BundleKind::ElfImage, p_elf.as_slice()),
            (SENTINEL_CORE_MANIFEST_ENTRY_NAME, BundleKind::BootManifest, p_man.as_slice()),
            (SYSTEM_TOPOLOGY_ENTRY_NAME, BundleKind::SystemTopology, p_topo.as_slice()),
            ("default_policy.unit", BundleKind::RuneUnit, p_unit.as_slice()),
        ];

        let data_start = BUNDLE_HEADER_SIZE + entries_spec.len() * BUNDLE_ENTRY_SIZE;
        let mut off = data_start;
        let mut buf = [0u8; 1024];
        for (i, &(name, kind, data)) in entries_spec.iter().enumerate() {
            let entry = BundleEntry {
                name: encode_name(name).unwrap(),
                kind,
                offset: off as u64,
                len: data.len() as u64,
                entry_blake3: [u8::try_from(i).unwrap() + 1; 32],
            };
            write_entry(
                &mut buf[BUNDLE_HEADER_SIZE + i * BUNDLE_ENTRY_SIZE
                    ..BUNDLE_HEADER_SIZE + (i + 1) * BUNDLE_ENTRY_SIZE],
                &entry,
            )
            .unwrap();
            buf[off..off + data.len()].copy_from_slice(data);
            off += data.len();
        }
        let total = off;
        let hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: u32::try_from(entries_spec.len()).unwrap(),
            total_size: total as u64,
            bundle_blake3: [0xCD; 32],
        };
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();

        let view = BundleView::parse(&buf[..total]).expect("valid v2 bootable bundle");
        assert_eq!(view.validate_bootable_v2(), Ok(()));
        let (topo_entry, topo_data) = view.find_system_topology().expect("find system.topology");
        assert_eq!(topo_entry.kind, BundleKind::SystemTopology);
        assert_eq!(topo_data, p_topo);

        let (found, data) = view.find("default_policy.unit").expect("find RuneUnit");
        assert_eq!(found.kind, BundleKind::RuneUnit);
        assert_eq!(data, p_unit);

        // Duplicate SystemTopology entry must fail validate_bootable_v2().
        let mut dup_topo = buf;
        let unit_kind_off = BUNDLE_HEADER_SIZE + 3 * BUNDLE_ENTRY_SIZE + 32;
        dup_topo[unit_kind_off..unit_kind_off + 4]
            .copy_from_slice(&(BundleKind::SystemTopology as u32).to_le_bytes());
        let dup_view = BundleView::parse(&dup_topo[..total]).expect("structurally valid");
        assert_eq!(
            dup_view.validate_bootable_v2(),
            Err(BundleError::MissingOrDuplicateSystemTopology)
        );

        // Missing SystemTopology must fail validate_bootable_v2().
        let mut two_buf = [0u8; 512];
        let two_total = build_two_entry_bundle(&mut two_buf);
        let two_view = BundleView::parse(&two_buf[..two_total]).unwrap();
        assert_eq!(
            two_view.validate_bootable_v2(),
            Err(BundleError::MissingOrDuplicateSystemTopology)
        );
    }
}
