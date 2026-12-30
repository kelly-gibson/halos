#!/usr/bin/env python3
"""HALOS-P10 Ring-0 Static Acyclic Call-Graph & <= 16 KiB Stack-Bound Analyzer (S1..S4).

Implements docs/v0.6.0/CODING-STANDARDS-P10.md §3.2 and QA-034 §1:
  S1: Direct ELF64 binary `.stack_sizes` parsing keyed by canonical `.text*` address
      (0 dynamic-alloca sentinels `size >= 2^60`, 0 dynamic `sub %reg, %rsp`), complete
      partitioning of 100% of executable `SHF_EXECINSTR` `.text*` code ranges (both
      `STT_FUNC` and any remaining `STT_NOTYPE` labels, preserving duplicate-named
      `STB_LOCAL` functions; `asm_stub_count > 0` non-vacuity; 256 B conservative frame
      weight for permitted `global_asm!` stubs; fail closed on any uncovered executable
      instruction or unresolved call/cross-node jump target).
  S2: Whole-kernel directed call-graph acyclicity via iterative Tarjan SCC across the
      unified Rust + assembly node graph keyed by canonical address (0 direct/mutual
      cycles; stack-reset trampolines `_halos_enter_scheduler_loop` /
      `_halos_jump_to_scheduler_loop` modeled as fresh roots).
  S3: Indirect-call AND indirect tail-call (`jmp *` / `jmpq *`) confinement:
      - Only PIC relative switch jump-table branches (`movslq` with `,4)` + `add`/`addq`
        into `%reg` within the last 6 instructions) and `_pvh_start64_low` (`jmpq *%rax`)
        are classified as intra-function / boot jump-table transfers.
      - All other `callq *` and `jmpq *` (including all memory-indirect `jmpq *disp(%reg)`)
        are enforced under S3 (confined strictly to `core::fmt::*` or stack-reset
        trampolines).
      - Terminal UART sinks (`Com1Writer::write_str` / `write_char` and any other
        `halos*` `core::fmt::Write` sink) are mechanically proven to have 0 outgoing
        `core::fmt` indirect-dispatch edges.
  S4: Exact DAG cumulative worst-case stack depth <= 16,384 B (16 KiB) with:
      - `+8` B hardware `CALL` return-address accounting on every `call` edge, on
        indirect `callq *` callbacks, and on non-trap `call`-entered roots.
      - Stratified `K = 5` fixed-point iteration for nested `core::fmt` vtable dispatch
        (`PanicInfo::Display -> outer Debug -> inner Debug -> primitive -> Write::write_str`),
        accounting `+8` B on indirect `callq *` and `max(own, fmt_cb_k)` on indirect `jmpq *`.
      - Dedicated `IST1` (`#DF`) and `IST2` (`NMI` vec 2, `#MC` vec 18) stack bounds
        (`<= 16,384` B).
      - Mechanical scan of all literal `sti` instructions in `.text*`: asserts `0`
        reachable `sti` sites inside `handle_ring0_trap` (zero nested Ring-0 IRQ
        re-entrancy) and enforces `max_prefix_depth_to(sti_fn) + trap_dispatch +
        depth(handle_ring0_trap) <= 16,384` B across every Ring-0 root.
"""

from __future__ import annotations

import argparse
import bisect
import pathlib
import re
import struct
import subprocess
import sys
from collections import defaultdict, deque

STACK_BUDGET_BYTES = 16384
ASM_STUB_FRAME_BYTES = 256
TRAP_ENTRY_OVERHEAD_BYTES = 256
CALL_RET_BYTES = 8
FMT_STRATA_K = 5
DYNAMIC_ALLOCA_SENTINEL = 1 << 60

SHF_EXECINSTR = 0x4
SHT_SYMTAB = 2
STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2

# Explicitly permitted global_asm! stubs in .text* (no compiler-generated .stack_sizes).
PERMITTED_ASM_STUBS = {
    "_pvh_start32",
    "_pvh_start64_low",
    "_pvh_start64",
    "_uefi_start64",
    "_halos_syscall_entry",
    "_halos_idt_common",
    "_halos_trap_exit",
    "_halos_spurious_irq_entry",
    "_halos_enter_scheduler_loop",
    "_halos_jump_to_scheduler_loop",
    "_halos_return_to_ring3",
    "_halos_exit_scheduler_loop",
    "ap_trampoline_start",
    "ap_trampoline_end",
    "_halos_ap_trampoline",
    "_halos_ap_start",
    "_halos_uaccess_copy_asm",
}

PERMITTED_ASM_PREFIXES = (
    "_halos_isr_",
    "_halos_irq_stub_",
    "_halos_ap_trampoline",
    "ap_trampoline",
)

STACK_RESET_TRAMPOLINES = {
    "_halos_enter_scheduler_loop",
    "_halos_jump_to_scheduler_loop",
}

LINKER_BOUNDARY_MARKERS = {
    "_kernel_phys_start",
    "_text_start",
    "_text_end",
}

REQUIRED_ROOTS = (
    "pvh_rust_entry",
    "uefi_rust_entry",
    "ap_rust_entry",
    "halos_trap_entry",
    "scheduler_loop_entry",
    "rust_begin_unwind",
)

OPTIONAL_ROOTS: tuple[str, ...] = ()

CALL_ENTERED_ROOTS = {
    "pvh_rust_entry",
    "uefi_rust_entry",
    "ap_rust_entry",
    "scheduler_loop_entry",
    "rust_begin_unwind",
}

DIRECT_JUMP_MNEMS = {
    "jmp",
    "jmpq",
    "ja",
    "jae",
    "jb",
    "jbe",
    "jc",
    "jcxz",
    "jecxz",
    "jrcxz",
    "je",
    "jg",
    "jge",
    "jl",
    "jle",
    "jna",
    "jnae",
    "jnb",
    "jnbe",
    "jnc",
    "jne",
    "jng",
    "jnge",
    "jnl",
    "jnle",
    "jno",
    "jnp",
    "jns",
    "jnz",
    "jo",
    "jp",
    "jpe",
    "jpo",
    "js",
    "jz",
}

GAP_PADDING_MNEMS = {"nop", "nopl", "nopw", "nopq", "int3"}


def is_permitted_asm_stub(sym: str) -> bool:
    return sym in PERMITTED_ASM_STUBS or sym.startswith(PERMITTED_ASM_PREFIXES)


def resolve_llvm_tool(name: str) -> str:
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    vv = subprocess.check_output(["rustc", "-vV"], text=True)
    host = ""
    for line in vv.splitlines():
        if line.startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    if not host:
        raise RuntimeError("Could not determine rustc host triple")
    tool = pathlib.Path(sysroot) / "lib" / "rustlib" / host / "bin" / name
    if not tool.is_file():
        raise RuntimeError(f"Missing bundled LLVM tool: {tool}")
    return str(tool)


def read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")


def build_demangle_maps(
    elf: pathlib.Path, llvm_nm: str
) -> tuple[dict[tuple[int, str], str], dict[str, str]]:
    raw_out = subprocess.check_output(
        [llvm_nm, "--defined-only", "--numeric-sort", "--no-demangle", str(elf)],
        text=True,
    )
    dem_out = subprocess.check_output(
        [llvm_nm, "--defined-only", "--numeric-sort", "--demangle", str(elf)],
        text=True,
    )
    raw_lines = raw_out.splitlines()
    dem_lines = dem_out.splitlines()
    by_addr_name: dict[tuple[int, str], str] = {}
    by_name: dict[str, str] = {}
    if len(raw_lines) != len(dem_lines):
        return by_addr_name, by_name
    for rline, dline in zip(raw_lines, dem_lines):
        rparts = rline.split(None, 2)
        dparts = dline.split(None, 2)
        if len(rparts) == 3 and len(dparts) == 3:
            try:
                addr = int(rparts[0], 16)
            except ValueError:
                continue
            by_addr_name[(addr, rparts[2])] = dparts[2]
            by_name.setdefault(rparts[2], dparts[2])
    return by_addr_name, by_name


def parse_elf64_code_and_stack_sizes(
    elf: pathlib.Path,
) -> tuple[
    dict[int, tuple[int, int]],
    dict[int, str],
    dict[int, list[str]],
    list[tuple[int, int]],
    int,
    dict[int, int],
    list[tuple[int, int]],
    list[str],
]:
    """Parse ELF64 `.symtab`, executable `.text*` sections, and binary `.stack_sizes`.

    Returns:
      node_range: canonical addr -> (start, end)
      node_primary_name: canonical addr -> primary symbol name
      node_aliases: canonical addr -> list of all symbol names at addr
      data_ranges: sorted non-code STT_OBJECT intervals inside executable sections
      ss_entries: total parsed binary `.stack_sizes` records
      stack_sizes: canonical addr -> max frame size in bytes
      dynamic_ss_entries: list of (addr, size) records with size >= 2^60
      parse_errors: any structural ELF / `.stack_sizes` parse violations
    """
    data = elf.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise RuntimeError(f"{elf} is not a little-endian ELF64 binary")

    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64 or e_shstrndx >= e_shnum:
        raise RuntimeError(f"{elf} has missing or invalid ELF64 section header table")

    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        shdrs.append(struct.unpack_from("<IIQQQQIIQQ", data, off))

    shstr_sh = shdrs[e_shstrndx]
    shstr = data[shstr_sh[4] : shstr_sh[4] + shstr_sh[5]]

    exec_secs: dict[int, tuple[str, int, int, int]] = {}
    symtab_sh = None
    ss_sh = None
    parse_errors: list[str] = []

    for idx, sh in enumerate(shdrs):
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, sh_link, _, _, sh_entsize = sh
        sname = read_cstr(shstr, sh_name)
        if (sh_flags & SHF_EXECINSTR) != 0 and sh_size > 0:
            exec_secs[idx] = (sname, sh_addr, sh_off, sh_size)
        if sh_type == SHT_SYMTAB:
            symtab_sh = (sh_off, sh_size, sh_link, sh_entsize)
        if sname == ".stack_sizes":
            ss_sh = (sh_off, sh_size)
        elif sname in (".rela.stack_sizes", ".rel.stack_sizes") and sh_size > 0:
            parse_errors.append(
                f"S1: unrelocated {sname} section present (expected linked ET_EXEC kernel ELF)"
            )

    if symtab_sh is None:
        raise RuntimeError(f"{elf} has no .symtab section (must be unstripped)")
    if not exec_secs:
        raise RuntimeError(f"{elf} has no executable SHF_EXECINSTR sections")

    # 1. Parse binary `.stack_sizes` directly: repeated (uint64 fn_addr, ULEB128 size)
    ss_entries = 0
    stack_sizes: dict[int, int] = {}
    dynamic_ss_entries: list[tuple[int, int]] = []
    if ss_sh is None:
        parse_errors.append("S1: missing .stack_sizes section in kernel ELF")
    else:
        ss_off, ss_size = ss_sh
        ss_blob = data[ss_off : ss_off + ss_size]
        pos = 0
        while pos < len(ss_blob):
            if pos + 8 > len(ss_blob):
                parse_errors.append(
                    f"S1: truncated uint64 address in .stack_sizes at offset {pos}"
                )
                break
            fn_addr = struct.unpack_from("<Q", ss_blob, pos)[0]
            pos += 8
            size = 0
            shift = 0
            while True:
                if pos >= len(ss_blob):
                    parse_errors.append(
                        f"S1: truncated ULEB128 size in .stack_sizes for {fn_addr:#x}"
                    )
                    size = DYNAMIC_ALLOCA_SENTINEL
                    break
                byte = ss_blob[pos]
                pos += 1
                size |= (byte & 0x7F) << shift
                if (byte & 0x80) == 0:
                    break
                shift += 7
                if shift > 63:
                    parse_errors.append(
                        f"S1: malformed >64-bit ULEB128 in .stack_sizes for {fn_addr:#x}"
                    )
                    size = DYNAMIC_ALLOCA_SENTINEL
                    break
            ss_entries += 1
            if size >= DYNAMIC_ALLOCA_SENTINEL:
                dynamic_ss_entries.append((fn_addr, size))
            else:
                stack_sizes[fn_addr] = max(stack_sizes.get(fn_addr, 0), size)

    # 2. Parse `.symtab` symbols in all SHF_EXECINSTR sections
    st_off, st_size, st_link, st_entsize = symtab_sh
    if st_entsize < 24 or st_link >= e_shnum:
        raise RuntimeError(f"{elf} has malformed .symtab header")
    strtab_sh = shdrs[st_link]
    strtab = data[strtab_sh[4] : strtab_sh[4] + strtab_sh[5]]

    # Per-section symbol collection
    func_by_sec: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
    obj_by_sec: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
    notype_by_sec: dict[int, list[tuple[int, str]]] = defaultdict(list)

    num_syms = st_size // st_entsize
    for i in range(num_syms):
        off = st_off + i * st_entsize
        st_name, st_info, _st_other, st_shndx, st_value, st_size_sym = struct.unpack_from(
            "<IBBHQQ", data, off
        )
        if st_shndx not in exec_secs:
            continue
        name = read_cstr(strtab, st_name)
        if not name:
            continue
        st_type = st_info & 0xF
        if st_type == STT_FUNC and st_size_sym > 0:
            func_by_sec[st_shndx].append((st_value, st_value + st_size_sym, name))
        elif st_type == STT_OBJECT and st_size_sym > 0:
            obj_by_sec[st_shndx].append((st_value, st_value + st_size_sym, name))
        elif st_type == STT_NOTYPE:
            notype_by_sec[st_shndx].append((st_value, name))

    node_range: dict[int, tuple[int, int]] = {}
    node_aliases: dict[int, list[str]] = defaultdict(list)
    node_is_func: dict[int, bool] = {}
    data_ranges: list[tuple[int, int]] = []

    for sec_idx, (sec_name, sec_addr, _sec_off, sec_size) in sorted(exec_secs.items()):
        sec_end = sec_addr + sec_size
        covered_intervals: list[tuple[int, int]] = []

        # Register all STT_FUNC intervals (keyed by canonical start address)
        for lo, hi, name in sorted(func_by_sec[sec_idx], key=lambda x: (x[0], -(x[1] - x[0]), x[2])):
            if lo < sec_addr or hi > sec_end:
                parse_errors.append(
                    f"S1: STT_FUNC {name} [{lo:#x}, {hi:#x}) out of section {sec_name} [{sec_addr:#x}, {sec_end:#x})"
                )
                continue
            if lo in node_range:
                old_lo, old_hi = node_range[lo]
                node_range[lo] = (old_lo, max(old_hi, hi))
            else:
                node_range[lo] = (lo, hi)
                node_is_func[lo] = True
            if name not in node_aliases[lo]:
                node_aliases[lo].append(name)
            covered_intervals.append((lo, hi))

        # Register all STT_OBJECT data intervals inside executable sections (e.g. _pvh_gdt)
        for lo, hi, _name in sorted(obj_by_sec[sec_idx]):
            data_ranges.append((lo, hi))
            covered_intervals.append((lo, hi))

        # Collect boundary points for synthesizing any uncovered STT_NOTYPE code labels
        all_boundaries = sorted(
            {sec_end}
            | {lo for lo, _ in covered_intervals}
            | {hi for _, hi in covered_intervals}
            | {val for val, _ in notype_by_sec[sec_idx] if sec_addr <= val <= sec_end}
        )

        def is_covered(addr: int) -> bool:
            for c_lo, c_hi in covered_intervals:
                if c_lo <= addr < c_hi:
                    return True
            return False

        # Group STT_NOTYPE symbols by address
        notype_by_addr: dict[int, list[str]] = defaultdict(list)
        for val, name in notype_by_sec[sec_idx]:
            notype_by_addr[val].append(name)

        for val in sorted(notype_by_addr.keys()):
            names = notype_by_addr[val]
            if val == sec_end:
                continue
            if val in node_range:
                for n in names:
                    if n not in node_aliases[val]:
                        node_aliases[val].append(n)
                continue
            if is_covered(val):
                continue
            # Uncovered STT_NOTYPE label inside an executable section: synthesize a code node
            non_marker = [n for n in names if n not in LINKER_BOUNDARY_MARKERS]
            chosen_names = non_marker if non_marker else names
            idx_next = bisect.bisect_right(all_boundaries, val)
            hi = all_boundaries[idx_next] if idx_next < len(all_boundaries) else sec_end
            if hi <= val:
                continue
            node_range[val] = (val, hi)
            node_is_func[val] = False
            for n in chosen_names:
                if n not in node_aliases[val]:
                    node_aliases[val].append(n)
            covered_intervals.append((val, hi))

    def pick_primary_name(addr: int) -> str:
        aliases = node_aliases[addr]
        non_markers = [n for n in aliases if n not in LINKER_BOUNDARY_MARKERS]
        candidates = non_markers if non_markers else aliases
        for n in candidates:
            if is_permitted_asm_stub(n):
                return n
        return candidates[0]

    node_primary_name = {addr: pick_primary_name(addr) for addr in node_range}
    data_ranges.sort()
    return (
        node_range,
        node_primary_name,
        node_aliases,
        data_ranges,
        ss_entries,
        stack_sizes,
        dynamic_ss_entries,
        parse_errors,
    )


def parse_disassembly(
    elf: pathlib.Path,
    llvm_objdump: str,
    node_range: dict[int, tuple[int, int]],
    node_primary_name: dict[int, str],
    node_aliases: dict[int, list[str]],
    data_ranges: list[tuple[int, int]],
) -> tuple[
    dict[int, set[int]],
    dict[int, set[int]],
    dict[int, list[str]],
    dict[int, list[str]],
    list[tuple[int, str]],
    dict[int, list[int]],
    list[tuple[int, str]],
    list[tuple[int, str]],
    int,
    int,
]:
    """Disassemble all executable sections and build canonical address-keyed call graph.

    Returns:
      call_edges, tail_edges, indirect_calls, indirect_tail_calls,
      dynamic_allocs, sti_sites, unresolved_targets, uncovered_insns,
      jump_table_branches, boot_trampoline_jmps
    """
    out = subprocess.check_output(
        [llvm_objdump, "-d", "--no-show-raw-insn", str(elf)],
        text=True,
    )
    sorted_nodes = sorted(
        ((lo, hi, addr) for addr, (lo, hi) in node_range.items()),
        key=lambda r: (r[0], -(r[1] - r[0])),
    )
    starts = [r[0] for r in sorted_nodes]
    data_starts = [r[0] for r in data_ranges]

    def in_data_range(addr: int) -> bool:
        idx = bisect.bisect_right(data_starts, addr) - 1
        while idx >= 0:
            lo, hi = data_ranges[idx]
            if lo <= addr < hi:
                return True
            if addr - lo > 0x10000:
                break
            idx -= 1
        return False

    def resolve_addr(addr: int) -> int | None:
        idx = bisect.bisect_right(starts, addr) - 1
        while idx >= 0:
            lo, hi, node_addr = sorted_nodes[idx]
            if lo <= addr < hi:
                return node_addr
            if addr - lo > 0x200000:
                break
            idx -= 1
        return None

    def is_node_asm_stub(addr: int) -> bool:
        return any(is_permitted_asm_stub(a) for a in node_aliases.get(addr, ()))

    def is_node_stack_reset(addr: int) -> bool:
        return any(a in STACK_RESET_TRAMPOLINES for a in node_aliases.get(addr, ()))

    insn_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+([a-zA-Z0-9_.]+)(?:\s+(.*))?$")
    target_addr_re = re.compile(r"^(?:0x)?([0-9a-fA-F]+)\b")
    reg_ind_re = re.compile(r"^\*(%[a-z0-9]+)$")

    call_edges: dict[int, set[int]] = defaultdict(set)
    tail_edges: dict[int, set[int]] = defaultdict(set)
    indirect_calls: dict[int, list[str]] = defaultdict(list)
    indirect_tail_calls: dict[int, list[str]] = defaultdict(list)
    dynamic_allocs: list[tuple[int, str]] = []
    sti_sites: dict[int, list[int]] = defaultdict(list)
    unresolved_targets: list[tuple[int, str]] = []
    uncovered_insns: list[tuple[int, str]] = []
    jump_table_branches = 0
    boot_trampoline_jmps = 0

    prev_node: int | None = None
    recent: deque[str] = deque(maxlen=6)

    for line in out.splitlines():
        im = insn_re.match(line)
        if not im:
            continue
        insn_addr = int(im.group(1), 16)
        mnem = im.group(2).lower()
        ops = (im.group(3) or "").strip()

        if in_data_range(insn_addr):
            prev_node = None
            recent.clear()
            continue

        cur_node = resolve_addr(insn_addr)
        if cur_node is None:
            if mnem not in GAP_PADDING_MNEMS:
                uncovered_insns.append((insn_addr, f"{mnem} {ops}".strip()))
            prev_node = None
            recent.clear()
            continue

        if cur_node != prev_node:
            prev_node = cur_node
            recent.clear()

        # Check for dynamic stack allocation: `subq %reg, %rsp` or `sub %reg, %rsp` (non-immediate)
        if (
            mnem in ("sub", "subq")
            and re.search(r",\s*%rsp\b", ops)
            and not ops.startswith("$")
            and not is_node_asm_stub(cur_node)
        ):
            dynamic_allocs.append((cur_node, f"{mnem} {ops}"))

        if mnem == "sti":
            sti_sites[cur_node].append(insn_addr)

        if mnem in ("call", "callq"):
            if ops.startswith("*"):
                indirect_calls[cur_node].append(f"{mnem} {ops}")
            else:
                tm = target_addr_re.match(ops)
                if not tm:
                    unresolved_targets.append((cur_node, f"{insn_addr:#x}: {mnem} {ops}"))
                else:
                    t_addr = int(tm.group(1), 16)
                    target = resolve_addr(t_addr)
                    if target is None:
                        unresolved_targets.append((cur_node, f"{insn_addr:#x}: {mnem} {ops}"))
                    elif not is_node_stack_reset(cur_node) and not is_node_stack_reset(target):
                        call_edges[cur_node].add(target)
        elif mnem in ("jmp", "jmpq") and ops.startswith("*"):
            # MF-2: Audit EVERY indirect jmp * / jmpq *.
            # Only classify register-indirect jmp *%reg as a switch jump table when
            # preceded within the last 6 instructions of the same function by the PIC
            # relative jump-table sequence (`movslq` with `,4)` + `add`/`addq` into `%reg`),
            # or explicitly permitted boot trampoline `_pvh_start64_low` (`jmpq *%rax`).
            is_switch_jt = False
            mreg = reg_ind_re.match(ops)
            if mreg:
                reg = mreg.group(1)
                has_movslq = any("movslq" in r and ",4)" in r for r in recent)
                has_add = any(
                    re.search(rf"\baddq?\b.*,\s*{re.escape(reg)}\b", r) for r in recent
                )
                if has_movslq and has_add:
                    is_switch_jt = True

            if is_switch_jt:
                jump_table_branches += 1
            elif node_primary_name.get(cur_node) == "_pvh_start64_low" and ops == "*%rax":
                boot_trampoline_jmps += 1
            else:
                indirect_tail_calls[cur_node].append(f"{mnem} {ops}")
        elif mnem in DIRECT_JUMP_MNEMS and not ops.startswith("*"):
            tm = target_addr_re.match(ops)
            if not tm:
                unresolved_targets.append((cur_node, f"{insn_addr:#x}: {mnem} {ops}"))
            else:
                t_addr = int(tm.group(1), 16)
                cur_lo, cur_hi = node_range[cur_node]
                if not (cur_lo <= t_addr < cur_hi):
                    target = resolve_addr(t_addr)
                    if target is None:
                        unresolved_targets.append((cur_node, f"{insn_addr:#x}: {mnem} {ops}"))
                    elif target != cur_node:
                        if not is_node_stack_reset(cur_node) and not is_node_stack_reset(target):
                            tail_edges[cur_node].add(target)

        recent.append(f"{mnem} {ops}")

    return (
        call_edges,
        tail_edges,
        indirect_calls,
        indirect_tail_calls,
        dynamic_allocs,
        sti_sites,
        unresolved_targets,
        uncovered_insns,
        jump_table_branches,
        boot_trampoline_jmps,
    )


def find_cycles(
    nodes: set[int],
    call_edges: dict[int, set[int]],
    tail_edges: dict[int, set[int]],
) -> list[list[int]]:
    """Iterative Tarjan SCC over E_call U E_tail across canonical address nodes."""
    adj: dict[int, list[int]] = {}
    for u in nodes:
        nbrs = set()
        nbrs.update(call_edges.get(u, ()))
        nbrs.update(tail_edges.get(u, ()))
        adj[u] = sorted(nbrs & nodes)

    index = 0
    indices: dict[int, int] = {}
    lowlink: dict[int, int] = {}
    on_stack: set[int] = set()
    stack: list[int] = []
    cycles: list[list[int]] = []

    for start in sorted(nodes):
        if start in indices:
            continue
        work: list[tuple[int, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index
        index += 1
        stack.append(start)
        on_stack.add(start)

        while work:
            v, ni = work[-1]
            nbrs = adj[v]
            if ni < len(nbrs):
                work[-1] = (v, ni + 1)
                w = nbrs[ni]
                if w not in indices:
                    indices[w] = lowlink[w] = index
                    index += 1
                    stack.append(w)
                    on_stack.add(w)
                    work.append((w, 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                work.pop()
                if work:
                    parent = work[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    scc = []
                    while True:
                        w = stack.pop()
                        on_stack.remove(w)
                        scc.append(w)
                        if w == v:
                            break
                    if len(scc) > 1:
                        cycles.append(scc)
                    elif v in call_edges.get(v, ()) or v in tail_edges.get(v, ()):
                        cycles.append([v, v])
    return cycles


def reachable_nodes(
    start: int,
    all_nodes: set[int],
    call_edges: dict[int, set[int]],
    tail_edges: dict[int, set[int]],
) -> set[int]:
    visited: set[int] = {start}
    q: deque[int] = deque([start])
    while q:
        u = q.popleft()
        for v in call_edges.get(u, ()):
            if v in all_nodes and v not in visited:
                visited.add(v)
                q.append(v)
        for w in tail_edges.get(u, ()):
            if w in all_nodes and w not in visited:
                visited.add(w)
                q.append(w)
    return visited


def compute_max_prefix_depths(
    root: int,
    root_entry_overhead: int,
    all_nodes: set[int],
    frame_bytes: dict[int, int],
    call_edges: dict[int, set[int]],
    tail_edges: dict[int, set[int]],
) -> dict[int, int]:
    """Compute exact worst-case active stack depth inside every node reachable from `root`.

    Tracks `entry_sp[u]` (stack bytes already occupied upon entering `u`):
      - `entry_sp[root] = root_entry_overhead`
      - On `call` edge `u -> v`: `entry_sp[v] = max(entry_sp[v], entry_sp[u] + frame[u] + 8)`
      - On `tail` edge `u -> w`: `entry_sp[w] = max(entry_sp[w], entry_sp[u])` (reuses `u`'s frame)
    Active stack depth while executing inside `u` is `entry_sp[u] + frame[u]`.
    """
    reach = reachable_nodes(root, all_nodes, call_edges, tail_edges)
    indeg: dict[int, int] = {u: 0 for u in reach}
    for u in reach:
        for v in (call_edges.get(u, set()) | tail_edges.get(u, set())) & reach:
            indeg[v] += 1

    # Kahn topological order on the DAG induced by `reach`
    q: deque[int] = deque(sorted(u for u, d in indeg.items() if d == 0))
    order: list[int] = []
    while q:
        u = q.popleft()
        order.append(u)
        for v in sorted((call_edges.get(u, set()) | tail_edges.get(u, set())) & reach):
            indeg[v] -= 1
            if indeg[v] == 0:
                q.append(v)

    entry_sp: dict[int, int] = {root: root_entry_overhead}
    for u in order:
        if u not in entry_sp:
            continue
        sp_u = entry_sp[u]
        after_call = sp_u + frame_bytes.get(u, 0) + CALL_RET_BYTES
        for v in call_edges.get(u, ()):
            if v in reach and after_call > entry_sp.get(v, -1):
                entry_sp[v] = after_call
        for w in tail_edges.get(u, ()):
            if w in reach and sp_u > entry_sp.get(w, -1):
                entry_sp[w] = sp_u

    return {u: sp + frame_bytes.get(u, 0) for u, sp in entry_sp.items()}


def is_core_fmt_symbol(demangled: str) -> bool:
    if "halos" in demangled:
        return False
    return (
        demangled.startswith("core::fmt::")
        or " as core::fmt::" in demangled
        or ("::fmt::" in demangled and demangled.startswith("<core::"))
        or "<&mut core::fmt::Formatter" in demangled
    )


def is_fmt_callback_symbol(demangled: str) -> bool:
    return (
        " as core::fmt::Display>::fmt" in demangled
        or " as core::fmt::Debug>::fmt" in demangled
        or " as core::fmt::LowerHex>::fmt" in demangled
        or " as core::fmt::UpperHex>::fmt" in demangled
        or " as core::fmt::Octal>::fmt" in demangled
        or " as core::fmt::Binary>::fmt" in demangled
        or " as core::fmt::Pointer>::fmt" in demangled
        or " as core::fmt::Write>::write_str" in demangled
        or " as core::fmt::Write>::write_char" in demangled
        or " as core::fmt::Write>::write_fmt" in demangled
    )


def main() -> int:
    ap = argparse.ArgumentParser(
        description="HALOS-P10 Ring-0 static stack-bound & acyclicity verifier"
    )
    ap.add_argument(
        "elf",
        type=pathlib.Path,
        help="Path to unstripped release Ring-0 kernel ELF with .stack_sizes",
    )
    ap.add_argument("--budget", type=int, default=STACK_BUDGET_BYTES, help="Max stack bytes (default 16384)")
    ap.add_argument("--top", type=int, default=10, help="Number of deepest call chains to display")
    ap.add_argument(
        "--report-only",
        action="store_true",
        help="Print report without exiting non-zero on S4 budget violation",
    )
    args = ap.parse_args()

    if not args.elf.is_file():
        print(f"FAIL: kernel ELF not found: {args.elf}", file=sys.stderr)
        return 1

    llvm_objdump = resolve_llvm_tool("llvm-objdump")
    llvm_nm = resolve_llvm_tool("llvm-nm")

    (
        node_range,
        node_primary_name,
        node_aliases,
        data_ranges,
        ss_entries,
        stack_sizes,
        dynamic_ss_entries,
        parse_errors,
    ) = parse_elf64_code_and_stack_sizes(args.elf)

    dem_by_addr_name, dem_by_name = build_demangle_maps(args.elf, llvm_nm)
    all_nodes = set(node_range.keys())

    node_demangled: dict[int, str] = {}
    for addr in all_nodes:
        raw = node_primary_name[addr]
        node_demangled[addr] = dem_by_addr_name.get((addr, raw), dem_by_name.get(raw, raw))

    def fmt_node(addr: int) -> str:
        return f"{node_demangled.get(addr, hex(addr))}@{addr:#x}"

    (
        call_edges,
        tail_edges,
        indirect_calls,
        indirect_tail_calls,
        dynamic_allocs,
        sti_sites,
        unresolved_targets,
        uncovered_insns,
        jump_table_branches,
        boot_trampoline_jmps,
    ) = parse_disassembly(
        args.elf,
        llvm_objdump,
        node_range,
        node_primary_name,
        node_aliases,
        data_ranges,
    )

    errors: list[str] = list(parse_errors)

    # --- S1: Completeness, Direct Binary `.stack_sizes`, Non-Vacuous Asm Audit, & Zero Dynamic Alloca ---
    if ss_entries < 100:
        errors.append(f"S1: .stack_sizes has only {ss_entries} entries (expected >= 100)")
    if dynamic_ss_entries:
        errors.append(
            f"S1: {len(dynamic_ss_entries)} dynamic-alloca sentinel(s) (size >= 2^60) in .stack_sizes: "
            + ", ".join(f"{fmt_node(a)} ({sz:#x})" for a, sz in dynamic_ss_entries[:10])
        )
    if uncovered_insns:
        errors.append(
            f"S1: {len(uncovered_insns)} executable instruction(s) outside audited .text* nodes: "
            + ", ".join(f"{addr:#x}: {ins}" for addr, ins in uncovered_insns[:10])
        )
    if unresolved_targets:
        errors.append(
            f"S1/S2: {len(unresolved_targets)} unresolved direct call or cross-node jmp target(s): "
            + ", ".join(f"{fmt_node(fn)} -> {ins}" for fn, ins in unresolved_targets[:10])
        )

    frame_bytes: dict[int, int] = {}
    missing_ss: list[int] = []
    asm_stub_count = 0
    rust_func_count = 0
    for addr in sorted(all_nodes):
        if addr in stack_sizes:
            frame_bytes[addr] = stack_sizes[addr]
            rust_func_count += 1
        elif any(is_permitted_asm_stub(a) for a in node_aliases[addr]):
            frame_bytes[addr] = ASM_STUB_FRAME_BYTES
            asm_stub_count += 1
        else:
            missing_ss.append(addr)
            frame_bytes[addr] = 0

    if asm_stub_count == 0:
        errors.append("S1: asm_stub_count == 0 (vacuous assembly audit; expected global_asm! stubs in .text*)")
    if missing_ss:
        errors.append(
            f"S1: {len(missing_ss)} non-assembly .text* code node(s) missing .stack_sizes: "
            + ", ".join(fmt_node(a) for a in missing_ss[:10])
        )
    if dynamic_allocs:
        errors.append(
            f"S1: {len(dynamic_allocs)} dynamic stack allocation instruction(s): "
            + ", ".join(f"{fmt_node(fn)} ({ins})" for fn, ins in dynamic_allocs[:10])
        )

    # --- S2: Whole-Kernel Call-Graph Acyclicity (Unified Rust + Asm Nodes) ---
    cycles = find_cycles(all_nodes, call_edges, tail_edges)
    if cycles:
        for cyc in cycles[:5]:
            pretty = " -> ".join(fmt_node(a) for a in cyc)
            errors.append(f"S2: call-graph cycle detected: {pretty}")

    # --- S3: Indirect-Call AND Indirect-Tail-Call Confinement ---
    fmt_indirect_call_nodes: set[int] = set()
    fmt_indirect_tail_nodes: set[int] = set()
    forbidden_indirect: list[tuple[str, str]] = []

    for addr, insns in sorted(indirect_calls.items()):
        if any(a in STACK_RESET_TRAMPOLINES for a in node_aliases[addr]):
            continue
        dm = node_demangled[addr]
        if is_core_fmt_symbol(dm):
            fmt_indirect_call_nodes.add(addr)
            continue
        forbidden_indirect.append((fmt_node(addr), insns[0]))

    for addr, insns in sorted(indirect_tail_calls.items()):
        if any(a in STACK_RESET_TRAMPOLINES for a in node_aliases[addr]):
            continue
        dm = node_demangled[addr]
        if is_core_fmt_symbol(dm):
            fmt_indirect_tail_nodes.add(addr)
            continue
        forbidden_indirect.append((fmt_node(addr), insns[0]))

    if forbidden_indirect:
        for dm, ins in forbidden_indirect[:10]:
            errors.append(f"S3: forbidden indirect call/tail-call in Ring-0 function {dm}: {ins}")

    # --- MF-1(3): Terminal UART `core::fmt::Write` sink zero-indirect-dispatch proof ---
    all_fmt_indirect = fmt_indirect_call_nodes | fmt_indirect_tail_nodes
    halos_write_sinks = [
        addr
        for addr in sorted(all_nodes)
        if "halos" in node_demangled[addr]
        and (
            " as core::fmt::Write>::write_str" in node_demangled[addr]
            or " as core::fmt::Write>::write_char" in node_demangled[addr]
        )
    ]
    if not halos_write_sinks:
        errors.append("S3: no halos* core::fmt::Write::{write_str,write_char} terminal UART sink found in .text*")
    for sink in halos_write_sinks:
        reach = reachable_nodes(sink, all_nodes, call_edges, tail_edges)
        bad = reach & all_fmt_indirect
        if bad:
            errors.append(
                f"S3: terminal UART sink {fmt_node(sink)} reaches {len(bad)} core::fmt indirect-dispatch node(s): "
                + ", ".join(fmt_node(x) for x in sorted(bad)[:5])
            )
    # Also verify no other halos* `core::fmt::Write` impl (besides `write_fmt` entry wrapper) performs indirect calls
    for addr in sorted(all_nodes):
        dm = node_demangled[addr]
        if "halos" in dm and " as core::fmt::Write>::" in dm:
            if addr in indirect_calls or addr in indirect_tail_calls:
                errors.append(f"S3: halos* core::fmt::Write impl {fmt_node(addr)} contains direct indirect dispatch")

    if cycles:
        print("FAIL: Ring-0 stack proof aborted due to call-graph cycles:", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1

    # --- Stratified K-level core::fmt Fixed-Point Depth Computation (+8 B CALL return address) ---
    def compute_depths(fmt_cb_bound: int) -> tuple[dict[int, int], dict[int, list[int | str]]]:
        memo_d: dict[int, int] = {}
        memo_p: dict[int, list[int | str]] = {}

        for root in sorted(all_nodes):
            if root in memo_d:
                continue
            stack_dfs: list[tuple[int, bool]] = [(root, False)]
            while stack_dfs:
                u, expanded = stack_dfs.pop()
                if u in memo_d:
                    continue
                if not expanded:
                    stack_dfs.append((u, True))
                    for v in call_edges.get(u, ()):
                        if v in all_nodes and v not in memo_d:
                            stack_dfs.append((v, False))
                    for w in tail_edges.get(u, ()):
                        if w in all_nodes and w not in memo_d:
                            stack_dfs.append((w, False))
                else:
                    own = frame_bytes.get(u, 0)
                    best_d = own
                    best_p: list[int | str] = [u]
                    for v in call_edges.get(u, ()):
                        if v not in all_nodes:
                            continue
                        cand = own + CALL_RET_BYTES + memo_d[v]
                        if cand > best_d:
                            best_d = cand
                            best_p = [u] + memo_p[v]
                    for w in tail_edges.get(u, ()):
                        if w not in all_nodes:
                            continue
                        # Direct tail call reuses caller's stack frame: max(own, depth(w))
                        if memo_d[w] > best_d:
                            best_d = memo_d[w]
                            best_p = [u, "=>"] + memo_p[w]
                    if fmt_cb_bound > 0:
                        if u in fmt_indirect_call_nodes:
                            cand = own + CALL_RET_BYTES + fmt_cb_bound
                            if cand > best_d:
                                best_d = cand
                                best_p = [u, f"(*fmt_call +{CALL_RET_BYTES}+{fmt_cb_bound})"]
                        if u in fmt_indirect_tail_nodes:
                            # Indirect tail-call (`jmpq *`) reuses caller's stack slot (no +8)
                            if fmt_cb_bound > best_d:
                                best_d = fmt_cb_bound
                                best_p = [u, f"(=> *fmt_tail {fmt_cb_bound})"]
                    memo_d[u] = best_d
                    memo_p[u] = best_p
        return memo_d, memo_p

    fmt_callbacks = [a for a in all_nodes if is_fmt_callback_symbol(node_demangled[a])]
    depths, paths = compute_depths(0)
    strata_bounds: list[int] = []
    converged_at: int | None = None
    for stratum in range(1, FMT_STRATA_K + 1):
        fmt_cb_k = max((depths[s] for s in fmt_callbacks), default=0)
        strata_bounds.append(fmt_cb_k)
        new_depths, new_paths = compute_depths(fmt_cb_k)
        if new_depths == depths and converged_at is None:
            converged_at = stratum
        depths, paths = new_depths, new_paths
    fmt_cb_final = strata_bounds[-1] if strata_bounds else 0

    # --- S4: Verify Entry Roots, IST1/IST2, & Same-Stack CPL=0 `sti` Interrupt Composition ---
    indeg: dict[int, int] = defaultdict(int)
    for u in all_nodes:
        for v in call_edges.get(u, ()):
            if v in all_nodes:
                indeg[v] += 1
        for w in tail_edges.get(u, ()):
            if w in all_nodes:
                indeg[w] += 1

    llvm_suffix_re = re.compile(r"\s+\(\.llvm\.[0-9]+\)$")

    def clean_demangled(addr: int) -> str:
        return llvm_suffix_re.sub("", node_demangled[addr])

    def find_root_node(short_name: str) -> int | None:
        exact = [a for a in all_nodes if short_name in node_aliases[a]]
        if exact:
            return max(exact, key=lambda a: depths[a])
        matches = [
            a
            for a in all_nodes
            if clean_demangled(a) == short_name or clean_demangled(a).endswith(f"::{short_name}")
        ]
        if not matches:
            return None
        return max(matches, key=lambda a: depths[a])

    root_report: list[tuple[str, int, int, int, list[int | str]]] = []
    root_addrs: dict[str, int] = {}
    for rname in REQUIRED_ROOTS:
        addr = find_root_node(rname)
        if addr is None:
            errors.append(f"S4: required Ring-0 entry root '{rname}' not found in .text*")
            continue
        root_addrs[rname] = addr
        overhead = TRAP_ENTRY_OVERHEAD_BYTES if rname == "halos_trap_entry" else CALL_RET_BYTES
        total = depths[addr] + overhead
        root_report.append((rname, addr, overhead, total, paths[addr]))
        if total > args.budget:
            errors.append(f"S4: Ring-0 root '{rname}' exceeds {args.budget} B budget: {total} B")

    for rname in OPTIONAL_ROOTS:
        addr = find_root_node(rname)
        if addr is not None:
            root_addrs[rname] = addr
            overhead = CALL_RET_BYTES
            total = depths[addr] + overhead
            root_report.append((rname, addr, overhead, total, paths[addr]))
            if total > args.budget:
                errors.append(f"S4: Ring-0 root '{rname}' exceeds {args.budget} B budget: {total} B")

    # Verify factored Ring-3 / Ring-0 trap handlers, IST1 (#DF) / IST2 (NMI, #MC), & `sti` composition
    ring3_trap_addr = find_root_node("handle_ring3_trap")
    ring0_trap_addr = find_root_node("handle_ring0_trap")
    trap_entry_addr = root_addrs.get("halos_trap_entry")

    if ring3_trap_addr is None:
        errors.append("S4: required Ring-3 trap handler 'handle_ring3_trap' not found in .text*")
    if ring0_trap_addr is None:
        errors.append("S4: required Ring-0 trap handler 'handle_ring0_trap' not found in .text*")

    sti_nodes = set(sti_sites.keys())
    if not sti_nodes:
        errors.append("S4: 0 literal `sti` instructions found in .text* (vacuous Ring-0 IRQ audit)")

    ring0_trap_dispatch = TRAP_ENTRY_OVERHEAD_BYTES
    ist_ring0_total = 0
    ring0_sti_violations: list[int] = []
    worst_sti_comp: tuple[int, str, int, int] | None = None
    sti_comp_rows: list[tuple[str, int, int, int]] = []

    if ring0_trap_addr is not None and trap_entry_addr is not None:
        entry_call_extra = CALL_RET_BYTES if ring0_trap_addr in call_edges.get(trap_entry_addr, ()) else 0
        ring0_trap_dispatch = TRAP_ENTRY_OVERHEAD_BYTES + frame_bytes[trap_entry_addr] + entry_call_extra
        ist_ring0_total = ring0_trap_dispatch + depths[ring0_trap_addr]
        if ist_ring0_total > args.budget:
            errors.append(
                f"S4: IST1(#DF)/IST2(NMI,#MC) Ring-0 trap stack exceeds {args.budget} B: {ist_ring0_total} B"
            )

        # Assert 0 reachable `sti` sites from `handle_ring0_trap` (zero nested Ring-0 IRQ re-entrancy)
        ring0_reach = reachable_nodes(ring0_trap_addr, all_nodes, call_edges, tail_edges)
        ring0_sti_violations = sorted(ring0_reach & sti_nodes)
        if ring0_sti_violations:
            errors.append(
                f"S4: handle_ring0_trap reaches {len(ring0_sti_violations)} literal `sti` site(s) "
                "(forbidden nested Ring-0 IRQ re-entrancy): "
                + ", ".join(fmt_node(a) for a in ring0_sti_violations[:5])
            )

        # Compute worst-case prefix stack depth from every root to every reachable `sti`-containing function
        comp_roots_to_check = [
            r
            for r in ("pvh_rust_entry", "uefi_rust_entry", "ap_rust_entry", "scheduler_loop_entry", "halos_trap_entry")
            if r in root_addrs
        ]
        for rname in comp_roots_to_check:
            r_addr = root_addrs[rname]
            r_overhead = TRAP_ENTRY_OVERHEAD_BYTES if rname == "halos_trap_entry" else CALL_RET_BYTES
            prefix_depths = compute_max_prefix_depths(
                r_addr, r_overhead, all_nodes, frame_bytes, call_edges, tail_edges
            )
            for s_addr in sorted(sti_nodes):
                if s_addr in prefix_depths:
                    pref = prefix_depths[s_addr]
                    composed = pref + ring0_trap_dispatch + depths[ring0_trap_addr]
                    sti_comp_rows.append((rname, s_addr, pref, composed))
                    if worst_sti_comp is None or composed > worst_sti_comp[0]:
                        worst_sti_comp = (composed, rname, s_addr, pref)
                    if composed > args.budget:
                        errors.append(
                            f"S4: same-stack CPL=0 IRQ at `sti` in {fmt_node(s_addr)} from {rname} "
                            f"exceeds {args.budget} B: {pref} + {ring0_trap_dispatch} + {depths[ring0_trap_addr]} = {composed} B"
                        )

    max_global_addr = max(all_nodes, key=lambda a: depths[a])
    max_global_bytes = depths[max_global_addr]
    worst_root_bytes = max((t for _, _, _, t, _ in root_report), default=0)
    worst_sti_bytes = worst_sti_comp[0] if worst_sti_comp is not None else 0
    effective_worst = max(max_global_bytes, worst_root_bytes, ist_ring0_total, worst_sti_bytes)

    if max_global_bytes > args.budget:
        errors.append(
            f"S4: global .text* worst-case stack exceeds {args.budget} B budget: "
            f"{fmt_node(max_global_addr)} = {max_global_bytes} B"
        )

    conv_note = f"converged@k={converged_at}" if converged_at is not None else f"K={FMT_STRATA_K} strata"
    strata_str = " -> ".join(str(x) for x in strata_bounds)
    print(
        f"=== HALOS-P10 Ring-0 Stack-Bound Proof ({args.elf.name}) ===\n"
        f"  Audited .text* nodes   : {len(all_nodes)} ({rust_func_count} Rust w/ .stack_sizes, "
        f"{asm_stub_count} audited asm stubs, {ss_entries} binary .stack_sizes records)\n"
        f"  Call-graph cycles (S2) : {len(cycles)}\n"
        f"  Forbidden indirect (S3): {len(forbidden_indirect)} "
        f"(verified switch jump-tables={jump_table_branches}, boot_jmp={boot_trampoline_jmps}; "
        f"core::fmt::* call={len(fmt_indirect_call_nodes)}, tail={len(fmt_indirect_tail_nodes)})\n"
        f"  core::fmt strata ({conv_note}): [{strata_str}] B (final={fmt_cb_final} B; "
        f"UART sinks={len(halos_write_sinks)} w/ 0 indirect edges)\n"
        f"  IST1(#DF)/IST2(NMI,#MC): {ist_ring0_total} / {args.budget} B "
        f"(dispatch={ring0_trap_dispatch} B + handle_ring0_trap={depths[ring0_trap_addr] if ring0_trap_addr else 0} B; "
        f"ring0_sti={len(ring0_sti_violations)})\n"
        f"  Worst CPL=0 sti + IRQ  : {worst_sti_bytes} / {args.budget} B "
        f"(literal `sti` functions={len(sti_nodes)})\n"
        f"  Worst-case stack (S4)  : {effective_worst} / {args.budget} B (+{CALL_RET_BYTES} B/call RIP)"
    )

    print("\n  Ring-0 Entry Roots:")
    for rname, addr, overhead, total, chain in root_report:
        status = "OK" if total <= args.budget else "EXCEEDS"
        overhead_note = (
            f" (incl. +{overhead} B TrapFrame)"
            if rname == "halos_trap_entry"
            else f" (incl. +{overhead} B CALL RIP)"
        )
        print(f"    [{status:7s}] {rname:<24s} = {total:6d} B{overhead_note}")
        if total > args.budget or args.report_only:
            for item in chain:
                if isinstance(item, str):
                    print(f"              {item}")
                    continue
                own = frame_bytes.get(item, 0)
                print(f"              {own:6d} B  {fmt_node(item)}")

    if sti_comp_rows:
        print("\n  Same-Stack CPL=0 `sti` + `handle_ring0_trap` Composition:")
        for rname, s_addr, pref, composed in sorted(sti_comp_rows, key=lambda x: x[3], reverse=True):
            status = "OK" if composed <= args.budget else "EXCEEDS"
            print(
                f"    [{status:7s}] {rname:<22s} -> {node_demangled[s_addr]} "
                f"= {pref} + {ring0_trap_dispatch} + {depths[ring0_trap_addr]} = {composed:6d} B"
            )

    print(f"\n  Top-{args.top} Deepest Single Functions (own frame bytes):")
    for addr in sorted(all_nodes, key=lambda a: frame_bytes.get(a, 0), reverse=True)[: args.top]:
        print(f"    {frame_bytes[addr]:6d} B  {fmt_node(addr)}")

    comp_roots = [a for a in all_nodes if indeg[a] == 0]
    print(f"\n  Top-{min(args.top, 5)} Deepest Call Chains across .text*:")
    for addr in sorted(comp_roots or list(all_nodes), key=lambda a: depths[a], reverse=True)[
        : min(args.top, 5)
    ]:
        parts: list[str] = []
        for x in paths[addr]:
            if x == "=>":
                parts.append("=>")
            elif isinstance(x, str):
                parts.append(x)
            else:
                parts.append(f"{node_demangled.get(x, hex(x)).split('::')[-1]}({frame_bytes.get(x, 0)})")
        chain_pretty = ""
        for part in parts:
            if not chain_pretty:
                chain_pretty = part
            elif part == "=>":
                chain_pretty += " => "
            elif chain_pretty.endswith(" => "):
                chain_pretty += part
            else:
                chain_pretty += " -> " + part
        print(f"    {depths[addr]:6d} B  {chain_pretty}")

    if errors:
        print("\nFAILURES:", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 0 if args.report_only else 1

    print(
        f"\n  [OK] S1..S4 PROVEN: 0 cycles, 0 forbidden indirect calls/tails, "
        f"100% binary .stack_sizes + {asm_stub_count} audited asm stubs, "
        f"IST1/IST2={ist_ring0_total} B, worst CPL=0 sti+IRQ={worst_sti_bytes} B, "
        f"max Ring-0 stack = {effective_worst} B <= {args.budget} B (16 KiB)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
