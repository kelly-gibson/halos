#!/usr/bin/env python3
"""Extract & stage top completed HALOS candidate crates from S2.2-beta, S2.2-alpha, and Kimi K3.1 Pro
into `/mnt/9904TB/dev/halos-dev/candidates/` with full unit + hidden adversarial tests and PROVENANCE.md.
"""
from __future__ import annotations

import ast
import json
import re
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

LOOM_ROOT = Path("/home/kellz/.t3/projects/ripple-65b-inference-opt/laguna-s21-loom")
DEV_ROOT = Path("/mnt/9904TB/dev/halos-dev")
CAND_ROOT = DEV_ROOT / "candidates"


def _load_task_catalog() -> Dict[str, Dict[str, Any]]:
    tasks: Dict[str, Dict[str, Any]] = {}
    sources: List[Path] = [
        LOOM_ROOT / "eval/tasks_halos_nostd.jsonl",
        LOOM_ROOT / "eval/tasks_all_59.jsonl",
        *sorted((LOOM_ROOT / "eval/task_factory_batches").glob("*.jsonl")),
    ]
    # Also load author batches from task-factory repo for adversarial_test definitions
    tf_batches = Path("/home/kellz/.t3/projects/ripple-65b-inference-opt/th3-campaigns/laguna-task-factory/work/port/batches")
    if tf_batches.is_dir():
        sources.extend(sorted(tf_batches.glob("*.author.jsonl")))
    for p in sources:
        if not p.is_file():
            continue
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                t = json.loads(ln)
            except Exception:
                continue
            tid = str(t.get("task_id") or "")
            if not tid:
                continue
            # Prefer author version with adversarial_test if present
            if tid not in tasks or ("adversarial_test" in t and "adversarial_test" not in tasks[tid]):
                tasks[tid] = t
    return tasks


def _norm_rel(path: str) -> str:
    p = str(path).strip()
    if p.startswith("/work/"):
        p = p[len("/work/") :]
    return p.lstrip("./")


def _apply_python_repl_file_ops(files: Dict[str, str], code: str) -> None:
    """Safely replay `Path(...).write_text(...)` and `await edit(path=..., old_str=..., new_str=...)` from REPL cells."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return
    env_strs: Dict[str, str] = {}

    def _eval_str(node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id in env_strs:
            return env_strs[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            a, b = _eval_str(node.left), _eval_str(node.right)
            if a is not None and b is not None:
                return a + b
        return None

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            val = _eval_str(stmt.value)
            if val is not None:
                env_strs[stmt.targets[0].id] = val
        for node in ast.walk(stmt):
            if not isinstance(node, ast.Call):
                continue
            # Pattern 1: Path('src/foo.rs').write_text(...)
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "write_text"
                and isinstance(node.func.value, ast.Call)
                and isinstance(node.func.value.func, ast.Name)
                and node.func.value.func.id == "Path"
                and node.func.value.args
                and node.args
            ):
                p = _eval_str(node.func.value.args[0])
                txt = _eval_str(node.args[0])
                if p and txt is not None:
                    files[_norm_rel(p)] = txt
            # Pattern 2: edit(path=..., old_str=..., new_str=...) or edit.run(...)
            is_edit = (
                (isinstance(node.func, ast.Name) and node.func.id == "edit")
                or (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "run"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "edit"
                )
            )
            if is_edit:
                kw = {k.arg: _eval_str(k.value) for k in node.keywords if k.arg}
                p = kw.get("path") or (_eval_str(node.args[0]) if len(node.args) > 0 else None)
                old_s = kw.get("old_str") or (_eval_str(node.args[1]) if len(node.args) > 1 else None)
                new_s = kw.get("new_str") or (_eval_str(node.args[2]) if len(node.args) > 2 else None)
                if p and old_s is not None and new_s is not None:
                    rel = _norm_rel(p)
                    if rel in files and old_s in files[rel]:
                        files[rel] = files[rel].replace(old_s, new_s, 1)


def _apply_tool_calls(files: Dict[str, str], messages: List[Dict[str, Any]]) -> None:
    for m in messages:
        for tc in m.get("tool_calls") or []:
            if isinstance(tc, dict) and "function" in tc:
                fn = tc["function"] or {}
                nm = str(fn.get("name") or "")
                raw_args = fn.get("arguments") or {}
                if isinstance(raw_args, str):
                    try:
                        args = json.loads(raw_args)
                    except Exception:
                        args = {}
                else:
                    args = raw_args
            else:
                nm = str(tc.get("name") or "")
                args = tc.get("arguments") or {}
            if not isinstance(args, dict):
                continue
            if nm in ("write_file", "write"):
                p = _norm_rel(str(args.get("path") or ""))
                txt = args.get("contents") if "contents" in args else args.get("content")
                if p and isinstance(txt, str):
                    files[p] = txt
            elif nm in ("edit_file", "edit"):
                p = _norm_rel(str(args.get("path") or ""))
                old_s = args.get("old_string") if "old_string" in args else args.get("old_text")
                new_s = args.get("new_string") if "new_string" in args else args.get("new_text")
                replace_all = bool(args.get("replace_all", False))
                if p and p in files and isinstance(old_s, str) and isinstance(new_s, str) and old_s:
                    files[p] = files[p].replace(old_s, new_s) if replace_all else files[p].replace(old_s, new_s, 1)
            elif nm == "remove":
                p = _norm_rel(str(args.get("path") or ""))
                files.pop(p, None)
            elif nm in ("python_repl", "python", "ipython"):
                code = str(args.get("code") or "")
                if code:
                    _apply_python_repl_file_ops(files, code)


def _write_candidate(
    dest_name: str,
    task: Dict[str, Any],
    files: Dict[str, str],
    meta: Dict[str, Any],
) -> None:
    dest = CAND_ROOT / dest_name
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for rel, content in files.items():
        if rel.startswith(".") or rel.startswith("/") or ".." in Path(rel).parts:
            continue
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    # Add hidden adversarial test if available in author catalog or standalone adv dir
    adv = task.get("adversarial_test")
    if not isinstance(adv, dict):
        adv_p = LOOM_ROOT / "eval/task_factory_adversarial" / f"{task['task_id']}.json"
        if adv_p.is_file():
            adv = json.loads(adv_p.read_text(encoding="utf-8"))
    adv_files_written: List[str] = []
    if isinstance(adv, dict) and isinstance(adv.get("files"), dict):
        for rel, content in adv["files"].items():
            p = dest / _norm_rel(rel)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(str(content), encoding="utf-8")
            adv_files_written.append(_norm_rel(rel))

    prov = [
        f"# Candidate: `{dest_name}`",
        "",
        f"- **Source Model / Author:** {meta['source']}",
        f"- **Task ID:** `{task['task_id']}`",
        f"- **Harness:** `{meta.get('harness', 'unknown')}`",
        f"- **Original Verifier:** `{task.get('verifier_cmd', 'cargo test')}`",
        f"- **Adversarial Tests Staged:** `{adv_files_written}`",
        f"- **HALOS v0.5.0 Fit Notes:** {meta['notes']}",
        "",
    ]
    (dest / "PROVENANCE.md").write_text("\n".join(prov), encoding="utf-8")
    print(f"STAGED {dest_name}: {len(files)} crate files + {len(adv_files_written)} adv test(s)")


def main() -> None:
    CAND_ROOT.mkdir(parents=True, exist_ok=True)
    catalog = _load_task_catalog()

    def _load_jsonl_map(p: Path) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        if not p.is_file():
            return out
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.strip():
                r = json.loads(ln)
                if r.get("task_id"):
                    out[r["task_id"]] = r
        return out

    s22_beta = _load_jsonl_map(LOOM_ROOT / "eval/traces/overnight_task_factory_repl.jsonl")
    s22_alpha_h24 = _load_jsonl_map(LOOM_ROOT / "eval/traces/s22_alpha_v3_hard24.jsonl")
    kimi_live = _load_jsonl_map(LOOM_ROOT / "eval/dagger_overnight_task_factory_repl/dagger_verified_atif.jsonl")
    kimi_s22a = _load_jsonl_map(LOOM_ROOT / "eval/archive_s22_alpha_20261204/dagger_overnight_task_factory_repl/dagger_verified_atif.jsonl")
    kimi_s21 = _load_jsonl_map(LOOM_ROOT / "eval/archive_s21_baseline_20261204/dagger_overnight_task_factory_repl/dagger_verified_atif.jsonl")

    specs = [
        (
            "s22_beta_region_vfs",
            "tf_028_halos_cap_vfs_extents",
            "student",
            s22_beta,
            "Laguna-S-2.2-beta (calcinator)",
            "Pure #![no_std] zero-alloc user-space capability VFS (MountRights attenuation, O(1) epoch revocation, FNV-1a extent dedup, CoW snapshots, bulk region expiry). Refactor target: align Epoch/ProcessId newtypes to halos-rt::abi & fix 1 collapsible-if clippy lint.",
        ),
        (
            "s22_alpha_berth_elf64",
            "halos_07_berth_elf64_parser",
            "student",
            s22_alpha_h24,
            "Laguna-S-2.2-alpha (hard24)",
            "Pure #![no_std] #![forbid(unsafe_code)] Berth ELF64 -> Manifest parser with structural W^X SegmentPerms and overflow-checked phdr parsing. Refactor target: align SegmentPerms to halos-rt::Protection and extend to v0.5.0 three-arm ProgramAbi manifest.",
        ),
        (
            "s22_alpha_process_arena",
            "halos_02_lockfree_process_arena",
            "student",
            s22_alpha_h24,
            "Laguna-S-2.2-alpha (hard24)",
            "Pure #![no_std] lock-free provenance-preserving ProcessArena with CAS checkpoint/try_rewind. Refactor target: fix stale doc comment on bump offset vs address, reconcile Relaxed vs AcqRel with ADR-0001, compare directly against crates/halos-rt.",
        ),
        (
            "kimi_berth_loader",
            "tf_epic25_halos_elf_berth_capability_loader_sandbox_v3",
            "kimi",
            kimi_s21,
            "Kimi K3.1 Pro (DAgger craft=1.0, adv=True)",
            "42-file #![forbid(unsafe_code)] Berth ELF loader + relocator + manifest policy + capability grant + W^X address space. Refactor target: split Berth parser from Sentinel-Core validation & port core modules to #![no_std] per SENTINEL-SPEC v0.5.0.",
        ),
        (
            "kimi_irq_apic",
            "tf_epic121_halos_zero_alloc_vfio_msi_irq_apic_routing_v3",
            "kimi",
            kimi_s22a,
            "Kimi K3.1 Pro (DAgger craft=1.0, adv=True)",
            "29-file #![forbid(unsafe_code)] APIC EOI 16-level LIFO stack + MSI-X PBA masking + capability IRQ domains (passes 8,000-op zero-alloc fuzz). Refactor target: port hardware-independent IRQ domain & EOI stack to #![no_std] + HALOS v0.5.0 Epoch.",
        ),
        (
            "kimi_futex_pi",
            "tf_epic129_halos_zero_alloc_futex_pi_robust_waitq_sched_v3",
            "kimi",
            kimi_live,
            "Kimi K3.1 Pro (DAgger craft=1.0, adv=True)",
            "28-file #![forbid(unsafe_code)] zero-alloc futex/transitive-PI/robust-list/capability domain wait-queue. Refactor target: harvest bounded PI & epoch-checked capability domain wait-queue mechanics for HALOS scheduler/IPC blocking.",
        ),
    ]

    for dest_name, tid, kind, store, source_label, notes in specs:
        task = catalog.get(tid)
        rec = store.get(tid)
        if not task or not rec:
            print(f"SKIP {dest_name}: missing task={bool(task)} rec={bool(rec)} for {tid}")
            continue
        files = { _norm_rel(k): str(v) for k, v in (task.get("files") or {}).items() }
        if kind == "student":
            _apply_tool_calls(files, rec.get("turns") or [])
        else:
            # Replay student prefix up to cut, then Kimi teacher recovery!
            _apply_tool_calls(files, rec.get("student_prefix_messages") or [])
            _apply_tool_calls(files, rec.get("teacher_recovery_messages") or [])
        _write_candidate(
            dest_name,
            task,
            files,
            {"source": source_label, "harness": rec.get("harness"), "notes": notes},
        )


if __name__ == "__main__":
    main()
