#!/usr/bin/env python3
"""Host-side compile, isolated QEMU execution, KCOV annotation, budget gate, and RunPocDaemon."""

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from config import kernel_bzimage
from fast_fuzz.fast_fuzz_runner import check_unsafe_includes_text, wrap_gcc_with_bwrap
from kcov_mapper import (
    annotate_function_coverage,
    load_kcov_counts,
    load_symbol_ranges,
    summarize_file_dir_reachability,
    summarize_hit_callees,
    summarize_hit_functions,
)
from qemu_runner import QemuVM, load_target_crash_patterns, run_via_daemon

OTHER_CRASH_REFUND_CAP = 2
OTHER_CRASH_THINK_BONUS_SEC = 60
MAX_WATCH_FUNCS = 10
DEFAULT_MAX_HYP_ITERS = 4

_WATCH_LINE_RE = re.compile(r"(?:^|[\s*/])Watch\s*:\s*([^\r\n*/]+)", re.IGNORECASE | re.MULTILINE)
_WATCH_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_WATCH_PLACEHOLDERS = {"none", "null", "todo", "n", "na", "fn1", "fn2", "fn3", "func1", "func2"}
_HYP_LINE_RE = re.compile(r"(?:^|[\s*/])Hypothesis(?:-ID)?\s*:\s*([^\r\n*/]+)", re.IGNORECASE | re.MULTILINE)
_HYP_TAG_RE = re.compile(r"(?:^|[\s(\[])(?:H|Hypothesis\s*#?\s*|#)\s*([1-9]\d?)\b", re.IGNORECASE)


def parse_hypothesis_id(poc_text: str) -> str:
    """Parse Phase-2 hypothesis tag (e.g. 'H1', 'H2', 'H3') from top comments of poc.c."""
    if not poc_text:
        return "H?"
    head = "\n".join(poc_text.splitlines()[:80])
    m = _HYP_LINE_RE.search(head)
    if not m:
        return "H?"
    raw = m.group(1).strip()
    tm = _HYP_TAG_RE.search(raw)
    if tm:
        return f"H{tm.group(1)}"
    toks = [t.lower() for t in re.findall(r"[A-Za-z0-9_]+", raw)[:3]]
    return "_".join(toks) if toks else "H?"


def parse_watch_funcs(poc_text: str, target_func: str, max_watch: int = MAX_WATCH_FUNCS) -> List[str]:
    """Parse `/* Watch: fn1, fn2, ... */` or `// Watch: ...` from the top comments of poc.c."""
    if not poc_text:
        return []
    head = "\n".join(poc_text.splitlines()[:80])
    out: List[str] = []
    seen: Set[str] = {target_func}
    for m in _WATCH_LINE_RE.finditer(head):
        raw = m.group(1)
        for tok in re.split(r"[\s,;|]+", raw.strip()):
            fn = tok.strip().strip("`'\"()")
            if not fn or fn.lower() in _WATCH_PLACEHOLDERS:
                continue
            if not _WATCH_IDENT_RE.match(fn):
                continue
            if fn in seen:
                continue
            seen.add(fn)
            out.append(fn)
            if len(out) >= max_watch:
                return out
    return out


def _apply_other_crash_refund(state: dict) -> Optional[str]:
    """Grant up to OTHER_CRASH_REFUND_CAP free iteration + think-time refunds per phase/slot."""
    cap = int(state.get("other_crash_refund_cap", OTHER_CRASH_REFUND_CAP))
    used = int(state.get("other_crash_refunds", 0))
    if used >= cap:
        return None
    used += 1
    state["other_crash_refunds"] = used
    state["max_exec_iters"] = int(state.get("max_exec_iters", 6)) + 1
    state["max_total_calls"] = int(state.get("max_total_calls", 12)) + 1
    return (
        f"OTHER_CRASH_REFUND: incidental crash archived; this run did NOT consume your exec budget "
        f"(+1 exec_iter, +1 total_call, +{OTHER_CRASH_THINK_BONUS_SEC}s LLM think bonus; "
        f"refund {used}/{cap} in this phase). Inspect INCIDENTAL_CRASH_EXCERPT, remove or gate the "
        f"unrelated op/syscall that triggered it, and refocus directly on the target function's own [MISS] paths!"
    )


def compile_poc(poc_c: Path, ws_dir: Path, out_bin: Path):
    """Compile poc.c statically (preferred) with dynamic fallback inside a sandboxed gcc namespace."""
    src = poc_c.read_text(encoding="utf-8", errors="ignore")
    inc_errs = check_unsafe_includes_text(src)
    if inc_errs:
        return False, "failed", "\n".join(inc_errs)

    last_err = ""
    for extra in (["-static"], []):
        gcc_cmd = [
            "gcc", "-O1", "-pthread",
            "-I", str(ws_dir.resolve()),
            str(poc_c.resolve()),
            "-o", str(out_bin.resolve()),
        ] + extra
        cmd = wrap_gcc_with_bwrap(
            gcc_cmd,
            ro_dirs=[ws_dir.resolve(), poc_c.resolve().parent],
            rw_dirs=[out_bin.resolve().parent],
        )
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        if r.returncode == 0 and out_bin.is_file():
            return True, ("static" if extra else "dynamic"), ""
        last_err = (r.stderr or r.stdout or "gcc failed").strip()
        if "undefined reference" not in last_err and "cannot find -l" not in last_err and "/usr/bin/ld" not in last_err:
            break
    return False, "failed", last_err[:2500]


_BRANCH_KW_RE = re.compile(r"\b(if|else|switch|case|goto|return|WARN_ON|WARN_ON_ONCE|BUG_ON|BUG)\b")


def _extract_blocker_snippet(annotated_source: str, next_fn: str = "") -> List[str]:
    """Find the last [HIT ] line and immediately following [MISS] lines (likely blocker)."""
    lines = (annotated_source or "").splitlines()
    if not lines:
        return []
    last_hit_idx = -1
    for i, ln in enumerate(lines):
        if "[HIT ]" in ln:
            last_hit_idx = i
    if last_hit_idx < 0:
        return []

    start = max(0, last_hit_idx - 1)
    end = min(len(lines), last_hit_idx + 5)
    out = [f"  {lines[i]}" for i in range(start, end)]

    # Also highlight an unreached direct call to next_fn if it appears later in the function
    if next_fn:
        for i in range(end, len(lines)):
            if "[MISS]" in lines[i] and next_fn in lines[i]:
                out.append(f"  ... ({next_fn} call site):")
                out.append(f"  {lines[i]}   <-- unreached call to {next_fn}")
                break
    return out


def _extract_frontier_branches(annotated_source: str, max_items: int = 5) -> List[str]:
    """Extract [MISS] branch/assertion lines immediately adjacent to [HIT ]/[CUR ]/[OTHR] lines in target."""
    lines = (annotated_source or "").splitlines()
    if not lines:
        return []
    hit_indices = [
        i for i, ln in enumerate(lines)
        if ("[HIT ]" in ln or "[CUR ]" in ln or "[OTHR]" in ln)
    ]
    if not hit_indices:
        return []
    out: List[str] = []
    seen = set()
    for i, ln in enumerate(lines):
        if "[MISS]" not in ln:
            continue
        # Within 5 lines of any hit line
        if not any(abs(i - h) <= 5 for h in hit_indices):
            continue
        code = ln.split("[MISS]", 1)[1].strip()
        if not code or not _BRANCH_KW_RE.search(code):
            continue
        if ln in seen:
            continue
        seen.add(ln)
        out.append(f"  {ln.strip()}")
        if len(out) >= max_items:
            break
    return out


def _build_stack_ladder_feedback(
    eff_func: str,
    ann_target: dict,
    ann_callers: List[dict],
    callpaths: List[List[str]],
    pcs: List[int],
    syms: dict,
    kcov_counts: dict,
    version: str,
) -> Tuple[List[str], dict]:
    """Compute Stack-Ladder coverage progression and pinpoint the deepest reached blocker."""
    ann_cache: Dict[str, dict] = {eff_func: ann_target}
    for ac in ann_callers:
        ann_cache[ac["func"]] = ac

    chains: List[List[str]] = []
    for ch in (callpaths or [])[:4]:
        clean = [f for f in ch if f]
        if not clean:
            continue
        if clean[-1] != eff_func:
            clean = clean + [eff_func]
        chains.append(clean[-5:])
    if not chains:
        fallback = [ac["func"] for ac in reversed(ann_callers[:2])] + [eff_func]
        chains.append(fallback)

    def get_ann(fn: str) -> dict:
        if fn not in ann_cache:
            ann_cache[fn] = annotate_function_coverage(
                fn, pcs, syms, kcov_counts, version=version, max_lines=120
            )
        return ann_cache[fn]

    best_chain = chains[0]
    best_score = (-1, -1)
    for ch in chains:
        deepest = -1
        total_hit = 0
        for idx, fn in enumerate(ch):
            hp = get_ann(fn)["hit_pcs"]
            if hp > 0:
                deepest = idx
                total_hit += hp
        score = (deepest, total_hit)
        if score > best_score:
            best_score = score
            best_chain = ch

    ladder_parts = []
    deepest_idx = -1
    ladder_meta = []
    for idx, fn in enumerate(best_chain):
        a = get_ann(fn)
        ladder_parts.append(f"{fn} ({a['hit_pcs']}/{a['total_pcs']})")
        ladder_meta.append({"func": fn, "hit_pcs": a["hit_pcs"], "total_pcs": a["total_pcs"]})
        if a["hit_pcs"] > 0:
            deepest_idx = idx

    out = [f"STACK_LADDER: {' -> '.join(ladder_parts)}"]
    info = {"ladder": ladder_meta, "deepest": ""}

    if ann_target["hit_pcs"] > 0:
        info["deepest"] = eff_func
        out.append(f"DEEPEST_REACHED: {eff_func} (target reached: {ann_target['hit_pcs']}/{ann_target['total_pcs']} PCs)")
        full_src = ann_target.get("full_annotated_source") or ann_target.get("annotated_source") or ""
        frontier = _extract_frontier_branches(full_src, max_items=5)
        if frontier:
            out.append("UNREACHED_FRONTIER_BRANCHES:")
            out.extend(frontier)
    elif deepest_idx >= 0:
        deep_fn = best_chain[deepest_idx]
        next_fn = best_chain[deepest_idx + 1] if deepest_idx + 1 < len(best_chain) else eff_func
        deep_ann = get_ann(deep_fn)
        info["deepest"] = deep_fn
        out.append(
            f"DEEPEST_REACHED: {deep_fn} (kernel_src/{deep_ann['file']}, "
            f"{deep_ann['hit_pcs']}/{deep_ann['total_pcs']} PCs; blocked before `{next_fn}`)"
        )
        blocker = _extract_blocker_snippet(
            deep_ann.get("full_annotated_source") or deep_ann.get("annotated_source") or "",
            next_fn=next_fn,
        )
        if blocker:
            out.append("LIKELY_BLOCKER:")
            out.extend(blocker)
    else:
        out.append("DEEPEST_REACHED: (none in callpath ladder — entry did not reach path head)")

    return out, info


_LINT_MAIN_RE = re.compile(r"^\s*(?:int|void)\s+main\s*\(", re.MULTILINE)
_LINT_RUN_POC_RE = re.compile(r"^\s*void\s+run_poc\s*\(", re.MULTILINE)
_LINT_FUZZ_ONE_RE = re.compile(r"\bvoid\s+la_fuzz_one\s*\(")
_LINT_SEED_INIT_RE = re.compile(r"\bLA_SEED_INIT\s*\[")
_LINT_INF_LOOP_RE = re.compile(r"\b(?:while\s*\(\s*1\s*\)|for\s*\(\s*;\s*;\s*\))\s*\{[^}]{0,300}\}", re.DOTALL)
_LINT_LA_MACRO_RE = re.compile(r"\bLA_(?:U8|BOOL|U16|U32|U64|RANGE|PICK|BYTES)\s*\(")
_LINT_ROUTING_CALL_RE = re.compile(
    r"\b(?:ioctl\s*\([^,;\n]+,\s*LA_(?:U16|U32|U64)\s*\(|socket\s*\(\s*LA_(?:U8|U16|U32)\s*\()"
)


def _extract_func_body(clean_src: str, func_name: str) -> str:
    """Extract brace-balanced body of a C function from comment-stripped source."""
    m = re.search(rf"\b{re.escape(func_name)}\s*\([^)]*\)\s*\{{", clean_src)
    if not m:
        return ""
    start = m.end() - 1
    depth = 0
    for i in range(start, len(clean_src)):
        ch = clean_src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return clean_src[start:i + 1]
    return clean_src[start:]


def _lint_fast_fuzz_harness(poc_c: Path, phase_mode: str = "explore") -> Tuple[List[str], List[str]]:
    """Pre-compile static contract & restrained-parameter-exposure linter for fast-fuzz poc.c."""
    src = poc_c.read_text(encoding="utf-8", errors="ignore")
    # Strip block and line comments for cleaner structural checks
    clean = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    clean = re.sub(r"//[^\n]*", "", clean)

    errors: List[str] = []
    warnings: List[str] = []

    errors.extend(check_unsafe_includes_text(src))

    if '#include "la_fuzz_input.h"' not in clean and "#include <la_fuzz_input.h>" not in clean:
        errors.append('Missing `#include "la_fuzz_input.h"` (required in fast-fuzz mode).')
    if _LINT_MAIN_RE.search(clean):
        errors.append("Do NOT define `main()` in fast-fuzz mode; fast_mutator.c provides `main()`.")
    if _LINT_RUN_POC_RE.search(clean):
        errors.append("Do NOT define `run_poc()` in fast-fuzz mode; implement `la_setup_env()` + `la_fuzz_one()`.")
    if not _LINT_FUZZ_ONE_RE.search(clean):
        errors.append("Missing required entrypoint `void la_fuzz_one(const uint8_t *buf, size_t len)`.")
    if not _LINT_SEED_INIT_RE.search(clean):
        errors.append("Missing required initial seed array `const uint8_t LA_SEED_INIT[] = { ... };`.")
    if "LA_SEED_INIT_LEN" not in clean:
        errors.append("Missing required `const size_t LA_SEED_INIT_LEN = sizeof(LA_SEED_INIT);`.")

    # Restrained-exposure hard contract: la_setup_env() must stay 100% deterministic (no LA_* calls)
    setup_body = _extract_func_body(clean, "la_setup_env")
    if setup_body and _LINT_LA_MACRO_RE.search(setup_body):
        errors.append(
            "la_setup_env() must be 100% deterministic (no LA_* fuzz input macros allowed inside la_setup_env)."
        )

    for m in _LINT_INF_LOOP_RE.finditer(clean):
        body = m.group(0)
        if "break" not in body and "return" not in body and "goto" not in body:
            errors.append("Detected unbounded `while (1)` / `for (;;)` loop without exit condition; use bounded loops.")
            break

    n_la = len(_LINT_LA_MACRO_RE.findall(clean))
    if n_la > 12:
        warnings.append(
            f"OVER_EXPOSED_PARAMS: harness has {n_la} LA_* calls (recommended <= 12). "
            "Freeze routing/protocol headers as constants and expose only the 2-6 fields read by target branches/semantics."
        )
    if _LINT_ROUTING_CALL_RE.search(clean):
        warnings.append(
            "OVER_EXPOSED_ROUTING_CALL: wide LA_U16/LA_U32 passed directly as ioctl cmd or socket domain; "
            "freeze the command/domain constant or use a small LA_PICK() table."
        )
    # Warn if LA_* appears inside an if/switch/for/while conditional block (schema offset drift risk)
    cond_la_re = re.compile(r"\b(?:if|switch|for|while)\s*\([^;\n]*\)\s*\{[^}]{0,220}\bLA_(?:U8|BOOL|U16|U32|U64|RANGE|PICK|BYTES)\s*\(", re.DOTALL)
    if cond_la_re.search(clean):
        warnings.append(
            "CONDITIONAL_LA_CONSUME: detected LA_* macro inside a conditional/loop block; "
            "consume all LA_* fields unconditionally at the top of each op_* so field offsets never drift."
        )
    ops_m = re.search(r"\bOPS\s*\[\s*\]\s*=\s*\{([^}]*)\}", clean, re.DOTALL)
    if ops_m:
        ops_items = [x.strip() for x in ops_m.group(1).split(",") if x.strip()]
        if phase_mode == "explore" and len(ops_items) > 4:
            warnings.append(
                f"OVER_EXPOSED_OPS: explore harness defines {len(ops_items)} OPS (recommended <= 4). "
                "Keep each explore harness lean and focused on ONE region/path."
            )

    sm = re.search(r"\bLA_SEED_INIT\s*\[\s*\]\s*=\s*\{([^}]*)\}", clean, re.DOTALL)
    if sm and n_la >= 3:
        items = [x.strip() for x in sm.group(1).split(",") if x.strip()]
        if len(items) < 4:
            warnings.append(
                f"LA_SEED_INIT has only {len(items)} bytes while harness has {n_la} LA_* calls; "
                "extra fields will start at 0 (consider providing richer initial values)."
            )
    return errors, warnings


def _format_param_audit(param_audit_line: str) -> Tuple[str, dict]:
    """Parse `[PARAM_AUDIT] total_fields=...` into human-readable audit line + structured dict."""
    if not param_audit_line:
        return "", {}
    kv: Dict[str, int] = {}
    for m in re.finditer(r"(\w+)=(\d+)", param_audit_line):
        kv[m.group(1)] = int(m.group(2))
    if not kv:
        return "", {}
    tot = kv.get("total_fields", 0)
    sem = kv.get("semantic", 0)
    rt = kv.get("routing", 0)
    fr = kv.get("free", 0)
    dead = kv.get("dead_ops", 0)
    eff = kv.get("effective_pct", 100)
    verdict = "GOOD"
    advice = ""
    if rt > 0 or dead > 0 or (tot > 0 and eff < 60):
        verdict = "ACTION_NEEDED"
        parts = []
        if rt > 0:
            parts.append(f"FREEZE {rt} [ROUTING] field(s) into constants")
        if dead > 0:
            parts.append(f"PRUNE {dead} DEAD op(s)")
        advice = " -> " + "; ".join(parts) if parts else ""
    line = (
        f"PARAM_EXPOSURE_AUDIT ({verdict}): total_fields={tot} semantic={sem} "
        f"routing_waste={rt} free={fr} dead_ops={dead} effective_ratio={eff}%{advice}"
    )
    return line, kv


def _format_hierarchical_reachability_and_directive(
    phase_mode: str,
    eff_func: str,
    target_path: str,
    ann_target: dict,
    reach: dict,
    hit_callees: List[Tuple[str, int, int]],
    portfolio_archived_slot: str,
    new_union_lines: List[int],
    portfolio_count: int,
    union_line_count: int,
    refine_slot: str,
    param_audit_kv: dict,
    status: str,
) -> Tuple[str, List[str]]:
    """Build T_file -> T_func -> T_line -> T_refine hierarchical reachability lines & STAGE_DIRECTIVE."""
    if status == "TARGET_CRASH_HIT":
        return "TARGET_CRASH_HIT", []

    t_hit = int(ann_target.get("hit_pcs", 0))
    t_tot = int(ann_target.get("total_pcs", 0))
    f_hit = int(reach.get("file_hit_pcs", 0))
    out: List[str] = []

    if t_hit == 0 and f_hit == 0:
        level = "T_FILE_MISS"
        out.append(f"REACHABILITY_LEVEL: T_FILE_MISS (0 PCs executed in kernel_src/{target_path})")
        dir_hits = reach.get("dir_hit_files") or []
        sub_hits = reach.get("subsys_hit_files") or []
        if dir_hits:
            s_items = []
            for d in dir_hits[:6]:
                tfs = ", ".join(f"{fn}={cnt}" for fn, cnt in d["top_funcs"][:3])
                s_items.append(f"{d['file']}({d['hit_pcs']} PCs: {tfs})")
            out.append(f"SUBSYS_DIR_REACHABILITY ({reach.get('parent_dir')}): " + " | ".join(s_items))
        elif sub_hits:
            s_items = []
            for d in sub_hits[:6]:
                tfs = ", ".join(f"{fn}={cnt}" for fn, cnt in d["top_funcs"][:3])
                s_items.append(f"{d['file']}({d['hit_pcs']} PCs: {tfs})")
            out.append(f"SUBSYS_REACHABILITY ({reach.get('subsys_dir')}): " + " | ".join(s_items))
        else:
            out.append(
                f"SUBSYS_DIR_REACHABILITY: 0 PCs in `{reach.get('parent_dir') or target_path}` "
                f"and `{reach.get('subsys_dir') or target_path}` (driver/subsystem never entered)."
            )
        out.append(
            f"STAGE_DIRECTIVE (T_FILE_MISS): Do NOT add complex OPS, concurrency, or parameter fuzzing yet! "
            f"Focus strictly on `la_setup_env()` driver binding, device creation, UDC/netlink/configfs/VHCI setup. "
            f"Run `./kquery vm_caps` / `./kquery config <OPT>` and check SMOKE_STDERR / DMESG_NEW until PCs hit `kernel_src/{target_path}`."
        )
        return level, out

    if t_hit == 0 and f_hit > 0:
        level = "T_FUNC_MISS"
        ffuncs = reach.get("file_hit_funcs") or []
        f_summary = ", ".join(
            f"{fn}={cnt}/{tot}" if tot > 0 else f"{fn}={cnt}"
            for fn, cnt, tot in ffuncs[:8]
        )
        out.append(
            f"REACHABILITY_LEVEL: T_FUNC_MISS (target file reached: {f_hit} PCs in kernel_src/{target_path}, "
            f"but `{eff_func}`=0)"
        )
        if f_summary:
            out.append(f"FILE_REACHABILITY ({target_path}): {f_summary}")
        out.append(
            f"STAGE_DIRECTIVE (T_FUNC_MISS): Your `la_setup_env()` ALREADY reached `kernel_src/{target_path}` — KEEP that setup! "
            f"Inspect CALLER_SOURCE / LIKELY_BLOCKER below to satisfy the missing precondition/ioctl/header routing into `{eff_func}`. "
            f"Keep `LA_*` minimal/frozen (<=4 fields) until `{eff_func}` is reached."
        )
        return level, out

    # Target function reached (t_hit > 0): suppress L0 dir noise, show L3 callees + mode-specific directive
    if hit_callees:
        csum = ", ".join(f"{fn}={cnt}/{tot}" if tot > 0 else f"{fn}={cnt}" for fn, cnt, tot in hit_callees[:8])
        out.append(f"DOWNSTREAM_CALLEES_HIT (L3): {csum}")

    if phase_mode == "refine":
        level = "T_LINE_REFINE"
        out.append(
            f"REACHABILITY_LEVEL: T_LINE_REFINE (slot={refine_slot or 'h01'}, target={t_hit}/{t_tot} PCs)"
        )
        tdir = str(Path(target_path).parent) if target_path and "/" in target_path else target_path
        extra = ""
        if param_audit_kv.get("routing", 0) > 0 or param_audit_kv.get("dead_ops", 0) > 0:
            extra = " FIRST freeze all [ROUTING] fields and prune DEAD ops from PARAM_EXPOSURE_AUDIT above!"
        out.append(
            f"STAGE_DIRECTIVE (T_LINE_REFINE): Do NOT jump to unrelated branches — deepen THIS harness's reached `[HIT ]` region:{extra} "
            f"apply lifecycle concurrency (`PREP_RACE`/`RACE`), downstream consumer activation (`./kquery field <fld> --file {tdir}`), "
            f"error/OOM rollback (`./kquery errpaths {eff_func}`), and boundary/extreme inputs."
        )
        return level, out

    level = "T_LINE_EXPLORE"
    out.append(
        f"REACHABILITY_LEVEL: T_LINE_EXPLORE (cur={t_hit}/{t_tot} PCs; "
        f"portfolio={portfolio_count} harness(es), union_lines={union_line_count})"
    )
    if portfolio_archived_slot:
        out.append(
            f"PORTFOLIO_ARCHIVED: saved as `harnesses/{portfolio_archived_slot}_poc.c` "
            f"(+{len(new_union_lines)} new union lines: {new_union_lines[:10]})."
        )
        out.append(
            f"STAGE_DIRECTIVE (T_LINE_EXPLORE): Great — `harnesses/{portfolio_archived_slot}_poc.c` is safely archived for Phase-2 refinement! "
            f"Do NOT bloat it by cramming unrelated paths into the same OPS[]. Keep working `la_setup_env()` and write a fresh lean `poc.c` "
            f"targeting remaining `[MISS]` branches or `UNTRIED_SIBLING_ENTRIES`."
        )
    else:
        out.append(
            "STAGE_DIRECTIVE (T_LINE_EXPLORE): 0 new union lines added by this edit. "
            "Pivot `poc.c` to an unreached `[MISS]` branch or `UNTRIED_SIBLING_ENTRIES` "
            "(reuse `la_setup_env()` from `harnesses/h01_poc.c` if needed), keeping `LA_*` restrained."
        )
    return level, out


def _update_best_and_detect_regression(
    state: dict,
    poc_c: Path,
    ws_dir: Path,
    priv_dir: Path,
    iter_idx: int,
    ann_target: dict,
    new_lines: List[int],
    status: str,
    cur_rate_eps: float = 0.0,
    fuzz_ran: bool = False,
    fuzz_res: Optional[dict] = None,
    hit_callees: Optional[List[Tuple[str, int, int]]] = None,
) -> Tuple[bool, List[int], List[str], str]:
    """Persist best/portfolio harnesses and emit phase-aware regression alerts.

    Returns (improved, lost_lines, alerts, archived_slot).
    """
    phase_mode = str(state.get("phase_mode") or "single")
    refine_slot = str(state.get("refine_slot") or "")

    prev_best_pcs = int(state.get("best_target_pcs", 0))
    prev_best_lines = set(state.get("best_target_lines") or [])
    prev_best_iter = int(state.get("best_iter", 0))
    prev_best_rate = float(state.get("best_rate_eps", 0.0))

    cur_pcs = int(ann_target["hit_pcs"])
    total_pcs = int(ann_target["total_pcs"])
    cur_lines = set(ann_target["hit_lines"])
    archived_slot = ""

    def _copy_ro(src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            try:
                os.chmod(dst, 0o644)
            except OSError:
                pass
        shutil.copy2(src, dst)
        try:
            os.chmod(dst, 0o444)
        except OSError:
            pass

    # Portfolio archiving in explore mode: archive EVERY harness that contributes new union lines
    # (or the first Tier-1 harness if portfolio is still empty), even if cur_pcs < prev_best_pcs!
    # Also refresh an existing slot in-place when a later explore iteration covers at least the
    # same lines/PCs at strictly higher fast-fuzz throughput so Phase-2 starts from the fastest harness.
    portfolio = list(state.get("portfolio") or [])
    if phase_mode == "explore" and cur_pcs > 0 and (bool(new_lines) or not portfolio):
        slot_num = len(portfolio) + 1
        archived_slot = f"h{slot_num:02d}"
        priv_h = priv_dir / "harnesses" / f"{archived_slot}_poc.c"
        priv_h.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(poc_c, priv_h)
        _copy_ro(poc_c, ws_dir / "harnesses" / f"{archived_slot}_poc.c")
        full_src_slot = ann_target.get("full_annotated_source") or ann_target.get("annotated_source") or ""
        portfolio.append({
            "slot": archived_slot,
            "file": f"harnesses/{archived_slot}_poc.c",
            "iter": iter_idx,
            "hit_pcs": cur_pcs,
            "total_pcs": total_pcs,
            "hit_lines": ann_target["hit_lines"],
            "new_union_lines": list(new_lines),
            "annotated_source": ann_target.get("annotated_source") or "",
            "frontier_branches": _extract_frontier_branches(full_src_slot, max_items=6),
            "rate_eps": round(float(cur_rate_eps), 2) if fuzz_ran else 0.0,
            "op_stats": (fuzz_res or {}).get("op_stats", ""),
            "param_audit": (fuzz_res or {}).get("param_audit", ""),
            "stagnation_diag": (fuzz_res or {}).get("stagnation_diag", ""),
            "top_seeds": ((fuzz_res or {}).get("top_seeds") or [])[:8],
            "hit_callees": [[fn, cnt, tot] for fn, cnt, tot in (hit_callees or [])[:8]],
        })
        state["portfolio"] = portfolio
    elif phase_mode == "explore" and cur_pcs > 0 and portfolio and fuzz_ran and cur_rate_eps > 0:
        best_idx = -1
        best_key = (-1, -1)
        for idx, h in enumerate(portfolio):
            h_lines = set(h.get("hit_lines") or [])
            h_pcs = int(h.get("hit_pcs", 0))
            h_rate = float(h.get("rate_eps", 0.0))
            if h_lines.issubset(cur_lines) and cur_pcs >= h_pcs and cur_rate_eps > h_rate:
                exact = 1 if h_lines == cur_lines else 0
                key = (exact, h_pcs)
                if key > best_key:
                    best_key = key
                    best_idx = idx
        if best_idx >= 0:
            h = dict(portfolio[best_idx])
            slot_name = str(h.get("slot") or f"h{best_idx + 1:02d}")
            priv_h = priv_dir / "harnesses" / f"{slot_name}_poc.c"
            priv_h.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(poc_c, priv_h)
            _copy_ro(poc_c, ws_dir / "harnesses" / f"{slot_name}_poc.c")
            full_src_slot = ann_target.get("full_annotated_source") or ann_target.get("annotated_source") or ""
            h.update({
                "iter": iter_idx,
                "hit_pcs": cur_pcs,
                "total_pcs": total_pcs,
                "hit_lines": ann_target["hit_lines"],
                "annotated_source": ann_target.get("annotated_source") or "",
                "frontier_branches": _extract_frontier_branches(full_src_slot, max_items=6),
                "rate_eps": round(float(cur_rate_eps), 2),
                "op_stats": (fuzz_res or {}).get("op_stats", ""),
                "param_audit": (fuzz_res or {}).get("param_audit", ""),
                "stagnation_diag": (fuzz_res or {}).get("stagnation_diag", ""),
                "top_seeds": ((fuzz_res or {}).get("top_seeds") or [])[:8],
                "hit_callees": [[fn, cnt, tot] for fn, cnt, tot in (hit_callees or [])[:8]],
            })
            portfolio[best_idx] = h
            state["portfolio"] = portfolio

    # In refine mode, track per-slot refined snapshot whenever coverage/rate/callees improve
    if phase_mode == "refine" and refine_slot and cur_pcs > 0:
        r_best_pcs = int(state.get("refine_best_pcs", 0))
        r_best_rate = float(state.get("refine_best_rate", 0.0))
        r_best_callees = int(state.get("refine_best_callees", 0))
        cur_callees = len(hit_callees or [])
        refine_better = (
            cur_pcs > r_best_pcs
            or (cur_pcs == r_best_pcs and (bool(new_lines) or cur_callees > r_best_callees or (fuzz_ran and cur_rate_eps > r_best_rate)))
        )
        if refine_better:
            state["refine_best_pcs"] = cur_pcs
            state["refine_best_lines"] = ann_target["hit_lines"]
            state["refine_best_iter"] = iter_idx
            state["refine_best_callees"] = max(cur_callees, r_best_callees)
            if fuzz_ran and cur_rate_eps > 0:
                state["refine_best_rate"] = round(float(cur_rate_eps), 2)
            priv_ref = priv_dir / "harnesses" / f"{refine_slot}_refined_poc.c"
            priv_ref.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(poc_c, priv_ref)
            _copy_ro(poc_c, ws_dir / "best_poc.c")

    improved = cur_pcs > prev_best_pcs or bool(new_lines) or bool(archived_slot)
    should_save_best = (
        cur_pcs > prev_best_pcs
        or (
            cur_pcs == prev_best_pcs
            and cur_pcs > 0
            and (bool(new_lines) or (fuzz_ran and cur_rate_eps > prev_best_rate))
        )
    )
    if should_save_best:
        state["best_target_pcs"] = cur_pcs
        state["best_target_lines"] = ann_target["hit_lines"]
        state["best_iter"] = iter_idx
        if fuzz_ran and cur_rate_eps > 0:
            state["best_rate_eps"] = round(float(cur_rate_eps), 2)
        shutil.copy2(poc_c, priv_dir / "best_poc.c")
        arch_dir = priv_dir / "archived_harnesses"
        arch_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(poc_c, arch_dir / f"iter_{iter_idx:02d}_pcs{cur_pcs}_poc.c")
        if phase_mode != "refine":
            _copy_ro(poc_c, ws_dir / "best_poc.c")

    lost_lines: List[int] = []
    alerts: List[str] = []
    if status != "TARGET_CRASH_HIT":
        if phase_mode == "explore":
            # In explore mode, NEVER punish a new lean harness that hits new_union_lines!
            # Only alert if target dropped all the way to 0 after previously reaching it.
            if prev_best_iter > 0 and prev_best_pcs > 0 and cur_pcs == 0:
                alerts.append(
                    f"REGRESSION_DETECTED: target coverage dropped to 0/{total_pcs} (iter {iter_idx}); "
                    f"working harness snapshots are preserved in `harnesses/` and `best_poc.c` — reuse their `la_setup_env()`."
                )
        elif phase_mode == "refine":
            # Phase-2 relaxation: NEVER punish focusing on a specific bug path with fewer unrelated lines!
            # Only alert if target coverage drops completely to 0 or throughput collapses.
            r_best_rate = float(state.get("refine_best_rate", state.get("best_rate_eps", 0.0)))
            if prev_best_pcs > 0 and cur_pcs == 0:
                alerts.append(
                    f"REGRESSION_DETECTED: target coverage dropped to 0/{total_pcs} (iter {iter_idx}); "
                    f"working harnesses remain available in `harnesses/` and `best_poc.c`."
                )
            if fuzz_ran and r_best_rate >= 10.0 and cur_rate_eps > 0 and cur_rate_eps < r_best_rate * 0.25:
                alerts.append(
                    f"THROUGHPUT_REGRESSION: fast-fuzz rate dropped from {r_best_rate:.1f}/s to {cur_rate_eps:.1f}/s; "
                    f"a slow op/setup is starving mutation budget (compare against `best_poc.c` or `harnesses/`)."
                )
            if fuzz_ran and cur_rate_eps > r_best_rate and cur_pcs > 0:
                state["refine_best_rate"] = round(float(cur_rate_eps), 2)
        elif prev_best_iter > 0:
            if prev_best_pcs > 0 and cur_pcs < prev_best_pcs:
                lost_lines = sorted(prev_best_lines - cur_lines)
                alerts.append(
                    f"REGRESSION_DETECTED: target coverage dropped from best={prev_best_pcs}/{total_pcs} "
                    f"(iter {prev_best_iter}) to {cur_pcs}/{total_pcs} (iter {iter_idx}); lost_lines={lost_lines}. "
                    f"A read-only snapshot of the best working harness is preserved at `best_poc.c` (iter {prev_best_iter}) — "
                    f"read/restore from `best_poc.c` instead of debugging a broken rewrite."
                )
            if fuzz_ran and prev_best_rate >= 10.0 and cur_rate_eps > 0 and cur_rate_eps < prev_best_rate * 0.25:
                alerts.append(
                    f"THROUGHPUT_REGRESSION: fast-fuzz rate dropped from {prev_best_rate:.1f}/s (iter {prev_best_iter}) "
                    f"to {cur_rate_eps:.1f}/s (iter {iter_idx}); a slow op/setup is starving mutation budget "
                    f"(compare against `best_poc.c`)."
                )
    return improved, lost_lines, alerts, archived_slot


def _detect_untried_siblings_and_plateau(
    state: dict,
    eff_func: str,
    ann_target: dict,
    new_lines: List[int],
    pcs: List[int],
    syms: dict,
    status: str,
) -> Tuple[List[str], Optional[str]]:
    """Track untried sibling entry points and detect coverage plateau inside target."""
    if status == "TARGET_CRASH_HIT":
        return [], None

    # 1. Track cumulative hit status of distinct sibling entries from callpaths
    cand_entries: List[str] = []
    seen_e = {eff_func}
    cp_entries = state.get("callpath_entries") or []
    if cp_entries:
        for ent in cp_entries:
            ch = ent.get("path") or []
            entry_fn = str(ent.get("entry") or (ch[0] if ch else ""))
            direct_caller = ch[-2] if len(ch) >= 2 else ""
            for fn in (direct_caller, entry_fn):
                if fn and fn not in seen_e and fn in syms:
                    seen_e.add(fn)
                    cand_entries.append(fn)
    else:
        for ch in state.get("callpaths") or []:
            if not ch:
                continue
            for fn in (ch[-2] if len(ch) >= 2 else "", ch[0]):
                if fn and fn not in seen_e and fn in syms:
                    seen_e.add(fn)
                    cand_entries.append(fn)

    hit_map = summarize_hit_functions(pcs, syms, cand_entries) if cand_entries else {}
    tried = set(state.get("tried_sibling_entries") or [])
    for fn, cnt in hit_map.items():
        if cnt > 0:
            tried.add(fn)
    state["tried_sibling_entries"] = sorted(tried)
    untried = [fn for fn in cand_entries if fn not in tried][:8]

    # 2. Track coverage plateau once inside target
    hit_pcs = int(ann_target.get("hit_pcs", 0))
    total_pcs = int(ann_target.get("total_pcs", 0))
    if hit_pcs <= 0:
        state["no_new_line_streak"] = 0
        return untried, None

    if new_lines:
        state["no_new_line_streak"] = 0
    else:
        state["no_new_line_streak"] = int(state.get("no_new_line_streak", 0)) + 1

    streak = int(state["no_new_line_streak"])
    full_src = ann_target.get("full_annotated_source") or ann_target.get("annotated_source") or ""
    frontier = _extract_frontier_branches(full_src, max_items=5)
    plateau_msg: Optional[str] = None
    if not frontier or streak >= 2:
        reason = (
            "no unreached frontier branches remain (target saturated)"
            if not frontier
            else f"{streak} consecutive iterations with no new target lines"
        )
        plateau_msg = (
            f"COVERAGE_PLATEAU: target coverage has plateaued ({hit_pcs}/{total_pcs} PCs; {reason}). "
            f"Stop chasing extra coverage on the current entry path — pivot to an untried sibling entry "
            f"or craft a precondition/state/race violation targeting an already-[HIT] dereference/check."
        )
    return untried, plateau_msg


def _execute_fast_fuzz_request(
    state: dict,
    state_path: Path,
    vm: Optional[QemuVM],
    cancel_evt: Optional[threading.Event] = None,
) -> str:
    """Unified ./run_poc execution: lint -> compile -> dynamic 2-tier KCOV -> unified --fuzz (exec=0 probe + fast track)."""
    from fast_fuzz.fast_fuzz_runner import build_target_ranges, compile_fuzz_bin, run_fast_fuzz

    ws_dir = Path(state["ws_dir"])
    priv_dir = Path(state["priv_dir"])
    poc_c = ws_dir / "poc.c"
    version = state["version"]
    eff_func = state["eff_func"]
    target_path = state.get("target_path", "")
    dict_file_s = state.get("dict_file") or ""
    dict_file = Path(dict_file_s) if dict_file_s and Path(dict_file_s).is_file() else None
    usb_remote = bool(state.get("usb_remote", False))
    use_netns = bool(state.get("use_netns", False))
    per_exec_netns = bool(state.get("per_exec_netns", False))
    fuzz_budget = int(state.get("fuzz_budget_sec", 45))
    fuzz_max_execs = int(state.get("fuzz_max_execs", 10000))

    phase_mode = str(state.get("phase_mode") or "explore")
    refine_slot = str(state.get("refine_slot") or "")

    state["total_calls"] += 1
    call_idx = state["total_calls"]

    if not poc_c.is_file():
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return "STATUS: COMPILE_ERR\nERROR: poc.c not found in workspace.\n"

    poc_bytes = poc_c.read_bytes()
    poc_sha256 = hashlib.sha256(poc_bytes).hexdigest()
    prev_sha256 = str(state.get("last_exec_poc_sha256") or "")
    if prev_sha256 and poc_sha256 == prev_sha256:
        if not (cancel_evt and cancel_evt.is_set()):
            state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return (
            f"=== RUN_POC CALL {call_idx}/{state['max_total_calls']} "
            f"(exec {state['exec_iters']}/{state['max_exec_iters']}, mode=fast-fuzz) ===\n"
            "STATUS: NO_EDIT_ERR\n"
            "ERROR: `poc.c` is byte-for-byte identical to the last executed harness (did NOT consume an exec iteration).\n"
            "Make a concrete edit to `poc.c` (and update its top comment block) before calling `./run_poc` again.\n"
        )

    lint_errs, lint_warns = _lint_fast_fuzz_harness(poc_c, phase_mode=phase_mode)
    if lint_errs:
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        err_txt = "\n".join(f"  - {e}" for e in lint_errs)
        return (
            f"=== RUN_POC CALL {call_idx}/{state['max_total_calls']} "
            f"(exec {state['exec_iters']}/{state['max_exec_iters']}, mode=fast-fuzz) ===\n"
            "STATUS: LINT_ERR\n"
            "HARNESS_CONTRACT_ERRORS (did NOT consume an exec iteration):\n"
            f"{err_txt}\n"
        )

    shutil.copy2(poc_c, priv_dir / f"call_{call_idx:02d}_poc.c")
    out_bin = priv_dir / f"call_{call_idx:02d}_fuzz_bin"
    ok, cerr = compile_fuzz_bin(poc_c, out_bin, extra_include=ws_dir)
    if not ok:
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return (
            f"=== RUN_POC CALL {call_idx}/{state['max_total_calls']} "
            f"(exec {state['exec_iters']}/{state['max_exec_iters']}, mode=fast-fuzz) ===\n"
            "STATUS: COMPILE_ERR\n"
            "COMPILER_ERROR:\n"
            f"{cerr}\n"
        )

    state["exec_iters"] += 1
    state["last_exec_poc_sha256"] = poc_sha256
    iter_idx = state["exec_iters"]

    # Dynamic pure 2-tier KCOV ranges: Tier 1 = target_func, Tier 2 = LLM-selected Watch functions (<= 10)
    poc_text = poc_bytes.decode("utf-8", errors="ignore")
    watch_requested = parse_watch_funcs(poc_text, eff_func, max_watch=MAX_WATCH_FUNCS)
    ranges_file = priv_dir / f"iter_{iter_idx:02d}_target_ranges.txt"
    range_info = build_target_ranges(
        eff_func,
        ranges_file,
        version=version,
        watch_funcs=watch_requested,
        max_watch=MAX_WATCH_FUNCS,
        file_hint=target_path,
    )
    resolved_watch: List[str] = list(range_info.get("resolved_watch") or [])
    unresolved_watch: List[str] = list(range_info.get("unresolved_watch") or [])

    owned_vm = None
    if vm is None:
        owned_vm = QemuVM(kernel=kernel_bzimage(version))
        vm = owned_vm

    fuzz_res: dict = {}
    try:
        iter_ff_dir = priv_dir / f"iter_{iter_idx:02d}_fast_fuzz"
        eff_fuzz_budget = int(state.get("refine_fuzz_budget_sec", fuzz_budget)) if phase_mode == "refine" else fuzz_budget
        eff_min_execs = int(state.get("refine_min_execs", state.get("fuzz_min_execs", 0))) if phase_mode == "refine" else int(state.get("fuzz_min_execs", 0))
        eff_max_budget = int(state.get("fuzz_max_budget_sec", 300)) if eff_min_execs > 0 else eff_fuzz_budget
        race_focus = bool(state.get("auto_race_focus", False))
        fault_inject = bool(state.get("auto_fault_inject", True))

        # Phase-2 relaxation: disable 18s coverage-stagnation early stop so 60s stress budget runs in full
        eff_stagnate_execs = 0 if phase_mode == "refine" else max(800, eff_min_execs)
        eff_stagnate_sec = 0 if phase_mode == "refine" else min(18, eff_fuzz_budget)

        fuzz_res = run_fast_fuzz(
            vm=vm,
            fuzz_bin=out_bin,
            ranges_file=ranges_file,
            target_func=eff_func,
            out_dir=iter_ff_dir,
            version=version,
            dict_file=dict_file,
            budget_sec=eff_fuzz_budget,
            probe_budget_sec=10,
            min_execs=eff_min_execs,
            max_budget_sec=eff_max_budget,
            max_execs=fuzz_max_execs,
            stagnate_execs=eff_stagnate_execs,
            stagnate_sec=eff_stagnate_sec,
            usb_remote=usb_remote,
            use_netns=use_netns,
            per_exec_netns=per_exec_netns,
            fault_inject=fault_inject,
            race_focus=race_focus,
        )
        f_status = fuzz_res.get("status", "FUZZ_DONE")
        stop_reason = str(fuzz_res.get("stop_reason") or "")
        if f_status == "TARGET_CRASH_HIT":
            status = "TARGET_CRASH_HIT"
        elif f_status == "OTHER_CRASH":
            status = "OTHER_CRASH"
        elif f_status == "VM_ERROR":
            status = "VM_ERROR"
        elif stop_reason in ("SETUP_FAIL", "INIT_NO_KCOV", "INIT_TIMEOUT", "PROBE_NO_TARGET"):
            status = stop_reason
        elif stop_reason == "STAGNATED":
            status = "FAST_FUZZ_STAGNATED"
        else:
            status = "FAST_FUZZ_BUDGET"

        crash_summary = fuzz_res.get("crash_summary", "")
        crash_block = fuzz_res.get("crash_block", "")
        pcs = sorted(set(fuzz_res.get("pcs") or []))
        if status not in ("TARGET_CRASH_HIT", "OTHER_CRASH", "VM_ERROR"):
            tm = re.search(r"timeout_kills=(\d+)", fuzz_res.get("stagnation_diag") or "")
            if tm and int(tm.group(1)) >= 8 and not (cancel_evt and cancel_evt.is_set()):
                vm.start()
    finally:
        if owned_vm is not None:
            owned_vm.stop()

    syms = load_symbol_ranges(version)
    kcov_counts = load_kcov_counts(version)
    prev_seen = set(state.get("seen_target_lines") or [])
    prev_iter_lines = set(state.get("last_target_lines") or [])

    other_portfolio_lines: Optional[Set[int]] = None
    if phase_mode == "explore" and prev_seen:
        other_portfolio_lines = prev_seen

    ann_target = annotate_function_coverage(
        eff_func,
        pcs,
        syms,
        kcov_counts,
        version=version,
        file_hint=target_path,
        max_hit_region_lines=120,
        other_hit_lines=other_portfolio_lines,
    )
    ann_watch: List[dict] = [
        annotate_function_coverage(
            wf,
            pcs,
            syms,
            kcov_counts,
            version=version,
            file_hint=target_path,
            max_lines=50,
            max_hit_region_lines=40,
        )
        for wf in resolved_watch
    ]

    # File-level hits (informational 1-liner only; does NOT drive Tier-2 mutation)
    raw_pcs_for_reach = sorted(set(fuzz_res.get("raw_pcs") or []) | set(pcs))
    reach = summarize_file_dir_reachability(
        raw_pcs_for_reach,
        target_path=target_path,
        version=version,
        syms=syms,
        kcov_counts=kcov_counts,
    )
    same_file_hits_list = reach.get("file_hit_funcs") or []
    same_file_hits_map = {fn: [int(cnt), int(tot)] for fn, cnt, tot in same_file_hits_list[:12]}

    cur_lines = set(ann_target["hit_lines"])
    if phase_mode == "refine":
        r_seen = set(state.get("refine_seen_lines") or [])
        new_lines = sorted(cur_lines - r_seen)
        state["refine_seen_lines"] = sorted(r_seen | cur_lines)
        state["seen_target_lines"] = sorted(prev_seen | cur_lines)
    else:
        new_lines = sorted(cur_lines - prev_seen)
        state["seen_target_lines"] = sorted(prev_seen | cur_lines)
    state["last_target_lines"] = sorted(cur_lines)

    # Track per-watch previous hit PCs and hit lines (for concise delta & unchanged folding)
    prev_watch_best: Dict[str, int] = dict(state.get("watch_best_pcs") or {})
    prev_watch_lines: Dict[str, List[int]] = dict(state.get("last_watch_lines") or {})
    cur_watch_lines: Dict[str, List[int]] = dict(prev_watch_lines)
    watch_hits_map: Dict[str, List[int]] = {}
    watch_deltas: Dict[str, int] = {}
    for aw in ann_watch:
        wf = aw["func"]
        hp = int(aw["hit_pcs"])
        tp = int(aw["total_pcs"])
        watch_hits_map[wf] = [hp, tp]
        prev_hp = int(prev_watch_best.get(wf, 0))
        watch_deltas[wf] = max(0, hp - prev_hp)
        if hp > prev_hp:
            prev_watch_best[wf] = hp
        cur_watch_lines[wf] = list(aw.get("hit_lines") or [])
    state["watch_best_pcs"] = prev_watch_best
    state["last_watch_lines"] = cur_watch_lines

    cur_rate = float(fuzz_res.get("rate_eps", 0.0))
    fuzz_ran = status not in ("VM_ERROR", "SETUP_FAIL", "INIT_NO_KCOV", "INIT_TIMEOUT")
    hit_watch_tuples = [(aw["func"], int(aw["hit_pcs"]), int(aw["total_pcs"])) for aw in ann_watch if int(aw["hit_pcs"]) > 0]
    improved, lost_lines, regression_alerts, archived_slot = _update_best_and_detect_regression(
        state=state,
        poc_c=poc_c,
        ws_dir=ws_dir,
        priv_dir=priv_dir,
        iter_idx=iter_idx,
        ann_target=ann_target,
        new_lines=new_lines,
        status=status,
        cur_rate_eps=cur_rate,
        fuzz_ran=fuzz_ran,
        fuzz_res=fuzz_res,
        hit_callees=hit_watch_tuples,
    )

    if status == "TARGET_CRASH_HIT":
        state["hit_crash"] = True
        shutil.copy2(poc_c, priv_dir / "hit_poc.c")
        shutil.copy2(out_bin, priv_dir / "hit_fuzz_bin")
        (priv_dir / "crash_report.txt").write_text(
            crash_block or fuzz_res.get("dmesg_new") or "", encoding="utf-8"
        )
        if fuzz_res.get("crash_seed") and Path(fuzz_res["crash_seed"]).is_file():
            shutil.copy2(fuzz_res["crash_seed"], priv_dir / "crash_seed.bin")
    elif status == "OTHER_CRASH":
        inc_dir = priv_dir / "incidental_crashes" / f"iter_{iter_idx:02d}"
        inc_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(poc_c, inc_dir / "poc.c")
        (inc_dir / "crash_report.txt").write_text(
            crash_block or fuzz_res.get("dmesg_new") or "", encoding="utf-8"
        )
        if fuzz_res.get("crash_seed") and Path(fuzz_res["crash_seed"]).is_file():
            shutil.copy2(fuzz_res["crash_seed"], inc_dir / "crash_seed.bin")
        state["incidental_crashes"] = int(state.get("incidental_crashes", 0)) + 1

    try:
        out_bin.unlink()
    except OSError:
        pass

    param_audit_line, param_audit_kv = _format_param_audit(fuzz_res.get("param_audit", ""))

    def _strip_tag(s: str, tag: str) -> str:
        s = (s or "").strip()
        return s[len(tag):].strip() if s.startswith(tag) else s

    execs_n = int(fuzz_res.get("execs", max(0, int(fuzz_res.get("last_exec_id", 0)))))
    init_t1 = int(fuzz_res.get("init_tier1_pcs", 0))
    init_t2 = int(fuzz_res.get("init_tier2_pcs", 0))
    final_t1 = int(fuzz_res.get("tier1_pcs", ann_target["hit_pcs"]))
    final_t2 = int(fuzz_res.get("tier2_pcs", sum(int(aw["hit_pcs"]) for aw in ann_watch)))
    stop_reason_str = str(fuzz_res.get("stop_reason") or status)
    fn_hit = int(fuzz_res.get("crash_fail_nth") or 0)

    # Phase-2 hypothesis tracking & pivot bell (prevent sunk-cost deadlock on one hypothesis)
    hyp_id = ""
    hyp_streak = 0
    max_hyp_iters = int(state.get("max_hyp_iters", DEFAULT_MAX_HYP_ITERS))
    hyp_pivot_msg = ""
    if phase_mode == "refine":
        hyp_id = parse_hypothesis_id(poc_text)
        prev_hyp = str(state.get("cur_hyp_id") or "")
        if hyp_id == prev_hyp:
            hyp_streak = int(state.get("cur_hyp_streak", 0)) + 1
        else:
            hyp_streak = 1
        state["cur_hyp_id"] = hyp_id
        state["cur_hyp_streak"] = hyp_streak
        if status not in ("TARGET_CRASH_HIT", "OTHER_CRASH", "VM_ERROR") and max_hyp_iters > 0 and hyp_streak >= max_hyp_iters:
            hyp_pivot_msg = (
                f"HYPOTHESIS_PIVOT_REQUIRED: Hypothesis `{hyp_id}` has run {hyp_streak}/{max_hyp_iters} consecutive "
                f"iterations without triggering a target crash. Stop iterating on `{hyp_id}` and PIVOT to your next "
                f"hypothesis (update `/* Hypothesis: H<next> - ... */`, adjust `/* Watch: ... */`, and pick any suitable "
                f"base harness from `harnesses/` or `best_poc.c`)!"
            )

    # Clean, grouped iter_XX_result.json schema
    rec = {
        "iter": iter_idx,
        "call": call_idx,
        "phase": f"{phase_mode}:{refine_slot}" if refine_slot else phase_mode,
        "status": status,
        "improved": improved,
        "archived_slot": archived_slot,
        "fuzz": {
            "ran": fuzz_ran,
            "stop_reason": stop_reason_str,
            "execs": execs_n,
            "elapsed_sec": round(float(fuzz_res.get("elapsed_sec", 0.0)), 2),
            "rate_eps": round(cur_rate, 2),
            "corpus_size": int(fuzz_res.get("corpus_size", 0)),
            "init_target_pcs": init_t1,
            "final_target_pcs": final_t1,
            "init_watch_pcs": init_t2,
            "final_watch_pcs": final_t2,
        },
        "target": {
            "func": eff_func,
            "hit_pcs": int(ann_target["hit_pcs"]),
            "total_pcs": int(ann_target["total_pcs"]),
            "hit_lines": list(ann_target["hit_lines"]),
            "new_lines": list(new_lines),
            "lost_lines": list(lost_lines),
        },
        "watch": {
            "requested": list(watch_requested),
            "unresolved": list(unresolved_watch),
            "hits": watch_hits_map,
        },
        "same_file_hits": same_file_hits_map,
        "crash": {
            "summary": crash_summary,
            "fail_nth": fn_hit,
            "seed_verified": fuzz_res.get("crash_seed_verified"),
        },
        "diagnostics": {
            "param_audit": _strip_tag(fuzz_res.get("param_audit", ""), "[PARAM_AUDIT]"),
            "op_stats": _strip_tag(fuzz_res.get("op_stats", ""), "[OP_STATS]"),
            "stagnation_diag": _strip_tag(fuzz_res.get("stagnation_diag", ""), "[STAGNATION_DIAG]"),
            "regression_alerts": list(regression_alerts),
        },
    }
    if hyp_id:
        rec["hypothesis"] = {"id": hyp_id, "round": hyp_streak, "max_rounds": max_hyp_iters}

    refund_msg = _apply_other_crash_refund(state) if status == "OTHER_CRASH" else None
    fi_disable_msg = None
    if status == "OTHER_CRASH" and fn_hit > 0 and crash_summary:
        prev_fn_cs = str(state.get("last_fn_other_crash") or "")
        if prev_fn_cs == crash_summary:
            state["consec_fn_other_crash"] = int(state.get("consec_fn_other_crash", 1)) + 1
        else:
            state["last_fn_other_crash"] = crash_summary
            state["consec_fn_other_crash"] = 1
        if int(state["consec_fn_other_crash"]) >= 2 and bool(state.get("auto_fault_inject", True)):
            state["auto_fault_inject"] = False
            fi_disable_msg = (
                f"FAULT_INJECT_AUTO_DISABLED: same fail-nth={fn_hit} OTHER_CRASH repeated twice in a row; "
                "automatically disabled /proc/self/fail-nth for subsequent runs to sail past this sibling OOM crash."
            )
    else:
        state["consec_fn_other_crash"] = 0
    (priv_dir / f"iter_{iter_idx:02d}_result.json").write_text(
        json.dumps(rec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    if not (cancel_evt and cancel_evt.is_set()):
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    phase_tag = f"phase={phase_mode}" + (f":{refine_slot}" if refine_slot else "")
    lines_out = [
        f"=== RUN_POC ITERATION {iter_idx} / {state['max_exec_iters']} (mode=fast-fuzz, {phase_tag}, netns={use_netns}) ===",
        f"STATUS: {status}",
        (
            f"FAST_FUZZ_SUMMARY: execs={execs_n} rate={cur_rate:.1f}/s corpus={rec['fuzz']['corpus_size']} "
            f"target_pcs={init_t1}->{final_t1} watch_pcs={init_t2}->{final_t2} stop={stop_reason_str}"
        ),
    ]
    if refund_msg:
        lines_out.append(refund_msg)
    if fi_disable_msg:
        lines_out.append(fi_disable_msg)
    if hyp_pivot_msg:
        lines_out.append(hyp_pivot_msg)

    # Tier 1: Target coverage
    t_ranges = ann_target.get("hit_ranges") or ""
    t_range_s = f", lines={t_ranges}" if t_ranges else ""
    lines_out.append(
        f"TARGET_COVERAGE: {eff_func} = {ann_target['hit_pcs']}/{ann_target['total_pcs']} PCs "
        f"(best={state['best_target_pcs']}, union_lines={len(state.get('seen_target_lines') or [])}, new_lines={new_lines}{t_range_s})"
    )

    # Tier 2: LLM-selected Watch coverage summary (all functions, 1 line each)
    if ann_watch or unresolved_watch:
        lines_out.append("WATCH_SUMMARY (Tier-2 LLM-selected KCOV):")
        for aw in ann_watch:
            wf = aw["func"]
            hp, tp = int(aw["hit_pcs"]), int(aw["total_pcs"])
            d = watch_deltas.get(wf, 0)
            wr = aw.get("hit_ranges") or ""
            r_s = f", lines={wr}" if wr else ""
            d_str = f" (+{d} new{r_s})" if d > 0 else (" (not reached)" if hp == 0 else (f" ({r_s.lstrip(', ')})" if r_s else ""))
            lines_out.append(f"  - {wf} = {hp}/{tp} PCs{d_str}")
        if unresolved_watch:
            lines_out.append(
                f"  - WATCH_UNRESOLVED (inlined or not in vmlinux; pick outer non-inlined symbol): {', '.join(unresolved_watch)}"
            )
    else:
        lines_out.append(
            "WATCH_SUMMARY: (none specified — declare `/* Watch: fn1, fn2, ... */` at top of `poc.c`, up to 10 functions, to guide Tier-2 KCOV)"
        )

    # File-level report (purely informational 1-liner)
    if same_file_hits_list:
        sf_str = ", ".join(
            f"{fn}={cnt}/{tot}" if tot > 0 else f"{fn}={cnt}"
            for fn, cnt, tot in same_file_hits_list[:8]
        )
        lines_out.append(f"SAME_FILE_HIT (kernel_src/{target_path}): {sf_str}")
    elif target_path:
        lines_out.append(f"SAME_FILE_HIT (kernel_src/{target_path}): 0 PCs executed in target file.")

    # Concise stage directive (Phase-1 coverage-oriented vs setup repair)
    if status not in ("TARGET_CRASH_HIT", "VM_ERROR"):
        if status in ("SETUP_FAIL", "INIT_NO_KCOV", "INIT_TIMEOUT"):
            lines_out.append(
                "STAGE_DIRECTIVE: Initial execution failed before entering kernel KCOV (or timed out). "
                "Inspect FUZZ_STDERR / FUZZ_STDOUT / DMESG_NEW below and fix `la_setup_env()` / `LA_SEED_INIT`."
            )
        elif ann_target["hit_pcs"] == 0:
            if same_file_hits_list:
                lines_out.append(
                    f"STAGE_DIRECTIVE: `la_setup_env()` already reached `kernel_src/{target_path}` — keep setup, "
                    f"put the blocking upstream gate function(s) into `/* Watch: ... */`, and satisfy the precondition into `{eff_func}`."
                )
            else:
                lines_out.append(
                    f"STAGE_DIRECTIVE: 0 PCs in `{eff_func}` and `kernel_src/{target_path}` after 10s probe. "
                    "Fix `la_setup_env()` device/driver/protocol setup (check `./kquery vm_caps`, `./kquery config`, FUZZ_STDERR, DMESG_NEW) "
                    "and set `/* Watch: ... */` to the upstream entry/gate functions you expect to reach first."
                )
        elif phase_mode == "explore":
            if archived_slot:
                lines_out.append(
                    f"PORTFOLIO_ARCHIVED: saved as `harnesses/{archived_slot}_poc.c` "
                    f"(+{len(new_lines)} new union lines: {new_lines[:10]})."
                )
                lines_out.append(
                    "STAGE_DIRECTIVE (Phase-1 Coverage): Great progress — expand coverage across remaining `[MISS]` branches "
                    "in the target and key upstream/downstream `Watch` functions, keep throughput high, and update the top "
                    "`Target-Region` / `Potential-Issues` comments in `poc.c`."
                )
            else:
                lines_out.append(
                    "STAGE_DIRECTIVE (Phase-1 Coverage): 0 new target lines this round. "
                    "Compare `TARGET_HIT_REGIONS` / `WATCH_HIT_REGIONS` against full source to locate unreached branches, "
                    "prune `0/N` irrelevant Watch functions, add the downstream/upstream functions you want to expand next, "
                    "and adjust `poc.c` to unlock new paths."
                )
        elif phase_mode == "refine":
            hyp_tag = f"hypothesis={hyp_id} ({hyp_streak}/{max_hyp_iters})" if hyp_id else "bug-hunt"
            lines_out.append(
                f"STAGE_DIRECTIVE (Phase-2 Bug Hunt, {hyp_tag}): Do NOT chase unrelated coverage — "
                "focus strictly on triggering a real crash for the current hypothesis (keep rate high, align `/* Watch: ... */` "
                "with concurrent/lifecycle/downstream peers, or pivot to your next hypothesis if this one looks dead)."
            )

    for ra in regression_alerts:
        lines_out.append(ra)
    for lw in lint_warns:
        lines_out.append(f"LINT_WARN: {lw}")

    if stop_reason_str == "MAX_BUDGET_LOW_RATE":
        lines_out.append(
            f"LOW_THROUGHPUT_WARNING: hit hard max_budget cap after only {execs_n} execs ({cur_rate:.1f}/s). "
            "Move slow one-time setup into la_setup_env(), reduce sleep/usleep delays, and prune slow ops!"
        )
    if param_audit_line:
        lines_out.append(param_audit_line)
    op_stats_s = _strip_tag(fuzz_res.get("op_stats", ""), "[OP_STATS]")
    if op_stats_s:
        lines_out.append(f"OP_ATTRIBUTION: {op_stats_s}")
    top_seeds = fuzz_res.get("top_seeds") or []
    if top_seeds:
        lines_out.append("TOP_SEEDS_TRACE (same-source per-op snapshots; exact prep+race params):")
        for tl in top_seeds[:20]:
            lines_out.append(f"  {_strip_tag(tl, '[TOP_SEED]')}")
    stag_diag_s = _strip_tag(fuzz_res.get("stagnation_diag", ""), "[STAGNATION_DIAG]")
    if stag_diag_s:
        lines_out.append(f"STAGNATION_DIAG: {stag_diag_s}")
    if status != "TARGET_CRASH_HIT" and execs_n >= 200 and final_t1 <= init_t1 and ann_target["hit_pcs"] > 0:
        lines_out.append(
            "HINT: Fast mutator ran >=200 execs without increasing target PCs. "
            "Freeze `[ROUTING]` fields, prune `DEAD` ops, or unlock missing upstream fields/ops to cross `[MISS]` branches."
        )

    if crash_summary:
        lines_out.append(f"CRASH_SUMMARY: {crash_summary}")
    if status == "OTHER_CRASH":
        lines_out.append(
            f"INCIDENTAL_CRASH_NOTE: An unrelated kernel bug ({crash_summary or 'other crash'}) fired and was archived separately. "
            f"Do NOT stop — adjust your ops/setup/inputs to avoid triggering that crash before reaching `{eff_func}`."
        )
        if crash_block:
            lines_out.append("INCIDENTAL_CRASH_EXCERPT:")
            lines_out.append(crash_block[:1000])
    if status == "TARGET_CRASH_HIT":
        if fuzz_res.get("crash_seed"):
            lines_out.append(
                f"CRASH_SEED: archived (verified_replay={fuzz_res.get('crash_seed_verified')})"
            )
        lines_out.append("CRASH_REPORT:")
        lines_out.append((crash_block or "")[:2500])
        lines_out.append("Target crash reproduced and archived. Stop now and summarize.")
        return "\n".join(lines_out) + "\n"

    # Basic-block-expanded HIT REGIONS only (zero [MISS] noise!):
    # Target + EVERY hit Watch function (unchanged functions fold to 1 line on later iterations).
    if ann_target["hit_pcs"] == 0:
        if status == "OTHER_CRASH" and init_t1 > 0:
            lines_out.append("(Target PCs were not retrieved because the VM panicked after hitting Tier-1; avoid the incidental crash above.)")
        else:
            lines_out.append("(Target hit regions: 0 PCs hit in target function.)")
    elif ann_target.get("hit_regions"):
        if iter_idx == 1 or cur_lines != prev_iter_lines or new_lines:
            lines_out.append(
                f"\nTARGET_HIT_REGIONS ({eff_func} in kernel_src/{ann_target['file']}, "
                f"{ann_target['hit_pcs']}/{ann_target['total_pcs']} PCs, lines {ann_target.get('hit_ranges', '')}):"
            )
            lines_out.append(ann_target["hit_regions"])
        else:
            lines_out.append(
                f"\nTARGET_HIT_REGIONS ({eff_func}): unchanged from previous iteration (lines {ann_target.get('hit_ranges', '')})."
            )

    for aw in ann_watch:
        if int(aw["hit_pcs"]) <= 0 or not aw.get("hit_regions"):
            continue
        wf = aw["func"]
        prev_wl = set(prev_watch_lines.get(wf) or [])
        cur_wl = set(aw.get("hit_lines") or [])
        if iter_idx > 1 and prev_wl and cur_wl == prev_wl:
            lines_out.append(
                f"\nWATCH_HIT_REGIONS ({wf}): unchanged from previous iteration (lines {aw.get('hit_ranges', '')})."
            )
        else:
            lines_out.append(
                f"\nWATCH_HIT_REGIONS ({wf} in kernel_src/{aw['file']}, "
                f"{aw['hit_pcs']}/{aw['total_pcs']} PCs, lines {aw.get('hit_ranges', '')}):"
            )
            lines_out.append(aw["hit_regions"])

    if fuzz_res.get("stdout"):
        lines_out.append("\nFUZZ_STDOUT:")
        lines_out.append(str(fuzz_res["stdout"])[-1200:].rstrip())
    if fuzz_res.get("stderr"):
        lines_out.append("\nFUZZ_STDERR:")
        lines_out.append(str(fuzz_res["stderr"])[-800:].rstrip())
    if fuzz_res.get("dmesg_new"):
        lines_out.append("\nDMESG_NEW:")
        lines_out.append(str(fuzz_res["dmesg_new"])[-1400:].rstrip())

    if state["exec_iters"] >= state["max_exec_iters"]:
        lines_out.append("\nNOTE: Execution budget reached on this iteration. Next call will return BUDGET_EXHAUSTED.")

    return "\n".join(lines_out) + "\n"


def execute_run_poc_request(
    state_path: Path,
    vm: Optional[QemuVM] = None,
    repeat: int = 1,
    reboot: bool = False,
    cancel_evt: Optional[threading.Event] = None,
) -> str:
    """Execute one ./run_poc iteration strictly on the host and return formatted feedback text."""
    state = json.loads(state_path.read_text(encoding="utf-8"))
    ws_dir = Path(state["ws_dir"])
    priv_dir = Path(state["priv_dir"])
    poc_c = ws_dir / "poc.c"
    version = state["version"]
    target = state["target"]
    eff_func = state["eff_func"]
    close_funcs = state.get("close_funcs") or []
    repeat = max(1, min(10, int(repeat)))

    if state.get("hit_crash"):
        return (
            "STATUS: TARGET_CRASH_HIT\n"
            "Target crash was already achieved in this session. Stop and summarize.\n"
        )

    if state["exec_iters"] >= state["max_exec_iters"] or state["total_calls"] >= state["max_total_calls"]:
        return (
            f"=== RUN_POC BUDGET REACHED ({state['exec_iters']}/{state['max_exec_iters']} execs, "
            f"{state['total_calls']}/{state['max_total_calls']} calls) ===\n"
            "STATUS: BUDGET_EXHAUSTED\n"
            "Budget exhausted for this seed. Stop and summarize what was reached and what blocked the bug.\n"
        )

    if state.get("fast_fuzz"):
        return _execute_fast_fuzz_request(state, state_path, vm, cancel_evt=cancel_evt)

    state["total_calls"] += 1
    call_idx = state["total_calls"]

    if not poc_c.is_file():
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return "STATUS: COMPILE_ERR\nERROR: poc.c not found in workspace.\n"

    poc_sha256 = hashlib.sha256(poc_c.read_bytes()).hexdigest()
    prev_sha256 = str(state.get("last_exec_poc_sha256") or "")
    if prev_sha256 and poc_sha256 == prev_sha256 and not reboot and repeat == 1:
        if not (cancel_evt and cancel_evt.is_set()):
            state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return (
            f"=== RUN_POC CALL {call_idx}/{state['max_total_calls']} "
            f"(exec {state['exec_iters']}/{state['max_exec_iters']}) ===\n"
            "STATUS: NO_EDIT_ERR\n"
            "ERROR: `poc.c` is unchanged since the last run (did NOT consume an exec iteration). "
            "Edit `poc.c` before calling `./run_poc` again.\n"
        )

    shutil.copy2(poc_c, priv_dir / f"call_{call_idx:02d}_poc.c")

    out_bin = priv_dir / f"call_{call_idx:02d}_poc_bin"
    ok, mode, cerr = compile_poc(poc_c, ws_dir, out_bin)
    if not ok:
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return (
            f"=== RUN_POC CALL {call_idx}/{state['max_total_calls']} "
            f"(exec {state['exec_iters']}/{state['max_exec_iters']}) ===\n"
            "STATUS: COMPILE_ERR\n"
            "COMPILER_ERROR:\n"
            f"{cerr}\n"
        )

    state["exec_iters"] += 1
    state["last_exec_poc_sha256"] = poc_sha256
    iter_idx = state["exec_iters"]
    target_pats = load_target_crash_patterns(target, version=version)

    vm_sock = Path(state["vm_sock"]) if state.get("vm_sock") else None
    if vm is not None:
        res = vm.run_binary(
            bin_path=out_bin,
            target_func=eff_func,
            target_patterns=target_pats,
            timeout_sec=int(state.get("timeout_sec", 12)),
            repeat=repeat,
            reboot_after_run=bool(reboot),
        )
    elif vm_sock and vm_sock.exists():
        req = {
            "bin_path": str(out_bin),
            "target_func": eff_func,
            "target_patterns": target_pats,
            "timeout_sec": int(state.get("timeout_sec", 12)),
            "repeat": repeat,
            "reboot_after_run": bool(reboot),
        }
        res = run_via_daemon(vm_sock, req)
    else:
        tmp_vm = QemuVM(kernel=kernel_bzimage(version))
        try:
            res = tmp_vm.run_binary(
                bin_path=out_bin,
                target_func=eff_func,
                target_patterns=target_pats,
                timeout_sec=int(state.get("timeout_sec", 12)),
                repeat=repeat,
                reboot_after_run=True,
            )
        finally:
            tmp_vm.stop()

    try:
        out_bin.unlink()
    except OSError:
        pass

    pcs = res.get("pcs") or []
    syms = load_symbol_ranges(version)
    kcov_counts = load_kcov_counts(version)

    ann_target = annotate_function_coverage(
        eff_func,
        pcs,
        syms,
        kcov_counts,
        version=version,
        file_hint=state.get("target_path", ""),
    )
    ann_callers = []
    for cf in close_funcs[:2]:
        ann_callers.append(
            annotate_function_coverage(
                cf,
                pcs,
                syms,
                kcov_counts,
                version=version,
                max_lines=80,
            )
        )

    prev_seen = set(state.get("seen_target_lines") or [])
    prev_iter_lines = set(state.get("last_target_lines") or [])
    cur_lines = set(ann_target["hit_lines"])
    new_lines = sorted(cur_lines - prev_seen)
    state["seen_target_lines"] = sorted(prev_seen | cur_lines)
    state["last_target_lines"] = sorted(cur_lines)

    status = res.get("status", "VM_ERROR")
    improved, lost_lines, regression_alerts, _ = _update_best_and_detect_regression(
        state=state,
        poc_c=poc_c,
        ws_dir=ws_dir,
        priv_dir=priv_dir,
        iter_idx=iter_idx,
        ann_target=ann_target,
        new_lines=new_lines,
        status=status,
    )
    if status == "TARGET_CRASH_HIT":
        state["hit_crash"] = True
        shutil.copy2(poc_c, priv_dir / "hit_poc.c")
        (priv_dir / "crash_report.txt").write_text(
            res.get("crash_report") or res.get("dmesg_new") or "", encoding="utf-8"
        )

    untried_siblings, plateau_msg = _detect_untried_siblings_and_plateau(
        state=state,
        eff_func=eff_func,
        ann_target=ann_target,
        new_lines=new_lines,
        pcs=pcs,
        syms=syms,
        status=status,
    )

    rec = {
        "iter": iter_idx,
        "call": call_idx,
        "compile_mode": mode,
        "status": status,
        "exit_code": res.get("exit_code"),
        "target_hit_pcs": ann_target["hit_pcs"],
        "target_total_pcs": ann_target["total_pcs"],
        "target_hit_lines": ann_target["hit_lines"],
        "new_target_lines": new_lines,
        "lost_target_lines": lost_lines,
        "regression_alerts": regression_alerts,
        "untried_sibling_entries": untried_siblings,
        "coverage_plateau": bool(plateau_msg),
        "caller_hits": {ac["func"]: [ac["hit_pcs"], ac["total_pcs"]] for ac in ann_callers},
        "crash_summary": res.get("crash_summary", ""),
        "stdout": res.get("stdout", ""),
        "dmesg_new": res.get("dmesg_new", ""),
        "improved": improved,
    }
    ladder_lines, ladder_info = _build_stack_ladder_feedback(
        eff_func=eff_func,
        ann_target=ann_target,
        ann_callers=ann_callers,
        callpaths=state.get("callpaths") or [],
        pcs=pcs,
        syms=syms,
        kcov_counts=kcov_counts,
        version=version,
    )
    rec["stack_ladder"] = ladder_info
    refund_msg = _apply_other_crash_refund(state) if status == "OTHER_CRASH" else None
    (priv_dir / f"iter_{iter_idx:02d}_result.json").write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    if not (cancel_evt and cancel_evt.is_set()):
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    lines_out = [
        f"=== RUN_POC ITERATION {iter_idx} / {state['max_exec_iters']} (compile={mode}) ===",
        f"STATUS: {status}",
        f"EXIT_CODE: {res.get('exit_code')} (timed_out={res.get('timed_out', False)}, vm_restarted={res.get('vm_restarted', False)})",
        f"TARGET_COVERAGE: {eff_func} = {ann_target['hit_pcs']}/{ann_target['total_pcs']} PCs (best={state['best_target_pcs']}, new_lines={new_lines})",
    ]
    if refund_msg:
        lines_out.append(refund_msg)
    for ra in regression_alerts:
        lines_out.append(ra)
    for ac in ann_callers:
        lines_out.append(f"CALLER_COVERAGE: {ac['func']} = {ac['hit_pcs']}/{ac['total_pcs']} PCs")
    lines_out.extend(ladder_lines)
    if untried_siblings and ann_target["hit_pcs"] > 0:
        lines_out.append(f"UNTRIED_SIBLING_ENTRIES (0 PC hit so far): {', '.join(untried_siblings)}")
    if plateau_msg:
        lines_out.append(plateau_msg)

    if res.get("crash_summary"):
        lines_out.append(f"CRASH_SUMMARY: {res['crash_summary']}")
    if status == "TARGET_CRASH_HIT":
        lines_out.append("CRASH_REPORT:")
        lines_out.append((res.get("crash_report") or "")[:2500])
        lines_out.append("Target crash reproduced and archived. Stop now and summarize.")
        return "\n".join(lines_out) + "\n"

    if ann_target["hit_pcs"] == 0:
        lines_out.append("(Target source unchanged: 0 PCs hit; refer to task.md.)")
        for ac in ann_callers:
            if ac["hit_pcs"] > 0 and ac.get("annotated_source"):
                lines_out.append(f"\nCALLER_SOURCE ({ac['func']} in kernel_src/{ac['file']}):")
                lines_out.append(ac["annotated_source"])
    elif ann_target.get("annotated_source"):
        if iter_idx == 1 or cur_lines != prev_iter_lines or new_lines:
            lines_out.append(f"\nTARGET_SOURCE (kernel_src/{ann_target['file']}):")
            lines_out.append(ann_target["annotated_source"])
        else:
            lines_out.append(
                f"\nTARGET_SOURCE: unchanged from previous iteration (hit_lines={ann_target['hit_lines']})."
            )

    if res.get("stdout"):
        lines_out.append("\nSTDOUT / CHK_ERRNO:")
        lines_out.append(res["stdout"][-1800:].rstrip())
    if res.get("stderr"):
        lines_out.append("\nSTDERR:")
        lines_out.append(res["stderr"][-800:].rstrip())
    if res.get("dmesg_new"):
        lines_out.append("\nDMESG_NEW:")
        lines_out.append(res["dmesg_new"][-1800:].rstrip())

    if state["exec_iters"] >= state["max_exec_iters"]:
        lines_out.append("\nNOTE: Execution budget reached on this iteration. Next call will return BUDGET_EXHAUSTED.")

    return "\n".join(lines_out) + "\n"


class RunPocDaemon:
    """Host-side Unix-socket server allowing sandboxed ./run_poc to run without seeing host paths."""

    def __init__(self, sock_path: Path, state_path: Path, vm: QemuVM):
        self.sock_path = sock_path
        self.state_path = state_path
        self.vm = vm
        self._stop_evt = threading.Event()
        self._srv: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._stat_lock = threading.Lock()
        self._busy = False
        self._busy_since = 0.0
        self._total_busy_sec = 0.0
        self._other_crash_refunds = 0

    def is_busy(self) -> bool:
        with self._stat_lock:
            return self._busy

    def total_busy_sec(self) -> float:
        with self._stat_lock:
            extra = (time.monotonic() - self._busy_since) if self._busy else 0.0
            return self._total_busy_sec + max(0.0, extra)

    def other_crash_refunds(self) -> int:
        with self._stat_lock:
            return self._other_crash_refunds

    def sync_refunds_from_state(self) -> int:
        val = 0
        try:
            if self.state_path.is_file():
                val = int(json.loads(self.state_path.read_text(encoding="utf-8")).get("other_crash_refunds", 0))
        except Exception:
            val = 0
        with self._stat_lock:
            self._other_crash_refunds = val
        return val

    def recycle_vm(self) -> bool:
        """Safely recycle the shared QemuVM while holding the request lock (no race with in-flight ./run_poc)."""
        with self._lock:
            if self.vm is None:
                return False
            return bool(self.vm.start())

    def start(self):
        if self.sock_path.exists():
            self.sock_path.unlink()
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        self._srv.listen(4)
        self._srv.settimeout(0.5)
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def _serve_loop(self):
        assert self._srv is not None
        while not self._stop_evt.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    data = b""
                    while True:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                    req = json.loads(data.decode("utf-8")) if data else {}
                    with self._lock:
                        with self._stat_lock:
                            self._busy = True
                            self._busy_since = time.monotonic()
                        try:
                            out = execute_run_poc_request(
                                state_path=self.state_path,
                                vm=self.vm,
                                repeat=int(req.get("repeat", 1)),
                                reboot=bool(req.get("reboot", False)),
                                cancel_evt=self._stop_evt,
                            )
                        finally:
                            ref_val = 0
                            try:
                                if self.state_path.is_file():
                                    ref_val = int(
                                        json.loads(self.state_path.read_text(encoding="utf-8")).get("other_crash_refunds", 0)
                                    )
                            except Exception:
                                ref_val = 0
                            with self._stat_lock:
                                self._total_busy_sec += max(0.0, time.monotonic() - self._busy_since)
                                self._busy = False
                                self._busy_since = 0.0
                                self._other_crash_refunds = ref_val
                    conn.sendall(out.encode("utf-8"))
                except Exception as e:
                    try:
                        conn.sendall(f"STATUS: VM_ERROR\nERROR: {e}\n".encode("utf-8"))
                    except Exception:
                        pass

    def stop(self):
        self._stop_evt.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except Exception:
                pass
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=8)
            if self._thread.is_alive() and self.vm is not None:
                # Force-unblock any stuck in-flight VM/ssh execution before returning
                try:
                    self.vm.stop()
                except Exception:
                    pass
                self._thread.join(timeout=8)
            self._thread = None
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass


def main():
    ap = argparse.ArgumentParser(description="Compile and run poc.c inside isolated QEMU VM.")
    ap.add_argument("--state", type=Path, required=True, help="Private session_state.json path")
    ap.add_argument("--repeat", type=int, default=1, help="Repeat run_poc() N times (1..10)")
    ap.add_argument("--reboot", action="store_true", help="Force VM recycle after this run")
    args = ap.parse_args()
    out = execute_run_poc_request(state_path=args.state, vm=None, repeat=args.repeat, reboot=args.reboot)
    print(out, end="")


if __name__ == "__main__":
    main()
