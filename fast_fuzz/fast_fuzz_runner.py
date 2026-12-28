#!/usr/bin/env python3
"""Host-side runner for zero-Syzkaller Target-Scoped KCOV fast fuzzing.

Two-stage flow reusing existing QemuVM & kcov_mapper:
  1. build_target_ranges(): export Tier-1 (target) + Tier-2 (1-hop callers/callees) [lo, hi) from vmlinux.
  2. compile_fuzz_bin(): statically link harness_fuzz.c + fast_mutator.c (no syzlang/Syzkaller).
  3. run_smoke_gate(): run `fuzz_bin --smoke` (1s Reachability Gate: PASS_TIER1 / PASS_TIER2 / FAIL).
  4. run_fast_fuzz(): run `fuzz_bin --fuzz --trace-inputs` while streaming last_input & monitoring serial crashes.
"""

import argparse
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Deque, Dict, List, Optional, Tuple

FAST_FUZZ_DIR = Path(__file__).resolve().parent
LLM_ASSIST_DIR = FAST_FUZZ_DIR.parent
if str(LLM_ASSIST_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_ASSIST_DIR))

from config import (
    DEFAULT_IMAGE,
    DEFAULT_SSHKEY,
    DEFAULT_VERSION,
    PROJECT,
    kernel_bzimage,
)

HARNESS_DIR = LLM_ASSIST_DIR / "harness"
from kcov_mapper import annotate_function_coverage, load_kcov_counts, load_symbol_ranges, resolve_symbol_range
from qemu_runner import (
    QemuVM,
    analyze_console_crash,
    extract_dmesg_delta,
    load_target_crash_patterns,
    scp_from_guest,
    scp_to_guest,
    ssh_base_args,
    ssh_exec,
)

SMOKE_RE = re.compile(
    r"\[SMOKE\]\s+tier1_pcs=(\d+)\s+tier2_pcs=(\d+)\s+total_raw=(\d+)\s+gate=(\S+)"
)
INIT_EXEC_RE = re.compile(
    r"\[INIT_EXEC\]\s+tier1_pcs=(\d+)\s+tier2_pcs=(\d+)\s+total_raw=(\d+)\s+probe=(\d+)"
)
DONE_RE = re.compile(
    r"\[FUZZ_DONE\]\s+reason=(\S+)\s+execs=(\d+)\s+elapsed=([\d.]+)\s+rate=([\d.]+)\s+"
    r"tier1_pcs=(\d+)\s+tier2_pcs=(\d+)\s+corpus=(\d+)"
)


_NOISY_CALLEES = {
    "kfree", "kmalloc", "kzalloc", "kvfree", "kvmalloc", "kmem_cache_alloc", "kmem_cache_free",
    "__kmalloc", "__kmalloc_node", "__kmalloc_noprof", "printk", "_printk", "__warn_printk",
    "mutex_lock", "mutex_unlock", "spin_lock", "spin_unlock", "spin_lock_irqsave",
    "spin_unlock_irqrestore", "_raw_spin_lock", "_raw_spin_unlock", "_raw_spin_lock_bh",
    "_raw_spin_unlock_bh", "rcu_read_lock", "rcu_read_unlock", "call_rcu", "synchronize_rcu",
    "schedule", "__schedule", "cond_resched", "memcpy", "memset", "memmove", "memcmp",
    "strlen", "strcmp", "strncmp", "snprintf", "vsnprintf", "copy_from_user", "copy_to_user",
    "_copy_from_user", "_copy_to_user", "__check_object_size", "kfree_skb_reason", "consume_skb",
}
_NOISY_CALLEE_PREFIXES = ("__kasan_", "kasan_", "__ubsan_", "trace_", "__trace_", "lockdep_", "__sanitizer_")


def _is_noisy_callee(fn: str) -> bool:
    return not fn or fn in _NOISY_CALLEES or fn.startswith(_NOISY_CALLEE_PREFIXES)


def _load_callgraph_callees(
    target_func: str, version: str = DEFAULT_VERSION, max_callees: int = 24
) -> List[str]:
    """Load 1-hop downstream callees of target_func (Tier-2: direct target execution extensions)."""
    cg_dir = PROJECT / "data" / f"linux-{version}" / "callgraph"
    out: List[str] = []
    seen = {target_func}
    callees_p = cg_dir / "callees.index.json"
    if not callees_p.is_file():
        return out
    try:
        idx = json.loads(callees_p.read_text(encoding="utf-8"))
        for item in idx.get(target_func) or []:
            cands: List[str] = []
            if isinstance(item, str):
                cands.append(item)
            elif isinstance(item, dict):
                for k in ("called", "direct", "indirect"):
                    for fn in item.get(k) or []:
                        cands.append(str(fn))
            for fn in cands:
                if fn and fn not in seen and not _is_noisy_callee(fn):
                    seen.add(fn)
                    out.append(fn)
                    if len(out) >= max_callees:
                        return out
    except Exception:
        pass
    return out


def _load_callgraph_callers(
    target_func: str, version: str = DEFAULT_VERSION, max_callers: int = 24
) -> List[str]:
    """Load 1-hop upstream callers of target_func (Tier-3: pre-target reachability ladder only)."""
    cg_dir = PROJECT / "data" / f"linux-{version}" / "callgraph"
    out: List[str] = []
    seen = {target_func}
    callers_p = cg_dir / "callers.index.json"
    if not callers_p.is_file():
        return out
    try:
        idx = json.loads(callers_p.read_text(encoding="utf-8"))
        for item in idx.get(target_func) or []:
            fn = item if isinstance(item, str) else str(item.get("function") or item.get("name") or "")
            if fn and fn not in seen:
                seen.add(fn)
                out.append(fn)
                if len(out) >= max_callers:
                    return out
    except Exception:
        pass
    return out


def build_target_ranges(
    target_func: str,
    out_path: Path,
    version: str = DEFAULT_VERSION,
    watch_funcs: Optional[List[str]] = None,
    extra_neighbors: Optional[List[str]] = None,
    ladder_funcs: Optional[List[str]] = None,
    max_watch: int = 10,
    max_neighbors: int = 10,
    max_ladder: int = 0,
    file_hint: str = "",
) -> dict:
    """Write pure 2-tier `tier lo_hex hi_hex name` ranges:
    Tier 1 = target_func, Tier 2 = LLM-selected Watch functions (up to max_watch).
    """
    _ = (ladder_funcs, max_ladder)
    syms = load_symbol_ranges(version)
    if target_func not in syms:
        raise KeyError(f"target symbol '{target_func}' not found in vmlinux ({version})")

    cap = max(0, int(max_watch if watch_funcs is not None else max_neighbors))
    lines = ["# tier lo hi name (1=target, 2=llm_watch)"]
    t_lo, t_hi = resolve_symbol_range(target_func, syms, version=version, file_hint=file_hint)
    lines.append(f"1 {t_lo:x} {t_hi:x} {target_func}")
    used = {target_func}

    req_list: List[str] = []
    for fn in (watch_funcs if watch_funcs is not None else (extra_neighbors or [])):
        fn_s = str(fn or "").strip()
        if fn_s and fn_s not in req_list:
            req_list.append(fn_s)

    resolved_watch: List[str] = []
    unresolved_watch: List[str] = []
    for fn in req_list:
        if fn in used:
            continue
        if fn not in syms:
            unresolved_watch.append(fn)
            continue
        if len(resolved_watch) >= cap:
            break
        lo, hi = resolve_symbol_range(fn, syms, version=version, file_hint=file_hint)
        lines.append(f"2 {lo:x} {hi:x} {fn}")
        used.add(fn)
        resolved_watch.append(fn)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "tier1": 1,
        "tier2": len(resolved_watch),
        "resolved_watch": resolved_watch,
        "unresolved_watch": unresolved_watch,
    }


_BWRAP_GCC_AVAILABLE: Optional[bool] = None
_INCLUDE_DIRECTIVE_RE = re.compile(r"^\s*#\s*(include_next|include)\b(.*)$", re.MULTILINE)
_LITERAL_INCLUDE_RE = re.compile(r'^\s*[<"]([^>"]+)[>"]\s*$')


def check_unsafe_includes_text(src: str) -> List[str]:
    """Strictly validate #include directives (after joining backslash continuations & stripping comments).

    Blocks:
      - `#include_next`
      - computed/macro includes (`#define P "..."` + `#include P`)
      - absolute paths (`/etc/...`), parent traversal (`..`), or backslashes
    """
    joined = re.sub(r"\\\r?\n", "", src or "")
    clean = re.sub(r"/\*.*?\*/", "", joined, flags=re.DOTALL)
    clean = re.sub(r"//[^\n]*", "", clean)
    bad: List[str] = []
    for m in _INCLUDE_DIRECTIVE_RE.finditer(clean):
        kw = m.group(1)
        rest = m.group(2).strip()
        if kw == "include_next":
            bad.append("Forbidden `#include_next` directive: blocked for sandbox isolation.")
            continue
        lm = _LITERAL_INCLUDE_RE.match(rest)
        if not lm:
            bad.append(
                f"Forbidden non-literal `#include {rest[:60]}`: macro/computed #include is blocked for sandbox isolation."
            )
            continue
        inc = lm.group(1).strip()
        if inc.startswith("/") or ".." in Path(inc).parts or "\\" in inc:
            bad.append(
                f"Forbidden #include path `{inc}`: absolute paths and `..` traversal are blocked for sandbox isolation."
            )
    return bad


def _probe_bwrap_for_gcc() -> bool:
    global _BWRAP_GCC_AVAILABLE
    if _BWRAP_GCC_AVAILABLE is not None:
        return _BWRAP_GCC_AVAILABLE
    if not shutil.which("bwrap"):
        _BWRAP_GCC_AVAILABLE = False
        return False
    try:
        r = subprocess.run(
            ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--", "/bin/true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        _BWRAP_GCC_AVAILABLE = (r.returncode == 0)
    except Exception:
        _BWRAP_GCC_AVAILABLE = False
    return _BWRAP_GCC_AVAILABLE


def wrap_gcc_with_bwrap(
    gcc_cmd: List[str],
    ro_dirs: List[Path],
    rw_dirs: List[Path],
) -> List[str]:
    """Run gcc inside a bubblewrap namespace that masks $HOME and host project tree."""
    if not _probe_bwrap_for_gcc():
        return gcc_cmd
    cmd: List[str] = [
        "bwrap",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
    ]
    masked: List[str] = []
    home_s = os.environ.get("HOME", "")
    if home_s and Path(home_s).is_dir() and home_s != "/":
        cmd.extend(["--tmpfs", home_s])
        masked.append(home_s)
    proj_parent = str(PROJECT.parent.resolve())
    if proj_parent != "/" and not any(proj_parent == m or proj_parent.startswith(m + "/") for m in masked):
        cmd.extend(["--tmpfs", proj_parent])
        masked.append(proj_parent)
    seen_ro = set()
    for d in ro_dirs:
        p = str(d.resolve())
        if p not in seen_ro and d.exists():
            seen_ro.add(p)
            cmd.extend(["--ro-bind", p, p])
    seen_rw = set()
    for d in rw_dirs:
        p = str(d.resolve())
        if p not in seen_rw:
            d.mkdir(parents=True, exist_ok=True)
            seen_rw.add(p)
            cmd.extend(["--bind", p, p])
    cmd.extend(["--die-with-parent", "--"])
    cmd.extend(gcc_cmd)
    return cmd


def compile_fuzz_bin(
    harness_c: Path,
    out_bin: Path,
    extra_include: Optional[Path] = None,
) -> Tuple[bool, str]:
    """Statically compile harness_fuzz.c + fast_mutator.c inside a sandboxed gcc namespace."""
    src = harness_c.read_text(encoding="utf-8", errors="ignore")
    inc_errs = check_unsafe_includes_text(src)
    if inc_errs:
        return False, "\n".join(inc_errs)

    mutator_c = FAST_FUZZ_DIR / "fast_mutator.c"
    inc_flags = [f"-I{HARNESS_DIR}", f"-I{FAST_FUZZ_DIR}"]
    ro_dirs: List[Path] = [HARNESS_DIR, FAST_FUZZ_DIR, harness_c.resolve().parent]
    if extra_include is not None:
        inc_flags.insert(0, f"-I{extra_include}")
        ro_dirs.append(extra_include.resolve())
    gcc_cmd = [
        "gcc",
        "-O1",
        "-pthread",
        "-static",
        "-DLA_NO_KCOV_MAIN",
    ] + inc_flags + [
        str(harness_c.resolve()),
        str(mutator_c.resolve()),
        "-o",
        str(out_bin.resolve()),
    ]
    cmd = wrap_gcc_with_bwrap(gcc_cmd, ro_dirs=ro_dirs, rw_dirs=[out_bin.resolve().parent])
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=45)
    if r.returncode != 0:
        return False, (r.stderr or r.stdout)[-2500:]
    return True, ""


def _read_guest_pcs(vm: QemuVM, remote_path: str = "/tmp/hit_pcs.txt") -> List[int]:
    pcs: List[int] = []
    with tempfile.NamedTemporaryFile(prefix="ff_pcs_", suffix=".txt", delete=False) as tf:
        local_p = Path(tf.name)
    try:
        if scp_from_guest(remote_path, local_p, vm.port, vm.sshkey, timeout=8):
            for ln in local_p.read_text(encoding="utf-8", errors="ignore").splitlines():
                ln = ln.strip()
                if ln.startswith("0x"):
                    try:
                        pcs.append(int(ln, 16))
                    except ValueError:
                        pass
    finally:
        try:
            local_p.unlink()
        except OSError:
            pass
    return pcs


def run_smoke_gate(
    vm: QemuVM,
    fuzz_bin: Path,
    ranges_file: Path,
    target_func: str,
    version: str = DEFAULT_VERSION,
    setup_in_child: bool = False,
    usb_remote: bool = False,
    use_netns: bool = False,
    per_exec_netns: bool = False,
    timeout_sec: int = 12,
) -> dict:
    """Phase-1 Reachability Gate: run initial seed once and classify PASS_TIER1/PASS_TIER2/FAIL."""
    if not vm.ensure_ready():
        return {"status": "VM_ERROR", "gate": "FAIL", "error": "VM not ready"}

    banner = f"===LLM_FAST_SMOKE_{uuid.uuid4().hex[:8]}==="
    start_idx = vm.console_len()
    ssh_exec(
        f"echo '{banner}' > /dev/kmsg || true; rm -f /tmp/fuzz_bin /tmp/target_ranges.txt /tmp/hit_pcs.txt /tmp/smoke_raw_pcs.txt",
        vm.port,
        vm.sshkey,
        timeout=6,
    )
    if not scp_to_guest(fuzz_bin, "/tmp/fuzz_bin", vm.port, vm.sshkey, timeout=20):
        return {"status": "VM_ERROR", "gate": "FAIL", "error": "scp fuzz_bin failed"}
    if not scp_to_guest(ranges_file, "/tmp/target_ranges.txt", vm.port, vm.sshkey, timeout=10):
        return {"status": "VM_ERROR", "gate": "FAIL", "error": "scp ranges failed"}

    flags = [
        "--smoke",
        "--ranges", "/tmp/target_ranges.txt",
        "--pcs-out", "/tmp/hit_pcs.txt",
        "--smoke-raw-pcs", "/tmp/smoke_raw_pcs.txt",
    ]
    if setup_in_child:
        flags.append("--setup-in-child")
    if usb_remote:
        flags.append("--usb-remote")
    if per_exec_netns:
        flags.append("--per-exec-netns")
    elif use_netns:
        flags.append("--netns")

    cmd = f"chmod +x /tmp/fuzz_bin && timeout -k 3 {timeout_sec} /tmp/fuzz_bin {' '.join(flags)}"
    stdout_s = ""
    stderr_s = ""
    try:
        r = ssh_exec(cmd, vm.port, vm.sshkey, timeout=timeout_sec + 8)
        stdout_s = r.stdout.decode("utf-8", errors="ignore")
        stderr_s = r.stderr.decode("utf-8", errors="ignore")
    except subprocess.TimeoutExpired as e:
        stdout_s = (e.stdout or b"").decode("utf-8", errors="ignore")
        stderr_s = (e.stderr or b"").decode("utf-8", errors="ignore")

    time.sleep(0.4)
    console_raw = vm.console_since(start_idx)
    b_idx = console_raw.find(banner)
    console_delta = console_raw[b_idx + len(banner):] if b_idx != -1 else console_raw
    target_pats = load_target_crash_patterns(target_func, version=version)
    crash_kind, crash_summary, crash_block = analyze_console_crash(
        console_delta, target_func, target_patterns=target_pats
    )

    pcs = _read_guest_pcs(vm) if vm.is_alive() else []
    raw_pcs = _read_guest_pcs(vm, "/tmp/smoke_raw_pcs.txt") if vm.is_alive() else []
    m = SMOKE_RE.search(stdout_s)
    tier1_pcs = int(m.group(1)) if m else 0
    tier2_pcs = int(m.group(2)) if m else 0
    gate = m.group(4) if m else "FAIL"

    syms = load_symbol_ranges(version)
    kcounts = load_kcov_counts(version)
    cov = annotate_function_coverage(target_func, pcs, syms, kcounts, version=version)

    return {
        "status": "TARGET_CRASH_HIT" if crash_kind == "target_crash" else (
            "OTHER_CRASH" if crash_kind == "other_crash" else "SMOKE_DONE"
        ),
        "gate": gate,
        "tier1_pcs": tier1_pcs,
        "tier2_pcs": tier2_pcs,
        "pcs": pcs,
        "raw_pcs": raw_pcs,
        "crash_summary": crash_summary,
        "crash_block": crash_block,
        "dmesg_new": extract_dmesg_delta(console_delta),
        "coverage": cov,
        "stdout": stdout_s[-2000:],
        "stderr": stderr_s[-1000:],
    }


def _verify_crash_seed_replay(
    vm: QemuVM,
    fuzz_bin: Path,
    target_func: str,
    recent_inputs: List[Tuple[int, str, int]],
    max_checks: int = 6,
    use_netns: bool = False,
    per_exec_netns: bool = False,
    setup_in_child: bool = False,
    target_patterns: Optional[List[str]] = None,
) -> Optional[Tuple[int, bytes, int]]:
    """Best-effort replay of recent inputs (newest first) to pinpoint the exact crashing seed."""
    if not recent_inputs:
        return None

    def _prep_guest() -> bool:
        if not vm.ensure_ready():
            return False
        if not scp_to_guest(fuzz_bin, "/tmp/fuzz_bin", vm.port, vm.sshkey, timeout=20):
            return False
        ssh_exec("chmod +x /tmp/fuzz_bin", vm.port, vm.sshkey, timeout=6)
        return True

    if not _prep_guest():
        return None

    for exec_id, hex_s, fail_nth in reversed(recent_inputs[-max_checks:]):
        try:
            raw = bytes.fromhex(hex_s)
        except ValueError:
            continue
        if not vm.is_alive():
            if not vm.start() or not _prep_guest():
                return None
        with tempfile.NamedTemporaryFile(prefix="ff_rep_", suffix=".bin", delete=False) as tf:
            local_seed = Path(tf.name)
            tf.write(raw)
        try:
            if not scp_to_guest(local_seed, "/tmp/replay.bin", vm.port, vm.sshkey, timeout=8):
                continue
        finally:
            try:
                local_seed.unlink()
            except OSError:
                pass

        banner = f"===LLM_FAST_REPLAY_{uuid.uuid4().hex[:8]}==="
        start_idx = vm.console_len()
        try:
            ssh_exec(f"echo '{banner}' > /dev/kmsg || true", vm.port, vm.sshkey, timeout=5)
            netns_flag = " --per-exec-netns" if per_exec_netns else (" --netns" if use_netns else "")
            sic_flag = " --setup-in-child" if setup_in_child else ""
            fn_flag = f" --fail-nth {fail_nth}" if fail_nth > 0 else ""
            ssh_exec(
                f"timeout -k 2 4 /tmp/fuzz_bin --replay /tmp/replay.bin{netns_flag}{sic_flag}{fn_flag}",
                vm.port,
                vm.sshkey,
                timeout=8,
            )
        except Exception:
            pass
        time.sleep(0.35)
        console_raw = vm.console_since(start_idx)
        b_idx = console_raw.find(banner)
        console_delta = console_raw[b_idx + len(banner):] if b_idx != -1 else console_raw
        ck, _, _ = analyze_console_crash(console_delta, target_func, target_patterns=target_patterns)
        if ck == "target_crash":
            return exec_id, raw, fail_nth
        if ck == "other_crash" or not vm.is_alive():
            # Recycle VM before testing next candidate so stale state/console never leaks across checks
            if not vm.start() or not _prep_guest():
                return None
    return None


def _write_compact_fast_fuzz_json(out_dir: Path, result: dict) -> None:
    """Serialize clean, human-readable fast_fuzz_result.json (omitting huge raw PC arrays & source blobs)."""
    compact = {
        "target": result.get("target", ""),
        "status": result.get("status", ""),
        "stop_reason": result.get("stop_reason", ""),
        "execs": int(result.get("execs", max(0, int(result.get("last_exec_id", 0))))),
        "elapsed_sec": float(result.get("elapsed_sec", 0.0)),
        "rate_eps": float(result.get("rate_eps", 0.0)),
        "corpus_size": int(result.get("corpus_size", 0)),
        "init_tier1_pcs": int(result.get("init_tier1_pcs", 0)),
        "init_tier2_pcs": int(result.get("init_tier2_pcs", 0)),
        "tier1_pcs": int(result.get("tier1_pcs", 0)),
        "tier2_pcs": int(result.get("tier2_pcs", 0)),
        "hit_pcs_count": len(result.get("pcs") or []),
        "crash_summary": result.get("crash_summary", ""),
        "crash_fail_nth": int(result.get("crash_fail_nth") or 0),
        "crash_seed": result.get("crash_seed", ""),
        "crash_seed_verified": result.get("crash_seed_verified"),
        "param_audit": result.get("param_audit", ""),
        "op_stats": result.get("op_stats", ""),
        "stagnation_diag": result.get("stagnation_diag", ""),
        "top_seeds": result.get("top_seeds") or [],
        "progress_tail": result.get("progress_tail") or [],
    }
    if result.get("error"):
        compact["error"] = result["error"]
    (out_dir / "fast_fuzz_result.json").write_text(
        json.dumps(compact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def run_fast_fuzz(
    vm: QemuVM,
    fuzz_bin: Path,
    ranges_file: Path,
    target_func: str,
    out_dir: Path,
    version: str = DEFAULT_VERSION,
    dict_file: Optional[Path] = None,
    budget_sec: int = 60,
    probe_budget_sec: int = 10,
    min_execs: int = 0,
    max_budget_sec: int = 0,
    max_execs: int = 10000,
    stagnate_execs: int = 1500,
    stagnate_sec: int = 45,
    setup_in_child: bool = False,
    usb_remote: bool = False,
    use_netns: bool = False,
    per_exec_netns: bool = False,
    fault_inject: bool = True,
    race_focus: bool = False,
) -> dict:
    """Unified Fast-Track Execution: exec=0 initial probe + adaptive fast mutation + serial crash watch."""
    out_dir.mkdir(parents=True, exist_ok=True)
    target_pats = load_target_crash_patterns(target_func, version=version)

    def _vm_err(msg: str) -> dict:
        err_res = {
            "target": target_func,
            "status": "VM_ERROR",
            "stop_reason": "VM_ERROR",
            "error": msg,
            "crash_summary": "",
            "last_exec_id": -1,
            "init_tier1_pcs": 0,
            "init_tier2_pcs": 0,
            "init_raw_total": 0,
            "progress_tail": [],
            "op_stats": "",
            "top_seeds": [],
            "stagnation_diag": "",
            "param_audit": "",
            "stdout": "",
            "stderr": msg,
            "dmesg_new": "",
            "pcs": [],
            "raw_pcs": [],
        }
        _write_compact_fast_fuzz_json(out_dir, err_res)
        return err_res

    if not vm.ensure_ready():
        return _vm_err("VM not ready")

    banner = f"===LLM_FAST_FUZZ_{uuid.uuid4().hex[:8]}==="
    start_idx = vm.console_len()
    ssh_exec(
        f"echo '{banner}' > /dev/kmsg || true; rm -rf /tmp/fuzz_bin /tmp/target_ranges.txt /tmp/target_dict.txt /tmp/hit_pcs.txt /tmp/smoke_raw_pcs.txt /tmp/corpus",
        vm.port,
        vm.sshkey,
        timeout=6,
    )
    if not scp_to_guest(fuzz_bin, "/tmp/fuzz_bin", vm.port, vm.sshkey, timeout=20):
        return _vm_err("scp fuzz_bin failed")
    if not scp_to_guest(ranges_file, "/tmp/target_ranges.txt", vm.port, vm.sshkey, timeout=10):
        return _vm_err("scp ranges failed")

    has_dict = False
    if dict_file is not None and dict_file.is_file():
        has_dict = scp_to_guest(dict_file, "/tmp/target_dict.txt", vm.port, vm.sshkey, timeout=10)

    eff_max_budget = (
        (max_budget_sec if max_budget_sec > budget_sec else max(budget_sec * 3, 300))
        if min_execs > 0
        else budget_sec
    )
    flags = [
        "--fuzz",
        "--ranges", "/tmp/target_ranges.txt",
        "--pcs-out", "/tmp/hit_pcs.txt",
        "--smoke-raw-pcs", "/tmp/smoke_raw_pcs.txt",
        "--corpus-dir", "/tmp/corpus",
        "--budget", str(budget_sec),
        "--max-execs", str(max_execs),
        "--stagnate-execs", str(stagnate_execs),
        "--stagnate-sec", str(stagnate_sec),
        "--trace-inputs",
    ]
    if probe_budget_sec > 0:
        flags.extend(["--probe-budget", str(probe_budget_sec)])
    if min_execs > 0:
        flags.extend(["--min-execs", str(min_execs), "--max-budget", str(eff_max_budget)])
    if has_dict:
        flags.extend(["--dict", "/tmp/target_dict.txt"])
    if setup_in_child:
        flags.append("--setup-in-child")
    if usb_remote:
        flags.append("--usb-remote")
    if per_exec_netns:
        flags.append("--per-exec-netns")
    elif use_netns:
        flags.append("--netns")
    if fault_inject:
        flags.append("--fault-inject")
    else:
        flags.append("--no-fault-inject")
    if race_focus:
        flags.append("--race-focus")

    guest_timeout = eff_max_budget + 20
    remote_cmd = f"chmod +x /tmp/fuzz_bin && timeout -k 3 {guest_timeout} /tmp/fuzz_bin {' '.join(flags)}"
    ssh_cmd = ["ssh"] + ssh_base_args(vm.port, vm.sshkey) + ["root@127.0.0.1", remote_cmd]
    proc = subprocess.Popen(
        ssh_cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="ignore",
        bufsize=1,
    )

    recent_inputs: Deque[Tuple[int, str, int]] = collections.deque(maxlen=16)
    recent_probes: Deque[Tuple[int, str, int]] = collections.deque(maxlen=8)
    state = {
        "last_exec_id": -1,
        "last_input_hex": "",
        "last_fail_nth": 0,
        "init_tier1_pcs": 0,
        "init_tier2_pcs": 0,
        "init_raw_total": 0,
        "init_probe": 0,
        "progress_lines": [],
        "user_stdout": [],
        "stderr_chunks": [],
        "op_stats": "",
        "top_seeds": [],
        "stagnation_diag": "",
        "param_audit": "",
        "done_match": None,
    }
    lock = threading.Lock()

    def _reader():
        assert proc.stdout is not None
        for raw in proc.stdout:
            ln = raw.rstrip("\r\n")
            if ln.startswith("INPUT "):
                parts = ln.split()
                if len(parts) >= 3:
                    fn_val = 0
                    if len(parts) >= 4 and parts[3].startswith("FN="):
                        try:
                            fn_val = int(parts[3][3:])
                        except ValueError:
                            fn_val = 0
                    with lock:
                        eid = state["last_exec_id"]
                        try:
                            eid = int(parts[1])
                            state["last_exec_id"] = eid
                        except ValueError:
                            pass
                        state["last_input_hex"] = parts[2]
                        state["last_fail_nth"] = fn_val
                        recent_inputs.append((eid, parts[2], fn_val))
            elif ln.startswith("PROBE "):
                parts = ln.split()
                if len(parts) >= 2:
                    with lock:
                        recent_probes.append((0, parts[1], 0))
            elif ln.startswith("[INIT_EXEC]"):
                im = INIT_EXEC_RE.search(ln)
                with lock:
                    state["progress_lines"].append(ln)
                    if im:
                        state["init_tier1_pcs"] = int(im.group(1))
                        state["init_tier2_pcs"] = int(im.group(2))
                        state["init_raw_total"] = int(im.group(3))
                        state["init_probe"] = int(im.group(4))
            elif ln.startswith("[OP_STATS]"):
                with lock:
                    state["op_stats"] = ln
            elif ln.startswith("[TOP_SEED]"):
                with lock:
                    if len(state["top_seeds"]) < 24:
                        state["top_seeds"].append(ln)
            elif ln.startswith("[STAGNATION_DIAG]"):
                with lock:
                    state["stagnation_diag"] = ln
            elif ln.startswith("[PARAM_AUDIT]"):
                with lock:
                    state["param_audit"] = ln
            elif ln.startswith("[FUZZ"):
                with lock:
                    state["progress_lines"].append(ln)
                    m = DONE_RE.search(ln)
                    if m:
                        state["done_match"] = m
            else:
                with lock:
                    if len(state["user_stdout"]) < 80:
                        state["user_stdout"].append(ln)

    def _err_reader():
        assert proc.stderr is not None
        total = 0
        for raw in proc.stderr:
            if total < 8192:
                with lock:
                    state["stderr_chunks"].append(raw)
                total += len(raw)

    t_reader = threading.Thread(target=_reader, daemon=True)
    t_err = threading.Thread(target=_err_reader, daemon=True)
    t_reader.start()
    t_err.start()

    crash_kind = "none"
    crash_summary = ""
    crash_block = ""
    deadline = time.time() + eff_max_budget + 25
    forced_stop = False

    while proc.poll() is None:
        console_raw = vm.console_since(start_idx)
        b_idx = console_raw.find(banner)
        console_delta = console_raw[b_idx + len(banner):] if b_idx != -1 else console_raw
        ck, cs, cb = analyze_console_crash(console_delta, target_func, target_patterns=target_pats)
        if ck != "none":
            crash_kind, crash_summary, crash_block = ck, cs, cb
            proc.terminate()
            forced_stop = True
            break
        if time.time() > deadline or not vm.is_alive():
            proc.terminate()
            forced_stop = True
            break
        time.sleep(0.25)

    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    t_reader.join(timeout=2)
    t_err.join(timeout=1)

    if forced_stop and crash_kind == "none" and vm.is_alive():
        try:
            ssh_exec("pkill -9 -x fuzz_bin || true", vm.port, vm.sshkey, timeout=5)
        except Exception:
            pass

    # Final serial re-read: wait briefly so any in-flight Call Trace / KASAN
    # Allocated/Freed sections finish flushing over ttyS0 before classifying.
    time.sleep(0.9 if crash_kind != "none" else 0.4)
    console_raw = vm.console_since(start_idx)
    b_idx = console_raw.find(banner)
    console_delta = console_raw[b_idx + len(banner):] if b_idx != -1 else console_raw
    f_ck, f_cs, f_cb = analyze_console_crash(
        console_delta, target_func, target_patterns=target_pats
    )
    if f_ck != "none":
        crash_kind, crash_summary, crash_block = f_ck, f_cs, f_cb

    stderr_str = "".join(state["stderr_chunks"]).strip()
    stdout_str = "\n".join(state["user_stdout"]).strip()
    dmesg_new = extract_dmesg_delta(console_delta)

    result: dict = {
        "target": target_func,
        "status": "TARGET_CRASH_HIT" if crash_kind == "target_crash" else (
            "OTHER_CRASH" if crash_kind == "other_crash" else "FUZZ_DONE"
        ),
        "returncode": proc.returncode,
        "crash_summary": crash_summary,
        "last_exec_id": state["last_exec_id"],
        "init_tier1_pcs": state["init_tier1_pcs"],
        "init_tier2_pcs": state["init_tier2_pcs"],
        "init_raw_total": state["init_raw_total"],
        "init_probe": bool(state["init_probe"]),
        "progress_tail": state["progress_lines"][-20:],
        "op_stats": state["op_stats"],
        "top_seeds": state["top_seeds"],
        "stagnation_diag": state["stagnation_diag"],
        "param_audit": state["param_audit"],
        "stdout": stdout_str[-2000:],
        "stderr": stderr_str[-1500:],
        "dmesg_new": dmesg_new,
    }

    if state["done_match"]:
        m = state["done_match"]
        result.update({
            "stop_reason": m.group(1),
            "execs": int(m.group(2)),
            "elapsed_sec": float(m.group(3)),
            "rate_eps": float(m.group(4)),
            "tier1_pcs": int(m.group(5)),
            "tier2_pcs": int(m.group(6)),
            "corpus_size": int(m.group(7)),
        })
    elif crash_kind == "none":
        result["stop_reason"] = "SETUP_FAIL" if proc.returncode not in (0, None) else "INCOMPLETE"

    if crash_kind != "none":
        (out_dir / "crash_report.txt").write_text(crash_block, encoding="utf-8")
        result["crash_block"] = crash_block
        result["pcs"] = []
        result["raw_pcs"] = []
        vm.start()
        verified = None
        if crash_kind == "target_crash" and recent_inputs:
            verified = _verify_crash_seed_replay(
                vm,
                fuzz_bin,
                target_func,
                list(recent_inputs),
                max_checks=6,
                use_netns=use_netns,
                per_exec_netns=per_exec_netns,
                setup_in_child=setup_in_child,
                target_patterns=target_pats,
            )
            if verified is not None:
                vm.start()
        if crash_kind == "target_crash" and verified is None and recent_probes:
            verified = _verify_crash_seed_replay(
                vm,
                fuzz_bin,
                target_func,
                list(recent_probes),
                max_checks=4,
                use_netns=use_netns,
                per_exec_netns=per_exec_netns,
                setup_in_child=setup_in_child,
                target_patterns=target_pats,
            )
            if verified is not None:
                vm.start()
        if verified is not None:
            v_eid, v_bytes, v_fn = verified
            seed_path = out_dir / "crash_seed.bin"
            seed_path.write_bytes(v_bytes)
            result["crash_seed"] = str(seed_path)
            result["crash_seed_verified"] = True
            result["crash_seed_exec_id"] = v_eid
            result["crash_fail_nth"] = v_fn
        elif state["last_input_hex"]:
            try:
                seed_bytes = bytes.fromhex(state["last_input_hex"])
                seed_path = out_dir / "crash_seed.bin"
                seed_path.write_bytes(seed_bytes)
                result["crash_seed"] = str(seed_path)
                result["crash_seed_verified"] = False
                result["crash_fail_nth"] = state["last_fail_nth"]
            except ValueError:
                pass
    else:
        pcs = _read_guest_pcs(vm, "/tmp/hit_pcs.txt") if vm.is_alive() else []
        raw_pcs = _read_guest_pcs(vm, "/tmp/smoke_raw_pcs.txt") if vm.is_alive() else []
        result["pcs"] = pcs
        result["raw_pcs"] = raw_pcs
        if pcs:
            (out_dir / "hit_pcs.txt").write_text(
                "\n".join(f"0x{pc:016x}" for pc in pcs) + "\n", encoding="utf-8"
            )

    _write_compact_fast_fuzz_json(out_dir, result)
    return result


def main():
    ap = argparse.ArgumentParser(description="Standalone Target-Scoped KCOV Fast-Fuzz Runner (MVP)")
    ap.add_argument("--target", required=True, help="Target kernel function name")
    ap.add_argument("--harness", required=True, help="Path to harness_fuzz.c")
    ap.add_argument("--out-dir", required=True, help="Directory for compiled binary, ranges, and outputs")
    ap.add_argument("--version", default=DEFAULT_VERSION)
    ap.add_argument("--dict", default="", help="Optional target integer dictionary file")
    ap.add_argument("--budget", type=int, default=60)
    ap.add_argument("--max-execs", type=int, default=10000)
    ap.add_argument("--stagnate-execs", type=int, default=1500)
    ap.add_argument("--stagnate-sec", type=int, default=45)
    ap.add_argument("--allow-tier2-gate", action="store_true", help="Proceed to --fuzz on PASS_TIER2 as well")
    ap.add_argument("--setup-in-child", action="store_true")
    ap.add_argument("--usb-remote", action="store_true")
    ap.add_argument("--netns", action="store_true", help="Isolate each child in fresh CLONE_NEWNET")
    ap.add_argument("--compile-only", action="store_true", help="Only generate ranges + compile fuzz_bin")
    args = ap.parse_args()

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    ranges_file = out_dir / "target_ranges.txt"
    fuzz_bin = out_dir / "fuzz_bin"

    rcount = build_target_ranges(args.target, ranges_file, version=args.version)
    print(f"[fast_fuzz] ranges written: {ranges_file} (tier1={rcount['tier1']}, tier2={rcount['tier2']})")

    ok, err = compile_fuzz_bin(Path(args.harness).resolve(), fuzz_bin)
    if not ok:
        print(f"[fast_fuzz] compile failed:\n{err}", file=sys.stderr)
        sys.exit(1)
    print(f"[fast_fuzz] compiled: {fuzz_bin}")
    if args.compile_only:
        return

    vm = QemuVM(kernel=kernel_bzimage(args.version), image=DEFAULT_IMAGE, sshkey=DEFAULT_SSHKEY)
    try:
        smoke = run_smoke_gate(
            vm, fuzz_bin, ranges_file, args.target,
            version=args.version,
            setup_in_child=args.setup_in_child,
            usb_remote=args.usb_remote,
            use_netns=args.netns,
        )
        print(
            f"[fast_fuzz] smoke: status={smoke['status']} gate={smoke['gate']} "
            f"tier1_pcs={smoke.get('tier1_pcs', 0)} tier2_pcs={smoke.get('tier2_pcs', 0)}"
        )
        if smoke["status"] == "TARGET_CRASH_HIT":
            print("[fast_fuzz] hit target crash on initial seed!")
            return
        allowed = {"PASS_TIER1"} | ({"PASS_TIER2"} if args.allow_tier2_gate else set())
        if smoke["gate"] not in allowed:
            print("[fast_fuzz] reachability gate FAILED -> return to LLM to repair harness_fuzz.c")
            return

        res = run_fast_fuzz(
            vm, fuzz_bin, ranges_file, args.target, out_dir,
            version=args.version,
            dict_file=Path(args.dict).resolve() if args.dict else None,
            budget_sec=args.budget,
            max_execs=args.max_execs,
            stagnate_execs=args.stagnate_execs,
            stagnate_sec=args.stagnate_sec,
            setup_in_child=args.setup_in_child,
            usb_remote=args.usb_remote,
            use_netns=args.netns,
        )
        print(f"[fast_fuzz] done: status={res['status']} execs={res.get('execs', res.get('last_exec_id'))}")
    finally:
        vm.stop()


if __name__ == "__main__":
    main()
