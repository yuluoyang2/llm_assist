#!/usr/bin/env python3
"""Main orchestrator driving OS-isolated (bwrap) OpenCode + isolated QEMU refinement sessions.

Modes:
  1. Direct / Pilot mode (single target, optional .syz seed file):
     python3 llm_assist/orchestrator.py --target __rate_control_send_low --no-seed
     python3 llm_assist/orchestrator.py --target u32_change --seed /path/to/seed.syz

  2. Live Syzkaller bypass mode (monitors /directed?format=json after warmup):
     python3 llm_assist/orchestrator.py --target __rate_control_send_low \
       --http http://127.0.0.1:56741 --warmup 1800 --interval 900

  3. Dry-run workspace check (builds isolated workspace + opencode.json without booting QEMU/OpenCode):
     python3 llm_assist/orchestrator.py --target __rate_control_send_low --dry-run
"""

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import List, Optional

from config import (
    DEFAULT_AGENT_TIMEOUT_SEC,
    DEFAULT_MAX_EXEC_ITERS,
    DEFAULT_MAX_TOTAL_CALLS,
    DEFAULT_POC_TIMEOUT_SEC,
    DEFAULT_SEED_INTERVAL_SEC,
    DEFAULT_VERSION,
    DEFAULT_WARMUP_SEC,
    PROJECT,
    kernel_bzimage,
    kernel_src_dir,
)
from kquery_service import KQueryDaemon, KQueryService
from qemu_runner import QemuVM, load_target_crash_patterns
from run_poc_cli import RunPocDaemon
from seed_prep import convert_syz_to_c, wrap_prog2c_with_kcov
from watcher import DirectedSeedWatcher, should_skip_target
from workspace import create_isolated_workspace, load_target_metadata

DEFAULT_PROMPT_ENHANCED = (
    "Read task.md first, then strictly follow AGENTS.md: use the pre-extracted context in task.md "
    "(and ./kquery for any extra kernel symbols/structs/macros/ops/callgraph; fall back to kernel_src/ only when needed) "
    "to quickly write poc.c and iteratively execute ./run_poc until STATUS is TARGET_CRASH_HIT or BUDGET_EXHAUSTED."
)
DEFAULT_PROMPT_FAST_FUZZ = (
    "Read task.md first, then strictly follow AGENTS.md (Phase 1 — Coverage & Region Exploration): "
    "your primary goal is to MAXIMIZE COVERAGE of the target function and its key upstream/downstream functions "
    "with a clean, high-throughput parameterized harness in poc.c (deterministic la_setup_env, <=4 OPS, restrained LA_*). "
    "Use the native MCP tools `la_kernel_lookup` / `la_kernel_search` / `la_kernel_snippet` for kernel source lookups "
    "(you can call multiple `la_kernel_lookup` tools in parallel; keep lookups tight, <=6 between `la_run_poc` runs). "
    "Use dynamic 2-tier KCOV by declaring `/* Watch: fn1, fn2, ... */` (up to 10 kernel functions, freely chosen/updated "
    "from the candidate menu in task.md or from source you query): while target=0 watch the blocking upstream gate "
    "functions, and once target is reached swap Watch to relevant downstream/related functions and drop 0/N dead ones. "
    "Before every `la_run_poc`, maintain the structured top comment block in poc.c (`Watch`, `Target-Region`, "
    "`Setup-And-Ops`, and `Potential-Issues` noting any suspicious races/UAF/bounds/error-path bugs you spot in that "
    "region). Iteratively refine poc.c and call `la_run_poc` until STATUS is TARGET_CRASH_HIT or BUDGET_EXHAUSTED."
)
DEFAULT_PROMPT_REFINE_TMPL = (
    "Phase 1 (coverage exploration) is COMPLETE. You are now in **Phase 2 (Bug Hunting & Crash Triggering)** "
    "inside the SAME session — you have **{refine_iters} new `la_run_poc` iterations** (60s full stress each, "
    "coverage-stagnation early stop is DISABLED, and narrowing coverage to focus on one bug path is ALLOWED).\n\n"
    "Available Phase-1 harnesses in your workspace (freely inspect/copy any of them as your starting point, or edit `poc.c` directly): {harnesses_list}.\n\n"
    "Follow this disciplined workflow:\n"
    "1. **Audit-First (3 Concrete Hypotheses)**: Based on the kernel source you already queried and the `Potential-Issues` "
    "you noted in Phase 1, briefly list **up to 3 concrete crash hypotheses (`H1`, `H2`, `H3`)** — for each, state the "
    "trigger mechanism (UAF/race, OOB, NPD, error/OOM rollback, WARN/BUG), the exact concurrent/downstream/lifecycle "
    "functions involved, and which Phase-1 harness best fits as the base.\n"
    "2. **Test Fast with Dual-Track Plan Hints (`LA_HINT_*`)**: Do at most **4–6 targeted `la_kernel_lookup`/`la_kernel_search` calls** before each `la_run_poc` "
    "(do NOT waste think time scanning unrelated files). Do NOT cram all 3 hypotheses into one bloated/slow `poc.c`. "
    "Keep clean atomic ops (`2–4` ops in `OPS[]`) by default so the mutator can still explore unexpected state orders, and declare **one optional plan hint macro** at file scope for your active hypothesis:\n"
    "   - `LA_HINT_SEQ(0, 1, 2);` — lock an exact ordered call chain (1–6 op indices);\n"
    "   - `LA_HINT_RACE(0, 1);` — lock a 2-thread concurrent pair;\n"
    "   - `LA_HINT_PREP_RACE(0, 1, 2);` (or 2 prep ops: `LA_HINT_PREP_RACE(0, 1, 2, 3);`) — lock prep step(s) followed by a concurrent pair.\n"
    "   When `LA_HINT_*` is declared, `fast_mutator` automatically allocates **50% of runs** to order-locked parameter/jitter/`fail-nth` mutation on your exact plan and **50%** to free multi-op/mode exploration. "
    "If a tight multi-step flow must share local variables/fds or a micro-window race (`#include \"race_helper.h\"` `la_race_run()` with `rounds <= 8`), you may also include a composite `op_pipeline` alongside (or instead of) atomic ops. "
    "Mark the active hypothesis in the top comment (`/* Hypothesis: H1 - ... */`), set `/* Watch: ... */` to the "
    "companion concurrent/lifecycle/downstream functions for THAT hypothesis, keep execution throughput high, and call `la_run_poc`.\n"
    "3. **Pivot & Revise Dynamically**: Spend **at most {max_hyp_iters} iterations** on any single hypothesis (or pivot earlier if it "
    "clearly looks dead; `la_run_poc` will emit `HYPOTHESIS_PIVOT_REQUIRED` at the limit). Your initial list is NOT fixed — "
    "revise or replace remaining hypotheses (e.g. `H2`/`H3`/`H4`) at any time if runtime feedback or source inspection reveals a stronger bug lead. "
    "Stop immediately on `TARGET_CRASH_HIT` or `BUDGET_EXHAUSTED`."
)
DEFAULT_PROMPT_MINIMAL = (
    "Read task.md first, then strictly follow AGENTS.md to iteratively inspect kernel_src/, "
    "refine poc.c, and execute ./run_poc until STATUS is TARGET_CRASH_HIT or BUDGET_EXHAUSTED."
)
RATE_LIMIT_EXIT_CODE = 75


def detect_rate_limit(events_log: Path, stderr_log: Optional[Path] = None) -> tuple:
    """Inspect agent_events.jsonl (and optional stderr_log) for provider quota/rate-limit (HTTP 429) errors."""
    if events_log.is_file():
        try:
            for ln in events_log.read_text(encoding="utf-8", errors="ignore").splitlines():
                if '"type":"error"' not in ln and '"type": "error"' not in ln:
                    continue
                try:
                    obj = json.loads(ln)
                except Exception:
                    continue
                if obj.get("type") != "error":
                    continue
                err = obj.get("error") or {}
                etype = str(err.get("type") or "")
                msg = str(err.get("message") or "")
                status = err.get("status")
                low = (etype + " " + msg).lower()
                if status == 429 or "go-limit" in low or "usage limit" in low or "rate limit" in low:
                    return True, (msg or etype or "HTTP 429 rate/usage limit reached")[:240]
        except Exception:
            pass
    if stderr_log is not None and stderr_log.is_file():
        try:
            stxt = stderr_log.read_text(encoding="utf-8", errors="ignore")
            low = stxt.lower()
            if "429" in low and ("rate limit" in low or "usage limit" in low or "go-limit" in low or "too many requests" in low):
                return True, stxt.strip().splitlines()[-1][:240]
        except Exception:
            pass
    return False, ""


def probe_bwrap() -> bool:
    """Return True if bubblewrap (bwrap) can create an isolated mount namespace on this host."""
    if not shutil.which("bwrap"):
        return False
    try:
        r = subprocess.run(
            ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return r.returncode == 0
    except Exception:
        return False


def extract_opencode_session_id(events_log: Path) -> str:
    """Extract OpenCode sessionID (e.g. 'ses_...') from a Phase-1 agent_events.jsonl log."""
    if not events_log.is_file():
        return ""
    try:
        with open(events_log, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if '"sessionID"' not in line:
                    continue
                obj = json.loads(line)
                sid = str(obj.get("sessionID") or "").strip()
                if sid:
                    return sid
    except Exception:
        pass
    return ""


def build_agent_cmd(agent_bin: str, model: str, prompt: str, resume_session_id: str = "") -> List[str]:
    """Probe opencode subcommand flags and construct a standalone headless run command."""
    run_help = ""
    top_help = ""
    try:
        run_help = subprocess.run(
            [agent_bin, "run", "--help"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=5
        ).stdout
    except Exception:
        pass
    try:
        top_help = subprocess.run(
            [agent_bin, "--help"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=5
        ).stdout
    except Exception:
        pass

    cmd = [agent_bin]
    # Prefer standalone private server so opencode NEVER connects to a host background service
    standalone_after_run = "--standalone" in run_help
    standalone_before_run = (not standalone_after_run) and ("--standalone" in top_help)
    if standalone_before_run:
        # Verify top-level --standalone works together with `run --help`
        try:
            chk = subprocess.run(
                [agent_bin, "--standalone", "run", "--help"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            if chk.returncode == 0:
                cmd.append("--standalone")
        except Exception:
            pass

    cmd.append("run")
    if standalone_after_run:
        cmd.append("--standalone")
    if resume_session_id and ("--session" in run_help or "-s " in run_help or not run_help):
        cmd.extend(["--session", resume_session_id])
    if "--format" in run_help or not run_help:
        cmd.extend(["--format", "json"])
    if model and ("--model" in run_help or "-m " in run_help or not run_help):
        cmd.extend(["--model", model])
    cmd.append(prompt)
    return cmd


def wrap_with_bwrap(
    inner_cmd: List[str],
    ws_dir: Path,
    sock_dir: Path,
    version: str,
    bind_kernel_src: bool = False,
) -> List[str]:
    """Wrap agent command in bubblewrap so host syzbot/analysis/experiments are physically hidden."""
    ksrc = kernel_src_dir(version).resolve()
    home = Path.home()
    fuzz_root = PROJECT.parent.resolve()  # /home/lab420/Documents/fuzz

    bcmd = [
        "bwrap",
        "--die-with-parent",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        "--tmpfs", "/run/user",
        # Mask the user's home directory and host fuzz tree completely, then selectively re-bind OpenCode config
        "--tmpfs", str(home),
        "--tmpfs", str(fuzz_root),
    ]

    # Bind writable runtime/config/cache directories OpenCode needs to operate
    for rel in (
        ".opencode",
        ".config/opencode",
        ".local/share/opencode",
        ".local/state/opencode",
        ".cache/opencode",
    ):
        p = home / rel
        if p.exists():
            bcmd.extend(["--bind", str(p), str(p)])

    # Bind ONLY our isolated workspace (rw) and run_poc/kquery socket dir.
    # Only bind read-only kernel_src inside workspace when kquery is disabled (minimal-context mode);
    # otherwise all kernel-source inspection is enforced through bounded `./kquery`.
    bcmd.extend(["--bind", str(ws_dir), str(ws_dir)])
    if bind_kernel_src:
        bcmd.extend(["--ro-bind", str(ksrc), str(ws_dir / "kernel_src")])
    bcmd.extend([
        "--bind", str(sock_dir), str(sock_dir),
        "--chdir", str(ws_dir),
        "--",
    ])
    bcmd.extend(inner_cmd)
    return bcmd


def run_round0_baseline(
    raw_c_text: str,
    target_func: str,
    version: str,
    vm: QemuVM,
    timeout_sec: int,
) -> Optional[dict]:
    """Compile and run syz-prog2c seed wrapped with KCOV to obtain Round-0 baseline feedback."""
    with tempfile.TemporaryDirectory(prefix="llm_r0_") as td:
        tdp = Path(td)
        c_file = tdp / "r0.c"
        bin_file = tdp / "r0_bin"
        c_file.write_text(wrap_prog2c_with_kcov(raw_c_text), encoding="utf-8")
        compiled = False
        for extra in (["-static"], []):
            r = subprocess.run(
                ["gcc", "-O1", "-pthread", "-w", str(c_file), "-o", str(bin_file)] + extra,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )
            if r.returncode == 0 and bin_file.is_file():
                compiled = True
                break
        if not compiled:
            return None
        return vm.run_binary(
            bin_path=bin_file,
            target_func=target_func,
            target_patterns=load_target_crash_patterns(target_func, version=version),
            timeout_sec=timeout_sec,
            repeat=1,
            reboot_after_run=False,
        )


def invoke_agent(
    ws_dir: Path,
    priv_dir: Path,
    sock_dir: Optional[Path],
    version: str,
    use_bwrap: bool,
    agent_bin: str,
    model: str,
    agent_timeout: int,
    prompt: str,
    daemon: Optional[RunPocDaemon] = None,
    hard_timeout: Optional[int] = None,
    log_prefix: str = "agent",
    resume_session_id: str = "",
    bind_kernel_src: bool = False,
) -> dict:
    """Launch OpenCode headless inside the isolated workspace (with bwrap when available).

    Dual-clock timeout:
      - `agent_timeout` strictly budgets LLM thinking/reasoning time (paused while
        host-side `./run_poc` compiles/boots/fuzzes inside `daemon`).
      - `hard_timeout` is an outer wall-clock safety cap against unexpected hangs.
    """
    inner_cmd = build_agent_cmd(agent_bin, model, prompt, resume_session_id=resume_session_id)
    if use_bwrap and sock_dir is not None:
        cmd = wrap_with_bwrap(
            inner_cmd, ws_dir=ws_dir, sock_dir=sock_dir, version=version, bind_kernel_src=bind_kernel_src
        )
        run_cwd = None  # --chdir inside bwrap handles cwd
    else:
        cmd = inner_cmd
        run_cwd = str(ws_dir)

    out_log = priv_dir / f"{log_prefix}_events.jsonl"
    err_log = priv_dir / f"{log_prefix}_stderr.log"
    env = os.environ.copy()
    env["PWD"] = str(ws_dir)
    env.pop("OPENCODE_SERVER", None)
    env.pop("OPENCODE_SERVER_URL", None)

    eff_hard_timeout = hard_timeout if (hard_timeout and hard_timeout > agent_timeout) else max(agent_timeout * 3, agent_timeout + 900)
    busy_base = daemon.total_busy_sec() if daemon is not None else 0.0
    t0 = time.monotonic()
    timed_out = False
    timeout_reason = ""
    rc = -1
    with open(out_log, "wb") as fout, open(err_log, "wb") as ferr:
        proc = subprocess.Popen(
            cmd,
            cwd=run_cwd,
            env=env,
            stdout=fout,
            stderr=ferr,
            start_new_session=True,
        )
        try:
            while True:
                ret = proc.poll()
                if ret is not None:
                    rc = ret
                    break
                wall = time.monotonic() - t0
                busy = daemon.is_busy() if daemon is not None else False
                run_poc_sec = max(0.0, (daemon.total_busy_sec() - busy_base)) if daemon is not None else 0.0
                llm_think_sec = max(0.0, wall - run_poc_sec)
                refunds = daemon.other_crash_refunds() if daemon is not None else 0
                eff_agent_timeout = agent_timeout + min(2, refunds) * 60
                cur_hard_timeout = eff_hard_timeout + refunds * 450
                if (not busy) and llm_think_sec >= eff_agent_timeout:
                    timed_out = True
                    timeout_reason = f"llm_think_timeout({llm_think_sec:.1f}s>={eff_agent_timeout}s)"
                elif wall >= cur_hard_timeout:
                    timed_out = True
                    timeout_reason = f"hard_wall_timeout({wall:.1f}s>={cur_hard_timeout}s)"
                if timed_out:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except OSError:
                            pass
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            pass
                    break
                time.sleep(0.4)
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass

    wall_total = time.monotonic() - t0
    run_poc_total = max(0.0, (daemon.total_busy_sec() - busy_base)) if daemon is not None else 0.0
    llm_think_total = max(0.0, wall_total - run_poc_total)
    rate_limited, rl_msg = detect_rate_limit(out_log, err_log)
    return {
        "bwrap": use_bwrap,
        "cmd": " ".join(shlex.quote(x) for x in cmd),
        "returncode": rc,
        "timed_out": timed_out,
        "timeout_reason": timeout_reason,
        "rate_limited": rate_limited,
        "rate_limit_msg": rl_msg,
        "elapsed_sec": round(wall_total, 1),
        "llm_think_sec": round(llm_think_total, 1),
        "run_poc_sec": round(run_poc_total, 1),
        "events_log": str(out_log),
        "stderr_log": str(err_log),
    }


def _extract_poc_header_note_and_ops(poc_path: Path) -> tuple:
    """Extract concise top block-comment summary and OPS[] names from a Phase-1 poc.c."""
    if not poc_path.is_file():
        return "", []
    txt = poc_path.read_text(encoding="utf-8", errors="ignore")
    note = ""
    m_hdr = re.match(r"\s*/\*(.*?)\*/", txt, flags=re.DOTALL)
    if m_hdr:
        note_lines = []
        for raw_ln in m_hdr.group(1).splitlines():
            ln = raw_ln.strip().lstrip("*").strip()
            if not ln:
                continue
            note_lines.append(ln)
            if len(note_lines) >= 4:
                break
        note = " | ".join(note_lines)[:320]
    ops: List[str] = []
    m_ops = re.search(r"\bOPS\s*\[\s*\]\s*=\s*\{([^}]*)\}", txt, flags=re.DOTALL)
    if m_ops:
        for tok in m_ops.group(1).split(","):
            name = tok.strip()
            if name and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
                ops.append(name)
    return note, ops


def _summarize_phase1_history(priv_dir: Path) -> List[str]:
    """Build compact institutional memory of Phase-1 Explorer iterations to prevent repeating dead ends."""
    out: List[str] = []
    for ir in sorted(priv_dir.glob("iter_*_result.json")):
        try:
            rec = json.loads(ir.read_text(encoding="utf-8"))
        except Exception:
            continue
        phase_s = str(rec.get("phase") or rec.get("phase_mode") or "explore")
        if phase_s not in ("", "explore", "single"):
            continue
        it = int(rec.get("iter", 0))
        call_i = int(rec.get("call", it))
        tgt = rec.get("target") if isinstance(rec.get("target"), dict) else {}
        fzz = rec.get("fuzz") if isinstance(rec.get("fuzz"), dict) else {}
        pcs = int(tgt.get("hit_pcs", rec.get("target_hit_pcs", 0)))
        tot = int(tgt.get("total_pcs", rec.get("target_total_pcs", 0)))
        rate = float(fzz.get("rate_eps", rec.get("fuzz_rate_eps", 0.0)))
        new_l = tgt.get("new_lines") if "new_lines" in tgt else (rec.get("new_target_lines") or [])
        slot_tag = f" [archived={rec['archived_slot']}]" if rec.get("archived_slot") else ""
        note, ops = _extract_poc_header_note_and_ops(priv_dir / f"call_{call_i:02d}_poc.c")
        ops_s = ",".join(ops[:4]) if ops else "?"
        line = (
            f"- **iter {it:02d}**{slot_tag}: `{rec.get('status')}` "
            f"pcs={pcs}/{tot} rate={rate:.1f}/s new_lines={len(new_l)} ops=`[{ops_s}]`"
        )
        if note:
            line += f" — {note}"
        out.append(line)
    return out


def _write_refine_task_md(
    ws_dir: Path,
    priv_dir: Path,
    target_func: str,
    target_path: str,
    slot_entry: dict,
    refine_iters: int,
    scenario_lines: Optional[List[str]] = None,
    kquery_svc: Optional[KQueryService] = None,
) -> Path:
    """Write a focused, self-contained refine_task.md with pre-packed source & Phase-1 history."""
    slot = slot_entry.get("slot") or "h01"
    callees = slot_entry.get("hit_callees") or []
    callee_str = ", ".join(f"{c[0]}({c[1]}/{c[2]})" for c in callees[:8]) or "(none recorded)"
    tot_pcs = slot_entry.get("total_pcs", "?")
    lines = [
        f"# Phase-2 Harness Refinement Brief: `{slot}` -> `{target_func}` (`kernel_src/{target_path}`)",
        "",
        "## Pre-loaded Harness Snapshot (`poc.c` / read-only backup `best_poc.c`)",
        f"- **Slot**: `{slot}` (archived at Explorer iter {slot_entry.get('iter')})",
        f"- **Baseline target coverage**: `{slot_entry.get('hit_pcs', 0)}/{tot_pcs}` PCs | hit_lines: `{slot_entry.get('hit_lines') or []}`",
        f"- **New union lines contributed by this slot**: `{slot_entry.get('new_union_lines') or []}`",
        f"- **Baseline fast-fuzz throughput**: `{slot_entry.get('rate_eps', 0.0)}/s`",
        f"- **Downstream callees hit (L3)**: {callee_str}",
        f"- **Refinement exec budget**: `{refine_iters}` `./run_poc` iterations (baseline already measured — **must edit `poc.c` before calling `./run_poc`**)",
    ]
    if slot_entry.get("param_audit"):
        lines.append(f"- **Previous PARAM_AUDIT**: `{slot_entry['param_audit']}`")
    if slot_entry.get("op_stats"):
        lines.append(f"- **Previous OP_STATS**: `{slot_entry['op_stats']}`")
    if slot_entry.get("stagnation_diag"):
        lines.append(f"- **Previous STAGNATION_DIAG**: `{slot_entry['stagnation_diag']}`")
    if scenario_lines:
        lines.append("")
        lines.append("## Auto-Detected Vulnerability Scenarios for This Target")
        for sl in scenario_lines[:5]:
            lines.append(f"- {sl}")

    ann_src = slot_entry.get("annotated_source") or ""
    if ann_src:
        lines.append("")
        lines.append(f"## Target Source Annotated for `{slot}` (`[HIT ]` vs `[MISS]`)")
        lines.append("```c")
        lines.append(ann_src.rstrip())
        lines.append("```")
    frontier = slot_entry.get("frontier_branches") or []
    if frontier:
        lines.append("")
        lines.append("## Immediate Unreached Frontier Branches Next to `[HIT ]`")
        lines.append("```c")
        lines.extend(str(f) for f in frontier[:6])
        lines.append("```")

    p1_hist = _summarize_phase1_history(priv_dir)
    if p1_hist:
        lines.append("")
        lines.append("## Phase-1 Explorer History (What Already Ran — Do NOT Repeat Dead Ends)")
        lines.extend(p1_hist[:8])

    if kquery_svc is not None:
        try:
            pack = kquery_svc.get_refiner_context_pack(
                target_func,
                file_hint=target_path,
                hit_lines=slot_entry.get("hit_lines") or [],
                max_funcs=3,
                max_lines_each=60,
            )
            if pack.get("errpaths"):
                lines.append("")
                lines.append(f"## Pre-Packed Error / Lock / Alloc Paths (`./kquery errpaths {target_func}`)")
                lines.append("```text")
                lines.append(pack["errpaths"])
                lines.append("```")
            rel_funcs = pack.get("related_funcs") or []
            if rel_funcs:
                lines.append("")
                lines.append("## Pre-Packed Related Concurrent Writers / Callbacks / Consumers")
                lines.append("(Automatically extracted for fields/helpers touched by this target — inspect these before scanning other files!)")
                for fn, _rel_s, reason, fsrc in rel_funcs:
                    lines.append("")
                    lines.append(f"### `{fn}` — {reason}")
                    lines.append("```c")
                    lines.append(fsrc.rstrip())
                    lines.append("```")
        except Exception:
            pass

    top_seeds = slot_entry.get("top_seeds") or []
    if top_seeds:
        lines.append("")
        lines.append("## Previous Top Seeds")
        lines.append("```text")
        lines.extend(str(s) for s in top_seeds[:8])
        lines.append("```")

    lines.extend([
        "",
        "## Your Focused Refinement Mission (Grounded in THIS `poc.c`'s Covered Region)",
        "Keep Phase-1's working reachability scaffold intact, and gate adversarial behaviors behind `LA_BOOL` switches or extra `OPS[]` so you never break Smoke Gate:",
        "1. **Local Frontier Breakthrough**: If blocking `[MISS]` branches/loops sit right next to your `[HIT ]` lines above, first satisfy that local condition along this harness's path.",
        "2. **Break Phase-1's 'Polite Client' Assumptions on the `[HIT ]` Region**: Phase 1 writes well-behaved setups to enter the target; your job is to stress shared objects, locks, queues, and state fields touched by `[HIT ]` lines using the pre-packed related functions & `errpaths` above:",
        "   - **Lifecycle Concurrency & Lock-Order (`PREP_RACE`/`RACE`)**: pair the mutating/trigger op with concurrent teardown/disconnect/`sysfs unbind`/close/vhangup or another lock-acquiring path in `OPS[]`;",
        "   - **Hostile / Silent Peer (Virtual HW & Protocol Peers)**: on `/dev/vhci`, `/dev/raw-gadget`, `/dev/uhid`, or socket peers, add an `LA_BOOL` mode that stops replying (`cmd_complete` / EP0 ACK), STALLs, or sends truncated/malformed responses AFTER init to expose timeout backlogs, retries, and teardown races;",
        "   - **Self-Loop / Weird State Transitions & Downstream Consumers (Def-Use)**: unlock self-referential addresses (`saddr == daddr == local_ip`), abnormal state orders (e.g. `listen -> shutdown -> connect`), or immediately activate downstream consumers (`IFF_UP` + TX/RX, V4L2/ALSA stream ops) right after the target writes config/state fields;",
        "   - **Queue Saturation + Mid-Flight Teardown & Extremes**: send small bursts (e.g. 8–32 items inside an op) to fill TX FIFOs/backlogs before concurrent teardown, and expose boundary/zero/extreme sizes for error/OOM rollback paths.",
        "3. **Restrained Parameters & Hypothesis Note**: Freeze any `[ROUTING]` fields and prune `DEAD` ops if reported; update the top `/* Hypothesis: ... */` comment in `poc.c` with your concrete hypothesis before each `./run_poc` (calling `./run_poc` without editing `poc.c` returns `NO_EDIT_ERR`).",
        "",
        "Edit `poc.c` with your first concrete hypothesis and call `./run_poc` now.",
    ])
    p = ws_dir / "refine_task.md"
    if p.exists():
        try:
            os.chmod(p, 0o644)
        except OSError:
            pass
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        os.chmod(p, 0o444)
    except OSError:
        pass
    return p


def run_one_seed_session(
    target: str,
    version: str,
    seed_id: str,
    syz_text: Optional[str],
    vm: Optional[QemuVM],
    use_bwrap: bool,
    args,
    kquery_svc: Optional[KQueryService] = None,
) -> dict:
    meta = load_target_metadata(target, version=version)
    raw_c_text = None
    baseline_exec = None

    if syz_text:
        with tempfile.TemporaryDirectory(prefix="llm_prep_") as td:
            tdp = Path(td)
            syz_file = tdp / "seed.syz"
            c_file = tdp / "seed_raw.c"
            syz_file.write_text(syz_text, encoding="utf-8")
            ok, msg = convert_syz_to_c(syz_file, c_file, target_path=meta["path"], version=version)
            if ok:
                raw_c_text = c_file.read_text(encoding="utf-8", errors="ignore")
                if vm is not None and not args.dry_run:
                    print(f"[orchestrator] running Round-0 baseline for {target} ({seed_id})...", flush=True)
                    baseline_exec = run_round0_baseline(
                        raw_c_text, meta["func"], version, vm, args.poc_timeout
                    )
                    if baseline_exec and baseline_exec.get("status") == "TARGET_CRASH_HIT":
                        print("[orchestrator] Round-0 seed already hit TARGET_CRASH_HIT!", flush=True)
            else:
                print(f"[orchestrator] warn: syz-prog2c failed ({msg}), continuing with .syz only", flush=True)

    sock_dir: Optional[Path] = None
    run_poc_sock: Optional[Path] = None
    kquery_sock: Optional[Path] = None
    daemon: Optional[RunPocDaemon] = None
    kquery_daemon: Optional[KQueryDaemon] = None
    minimal_context = bool(getattr(args, "minimal_context", False))
    fast_fuzz = bool(getattr(args, "fast_fuzz", False))
    fuzz_budget_sec = int(getattr(args, "fuzz_budget", 35))
    fuzz_min_execs = int(getattr(args, "fuzz_min_execs", 500))
    fuzz_max_budget_sec = int(getattr(args, "fuzz_max_budget", 300))
    refine_fuzz_budget_sec = int(getattr(args, "refine_fuzz_budget", 60))
    refine_min_execs = int(getattr(args, "refine_min_execs", 500))
    fuzz_max_execs = int(getattr(args, "fuzz_max_execs", 10000))
    refine_slots = int(getattr(args, "refine_slots", 1)) if fast_fuzz else 0
    refine_iters = int(getattr(args, "refine_iters", 8)) if fast_fuzz else 0
    max_hyp_iters = int(getattr(args, "max_hyp_iters", 4)) if fast_fuzz else 0
    explore_iters_arg = int(getattr(args, "explore_iters", 0))
    if fast_fuzz and refine_slots > 0 and refine_iters > 0 and args.max_iters >= 4:
        explore_iters = explore_iters_arg if explore_iters_arg > 0 else args.max_iters
        explore_calls = max(explore_iters + 6, args.max_calls)
    else:
        if fast_fuzz and refine_slots > 0 and args.max_iters < 4:
            print(
                f"[orchestrator] NOTE: Phase 2 disabled because --max-iters ({args.max_iters}) < 4.",
                flush=True,
            )
        explore_iters = args.max_iters
        explore_calls = args.max_calls
        refine_slots = 0
    if not args.dry_run:
        sock_dir = Path(tempfile.mkdtemp(prefix="llm_runpoc_sock_"))
        run_poc_sock = sock_dir / "run_poc.sock"
        if not minimal_context:
            kquery_sock = sock_dir / "kquery.sock"

    try:
        paths = create_isolated_workspace(
            target_func=target,
            version=version,
            seed_id=seed_id,
            syz_text=syz_text,
            raw_c_text=raw_c_text,
            baseline_exec=baseline_exec,
            run_poc_sock=run_poc_sock,
            kquery_sock=kquery_sock,
            kquery_svc=kquery_svc,
            minimal_context=minimal_context,
            fast_fuzz=fast_fuzz,
            fuzz_budget_sec=fuzz_budget_sec,
            fuzz_min_execs=fuzz_min_execs,
            fuzz_max_budget_sec=fuzz_max_budget_sec,
            refine_fuzz_budget_sec=refine_fuzz_budget_sec,
            refine_min_execs=refine_min_execs,
            fuzz_max_execs=fuzz_max_execs,
            per_exec_netns=bool(getattr(args, "per_exec_netns", False)),
            use_bwrap=use_bwrap,
            model=args.model,
            max_exec_iters=explore_iters,
            max_total_calls=explore_calls,
            timeout_sec=args.poc_timeout,
        )
        ws_dir = paths["ws_dir"]
        priv_dir = paths["priv_dir"]
        state_path = paths["state_path"]
        mode_tag = "fast-fuzz" if fast_fuzz else "poc"
        print(
            f"[orchestrator] isolated workspace ready: {ws_dir} "
            f"(bwrap={use_bwrap}, mode={mode_tag}, context={'minimal' if minimal_context else 'enhanced+kquery'})",
            flush=True,
        )
        print(f"[orchestrator] private archive dir    : {priv_dir}", flush=True)

        if args.dry_run:
            return {
                "status": "DRY_RUN",
                "ws_dir": str(ws_dir),
                "priv_dir": str(priv_dir),
                "bwrap": use_bwrap,
                "mode": mode_tag,
                "minimal_context": minimal_context,
            }

        if baseline_exec and baseline_exec.get("status") == "TARGET_CRASH_HIT":
            (priv_dir / "hit_baseline_raw.c").write_text(raw_c_text or "", encoding="utf-8")
            (priv_dir / "crash_report.txt").write_text(baseline_exec.get("crash_report") or "", encoding="utf-8")
            return {"status": "TARGET_CRASH_HIT", "hit_crash": True, "ws_dir": str(ws_dir), "priv_dir": str(priv_dir)}

        assert vm is not None and run_poc_sock is not None
        daemon = RunPocDaemon(run_poc_sock, state_path=state_path, vm=vm)
        daemon.start()
        if kquery_sock is not None:
            svc = kquery_svc if kquery_svc is not None else KQueryService(version=version)
            kquery_daemon = KQueryDaemon(kquery_sock, service=svc)
            kquery_daemon.start()

        if fast_fuzz:
            prompt = DEFAULT_PROMPT_FAST_FUZZ
        else:
            prompt = DEFAULT_PROMPT_MINIMAL if minimal_context else DEFAULT_PROMPT_ENHANCED
        per_iter_cap = (max(fuzz_budget_sec, fuzz_max_budget_sec) if fast_fuzz else args.poc_timeout) + 90
        hard_timeout = args.agent_timeout + explore_iters * per_iter_cap + 180
        agent_res = invoke_agent(
            ws_dir=ws_dir,
            priv_dir=priv_dir,
            sock_dir=sock_dir,
            version=version,
            use_bwrap=use_bwrap,
            agent_bin=args.agent_bin,
            model=args.model,
            agent_timeout=args.agent_timeout,
            prompt=prompt,
            daemon=daemon,
            hard_timeout=hard_timeout,
            log_prefix="agent",
            bind_kernel_src=minimal_context,
        )
        final_state = json.loads(state_path.read_text(encoding="utf-8"))
        refine_runs: List[dict] = []
        any_rate_limited = bool(agent_res.get("rate_limited"))

        # Phase 2: Single native `--session` continuation for Audit-First Bug Hunting
        # Keeps all Phase-1 memory & workspace harnesses (`harnesses/hXX_poc.c`, `best_poc.c`) without redundant re-packing.
        portfolio = list(final_state.get("portfolio") or [])
        best_pcs = int(final_state.get("best_target_pcs", 0))
        if (
            fast_fuzz
            and refine_slots > 0
            and refine_iters > 0
            and best_pcs > 0
            and not final_state.get("hit_crash")
            and not any_rate_limited
        ):
            p1_sid = extract_opencode_session_id(priv_dir / "agent_events.jsonl")
            if daemon is not None:
                print("[orchestrator] recycling -snapshot VM before Phase-2 Bug Hunt...", flush=True)
                daemon.recycle_vm()
            elif vm is not None:
                print("[orchestrator] recycling -snapshot VM before Phase-2 Bug Hunt...", flush=True)
                vm.start()

            avail_harnesses: List[str] = []
            for h_ent in portfolio:
                hf = str(h_ent.get("file") or "")
                if hf:
                    avail_harnesses.append(f"`{hf}` ({h_ent.get('hit_pcs', 0)} PCs, {h_ent.get('rate_eps', 0.0)}/s)")
            if (ws_dir / "best_poc.c").is_file():
                avail_harnesses.append("`best_poc.c`")
            harnesses_list_s = ", ".join(avail_harnesses) if avail_harnesses else "`poc.c`"

            st_cur = json.loads(state_path.read_text(encoding="utf-8"))
            st_cur["phase_mode"] = "refine"
            st_cur["refine_slot"] = ""
            st_cur["max_hyp_iters"] = max_hyp_iters
            st_cur["cur_hyp_id"] = ""
            st_cur["cur_hyp_streak"] = 0
            st_cur["refine_best_pcs"] = best_pcs
            st_cur["refine_best_lines"] = list(st_cur.get("best_target_lines") or [])
            st_cur["refine_seen_lines"] = list(st_cur.get("seen_target_lines") or [])
            st_cur["refine_best_rate"] = float(st_cur.get("best_rate_eps", 0.0))
            st_cur["other_crash_refunds"] = 0
            st_cur["max_exec_iters"] = int(st_cur.get("exec_iters", 0)) + refine_iters
            st_cur["max_total_calls"] = int(st_cur.get("total_calls", 0)) + refine_iters + 6
            state_path.write_text(json.dumps(st_cur, indent=2) + "\n", encoding="utf-8")
            if daemon is not None:
                daemon.sync_refunds_from_state()

            refine_prompt = DEFAULT_PROMPT_REFINE_TMPL.format(
                refine_iters=refine_iters,
                max_hyp_iters=max_hyp_iters,
                harnesses_list=harnesses_list_s,
            )
            if not p1_sid:
                print("[orchestrator] WARN: Phase-1 sessionID not found; Phase 2 will start a fresh session.", flush=True)

            ref_agent_timeout = min(max(int(args.agent_timeout), 420), 480)
            ref_per_iter_cap = max(refine_fuzz_budget_sec, fuzz_max_budget_sec) + 90
            ref_hard_timeout = ref_agent_timeout + refine_iters * ref_per_iter_cap + 180
            print(
                f"[orchestrator] launching Phase-2 Bug Hunt "
                f"(resume_session={p1_sid or 'FRESH'}, budget={refine_iters} iters, "
                f"max_hyp_iters={max_hyp_iters}, llm_timeout={ref_agent_timeout}s)...",
                flush=True,
            )
            ref_res = invoke_agent(
                ws_dir=ws_dir,
                priv_dir=priv_dir,
                sock_dir=sock_dir,
                version=version,
                use_bwrap=use_bwrap,
                agent_bin=args.agent_bin,
                model=args.model,
                agent_timeout=ref_agent_timeout,
                prompt=refine_prompt,
                daemon=daemon,
                hard_timeout=ref_hard_timeout,
                log_prefix="phase2",
                resume_session_id=p1_sid,
                bind_kernel_src=minimal_context,
            )
            final_state = json.loads(state_path.read_text(encoding="utf-8"))
            refine_runs.append({
                "mode": "session_continue" if p1_sid else "fresh",
                "resume_session_id": p1_sid,
                "agent": ref_res,
                "hit_crash": bool(final_state.get("hit_crash")),
            })
            if ref_res.get("rate_limited"):
                any_rate_limited = True
            if final_state.get("hit_crash"):
                print("[orchestrator] Phase-2 Bug Hunt achieved TARGET_CRASH_HIT!", flush=True)

        summary = {
            "target": target,
            "seed_id": seed_id,
            "mode": mode_tag,
            "bwrap": use_bwrap,
            "minimal_context": minimal_context,
            "hit_crash": bool(final_state.get("hit_crash")),
            "rate_limited": any_rate_limited,
            "exec_iters": final_state.get("exec_iters", 0),
            "best_target_pcs": final_state.get("best_target_pcs", 0),
            "union_target_lines": len(final_state.get("seen_target_lines") or []),
            "portfolio_size": len(final_state.get("portfolio") or []),
            "ws_dir": str(ws_dir),
            "priv_dir": str(priv_dir),
            "agent": agent_res,
            "refine_runs": refine_runs,
        }
        (priv_dir / "session_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        if summary["rate_limited"]:
            print(
                f"[orchestrator] RATE_LIMITED: {agent_res.get('rate_limit_msg')}",
                file=sys.stderr,
                flush=True,
            )
        print(
            f"[orchestrator] session done: hit_crash={summary['hit_crash']} "
            f"rate_limited={summary['rate_limited']} "
            f"iters={summary['exec_iters']} best_pcs={summary['best_target_pcs']} "
            f"portfolio={summary['portfolio_size']} refiners={len(refine_runs)} "
            f"bwrap={use_bwrap} elapsed={agent_res['elapsed_sec']}s "
            f"(llm={agent_res.get('llm_think_sec', 0)}s, run_poc={agent_res.get('run_poc_sec', 0)}s)",
            flush=True,
        )
        if not args.keep_workspace:
            shutil.rmtree(ws_dir, ignore_errors=True)
        return summary
    finally:
        if kquery_daemon is not None:
            kquery_daemon.stop()
        if daemon is not None:
            daemon.stop()
        if sock_dir is not None:
            shutil.rmtree(sock_dir, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True, help="Target kernel function name")
    ap.add_argument("-v", "--version", default=DEFAULT_VERSION, help="Kernel version (default: 6.6)")
    ap.add_argument("--http", default="", help="Live syz-manager HTTP URL (e.g. http://127.0.0.1:56741)")
    ap.add_argument("--seed", type=Path, default=None, help="Direct .syz seed file for offline pilot mode")
    ap.add_argument("--no-seed", action="store_true", help="Run pilot mode without initial .syz seed")
    ap.add_argument("--warmup", type=int, default=DEFAULT_WARMUP_SEC, help="Seconds before first live check (default: 1800)")
    ap.add_argument("--interval", type=int, default=DEFAULT_SEED_INTERVAL_SEC, help="Seconds between live seed pulls (default: 900)")
    ap.add_argument("--max-sessions", type=int, default=4, help="Max seed sessions in live watch mode")
    ap.add_argument("--max-iters", type=int, default=DEFAULT_MAX_EXEC_ITERS, help="Max QEMU execs per seed (default: 6)")
    ap.add_argument("--max-calls", type=int, default=DEFAULT_MAX_TOTAL_CALLS, help="Max ./run_poc calls per seed (default: 10)")
    ap.add_argument("--poc-timeout", type=int, default=DEFAULT_POC_TIMEOUT_SEC, help="Guest timeout per PoC run (default: 12s)")
    ap.add_argument("--agent-timeout", type=int, default=DEFAULT_AGENT_TIMEOUT_SEC, help="LLM think timeout per opencode session (default: 480s)")
    ap.add_argument("--agent-bin", default="opencode", help="Coding agent CLI binary (default: opencode)")
    ap.add_argument("--model", default="", help="Optional --model passed to opencode run (also written into opencode.json)")
    ap.add_argument("--no-bwrap", action="store_true", help="Disable bwrap OS-level filesystem sandbox")
    ap.add_argument("--minimal-context", action="store_true", help="Disable pre-packed AST/data context, VM facts, and ./kquery (baseline ablation)")
    ap.add_argument("--fast-fuzz", action="store_true", help="Enable two-phase parameterized harness + in-VM Target-Scoped KCOV fast mutator")
    ap.add_argument("--fuzz-budget", type=int, default=35, help="Phase-1 soft mutation budget in seconds per passed smoke gate (default: 35)")
    ap.add_argument("--fuzz-min-execs", type=int, default=500, help="Minimum fuzz executions before budget stop in Phase 1 (0=time-only; default: 500)")
    ap.add_argument("--fuzz-max-budget", type=int, default=300, help="Hard wall-time cap in seconds when extending for --fuzz-min-execs (default: 300)")
    ap.add_argument("--refine-fuzz-budget", type=int, default=60, help="Phase-2 Refiner soft mutation budget in seconds (default: 60)")
    ap.add_argument("--refine-min-execs", type=int, default=500, help="Minimum fuzz executions per Phase-2 Refiner iter (default: 500)")
    ap.add_argument("--fuzz-max-execs", type=int, default=10000, help="Max fast-track executions per iteration (default: 10000)")
    ap.add_argument("--per-exec-netns", action="store_true", help="Isolate every fast-fuzz child in a fresh netns (strict isolation, lower throughput)")
    ap.add_argument("--explore-iters", type=int, default=0, help="Override Phase-1 Explorer exec iters (0=auto split in fast-fuzz)")
    ap.add_argument("--refine-slots", type=int, default=1, help="Enable Phase-2 continuation session (0 disables Phase 2; >=1 runs unified Phase-2 session; default: 1)")
    ap.add_argument("--refine-iters", type=int, default=8, help="Total exec iters for Phase-2 Bug Hunt session (default: 8)")
    ap.add_argument("--max-hyp-iters", type=int, default=4, help="Max consecutive iters on one Phase-2 hypothesis before pivot bell (default: 4)")
    ap.add_argument("--allow-fs", action="store_true", help="Override default fs/ target skip")
    ap.add_argument("--keep-workspace", action="store_true", help="Keep /tmp/llm_assist_ws/<...> after session")
    ap.add_argument("--dry-run", action="store_true", help="Build isolated workspace & inspect without booting QEMU/agent")
    args = ap.parse_args()

    if not args.allow_fs:
        skip, reason = should_skip_target(args.target, version=args.version)
        if skip:
            print(f"[orchestrator] skipping {args.target}: {reason}")
            return

    use_bwrap = False if args.no_bwrap else probe_bwrap()
    if not args.no_bwrap and not use_bwrap:
        print("[orchestrator] WARN: bwrap unavailable in current environment; falling back to --standalone + opencode.json only", flush=True)

    kquery_svc: Optional[KQueryService] = None if args.minimal_context else KQueryService(version=args.version)

    vm: Optional[QemuVM] = None
    if not args.dry_run:
        vm = QemuVM(kernel=kernel_bzimage(args.version))
        print(f"[orchestrator] booting isolated -snapshot QEMU VM ({args.version})...", flush=True)
        if not vm.start():
            print("[orchestrator] ERROR: failed to boot isolated QEMU VM", file=sys.stderr)
            sys.exit(1)
        print(f"[orchestrator] isolated QEMU VM ready (ssh port={vm.port})", flush=True)

    try:
        if args.http:
            watcher = DirectedSeedWatcher(
                http_base=args.http,
                warmup_sec=args.warmup,
                seed_interval_sec=args.interval,
            )
            watcher.wait_warmup()
            sessions_run = 0
            while sessions_run < args.max_sessions:
                picked, stats = watcher.poll_batch(max_pick=2)
                print(f"[watcher] stats={stats}", flush=True)
                if not stats.get("reachable"):
                    print("[watcher] syz-manager unreachable, exiting.", flush=True)
                    break
                if not picked:
                    time.sleep(min(60, max(10, args.interval // 6)))
                    continue
                for seed in picked:
                    if sessions_run >= args.max_sessions:
                        break
                    sessions_run += 1
                    sig = (seed.get("Sig") or f"s{sessions_run}")[:10]
                    if sessions_run > 1 and vm is not None:
                        print("[orchestrator] recycling -snapshot VM between live seed sessions...", flush=True)
                        vm.start()
                    res = run_one_seed_session(
                        target=args.target,
                        version=args.version,
                        seed_id=f"live_{sessions_run}_{sig}",
                        syz_text=seed.get("Program") or "",
                        vm=vm,
                        use_bwrap=use_bwrap,
                        args=args,
                        kquery_svc=kquery_svc,
                    )
                    if res.get("rate_limited"):
                        print("[orchestrator] RATE_LIMITED in live mode; exiting.", file=sys.stderr, flush=True)
                        sys.exit(RATE_LIMIT_EXIT_CODE)
                    if res.get("hit_crash"):
                        print(f"[orchestrator] TARGET CRASH HIT on {args.target}! Stopping.", flush=True)
                        return
        else:
            syz_text = None
            seed_id = "noseed"
            if args.seed:
                syz_text = args.seed.read_text(encoding="utf-8", errors="ignore")
                seed_id = args.seed.stem[:16]
            res = run_one_seed_session(
                target=args.target,
                version=args.version,
                seed_id=seed_id,
                syz_text=syz_text,
                vm=vm,
                use_bwrap=use_bwrap,
                args=args,
                kquery_svc=kquery_svc,
            )
            if res.get("rate_limited"):
                sys.exit(RATE_LIMIT_EXIT_CODE)
    finally:
        if vm is not None:
            vm.stop()


if __name__ == "__main__":
    main()
