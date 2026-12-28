#!/usr/bin/env python3
"""
Standalone zero-LLM Phase-2 re-fuzzer for archived fast-fuzz harnesses.

Recompiles any existing `best_poc.c` / `call_XX_poc.c` against the latest
`fast_mutator.c` (with built-in /proc/self/fail-nth fault injection and
targeted RACE/PREP_RACE hammering) and runs a fresh QEMU fuzzing campaign
without invoking any LLM.

Examples:
  python3 llm_assist/fast_fuzz/refuzz_poc.py \
      -v 6.18-pre -t gadgetfs_fill_super \
      --poc experiments/linux-6.18-pre/runs/llm_assist/gadgetfs_fill_super/session_.../best_poc.c \
      --budget 120

  python3 llm_assist/fast_fuzz/refuzz_poc.py \
      -v 6.18-pre -t usbtv_querycap \
      --poc experiments/linux-6.18-pre/runs/llm_assist/usbtv_querycap/session_.../call_03_poc.c \
      --budget 120 --race-focus
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

PRO_DIR = Path(__file__).resolve().parent.parent.parent
LLM_ASSIST_DIR = Path(__file__).resolve().parent.parent
for _p in (PRO_DIR, LLM_ASSIST_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from config import kernel_bzimage
from llm_assist.fast_fuzz.fast_fuzz_runner import (
    build_target_ranges,
    compile_fuzz_bin,
    run_fast_fuzz,
    run_smoke_gate,
)
from qemu_runner import QemuVM


def _collect_poc_files(poc_arg: str) -> list[Path]:
    """Accept either a single .c file or a directory (e.g. session/harnesses/) of portfolio harnesses."""
    p = Path(poc_arg).resolve()
    if p.is_file():
        return [p]
    if p.is_dir():
        # Prefer refined harnesses over raw ones when both exist in harnesses/
        refined = sorted(p.glob("*_refined_poc.c"))
        raw = sorted(f for f in p.glob("*_poc.c") if not f.name.endswith("_refined_poc.c"))
        refined_slots = {f.name.replace("_refined_poc.c", "") for f in refined}
        chosen = list(refined) + [f for f in raw if f.name.replace("_poc.c", "") not in refined_slots]
        if not chosen:
            chosen = sorted(p.glob("*.c"))
        return chosen
    return []


def main() -> int:
    ap = argparse.ArgumentParser(description="Zero-LLM Phase-2 offline re-fuzzer for single or portfolio harnesses")
    ap.add_argument("-v", "--version", default="6.18-pre", help="Kernel version (e.g. 6.18-pre, 6.18-post, 6.6)")
    ap.add_argument("-t", "--target", required=True, help="Target kernel function name")
    ap.add_argument("--poc", required=True, help="Path to a harness .c file OR a portfolio directory (e.g. harnesses/)")
    ap.add_argument("--budget", type=int, default=120, help="Soft fuzzing time budget in seconds per harness (default: 120)")
    ap.add_argument("--min-execs", type=int, default=0, help="Minimum fuzz executions before budget stop (0=time-only)")
    ap.add_argument("--max-budget", type=int, default=300, help="Hard wall-time cap in seconds when extending for --min-execs (default: 300)")
    ap.add_argument("--max-execs", type=int, default=50000, help="Max fuzz executions per harness (default: 50000)")
    ap.add_argument("--stagnate-execs", type=int, default=4000, help="Stagnation exec threshold (0=disabled)")
    ap.add_argument("--stagnate-sec", type=int, default=60, help="Stagnation seconds threshold (0=disabled)")
    ap.add_argument("--no-fault-inject", action="store_true", help="Disable /proc/self/fail-nth fault injection")
    ap.add_argument("--race-focus", action="store_true", help="Boost RACE/PREP_RACE hammering share to 65%%")
    ap.add_argument("--netns", action="store_true", help="Force --netns isolation")
    ap.add_argument("--usb-remote", action="store_true", help="Force --usb-remote KCOV collection")
    ap.add_argument("--setup-in-child", action="store_true", help="Run la_setup_env() inside each forked child")
    ap.add_argument("--out-dir", default="", help="Output directory (defaults to <session_dir>/refuzz_<ts>)")
    args = ap.parse_args()

    poc_files = _collect_poc_files(args.poc)
    if not poc_files:
        print(f"[ERROR] no harness .c files found at: {args.poc}", file=sys.stderr)
        return 2

    first_poc = poc_files[0]
    # Try inheriting session metadata (ranges/dict/use_netns/usb_remote) if poc lives in a session dir
    sess_dir = first_poc.parent
    if sess_dir.name in ("archived_harnesses", "harnesses") or sess_dir.parent.name == "incidental_crashes":
        sess_dir = sess_dir.parent if sess_dir.name in ("archived_harnesses", "harnesses") else sess_dir.parent.parent
    state_json = sess_dir / "session_state.json"
    sess_state = {}
    if state_json.is_file():
        try:
            sess_state = json.loads(state_json.read_text(encoding="utf-8"))
        except Exception:
            sess_state = {}

    use_netns = bool(args.netns or sess_state.get("use_netns", False))
    usb_remote = bool(args.usb_remote or sess_state.get("usb_remote", False))
    file_hint = str(sess_state.get("target_path", ""))
    eff_func = str(sess_state.get("eff_func") or args.target)

    ts = time.strftime("%Y%m%d_%H%M%S")
    base_out_dir = Path(args.out_dir).resolve() if args.out_dir else (sess_dir / f"refuzz_{args.version}_{ts}")
    base_out_dir.mkdir(parents=True, exist_ok=True)

    # Always rebuild ranges for the requested kernel version (important when testing 6.18-post!)
    ranges_file = base_out_dir / "target_ranges.txt"
    rinfo = build_target_ranges(eff_func, ranges_file, version=args.version, file_hint=file_hint)
    print(
        f"[REFUZZ] version={args.version} target={eff_func} harnesses={len(poc_files)} "
        f"ranges={rinfo} netns={use_netns} usb_remote={usb_remote}"
    )

    dict_file = sess_dir / "target_dict.txt"
    if not dict_file.is_file():
        dict_file = None

    vm = QemuVM(kernel=kernel_bzimage(args.version))
    try:
        if not vm.start():
            print("[ERROR] failed to boot QEMU VM", file=sys.stderr)
            return 4

        any_target_hit = False
        batch_summary = []
        for idx, poc_path in enumerate(poc_files, 1):
            sub_out = base_out_dir if len(poc_files) == 1 else (base_out_dir / f"{idx:02d}_{poc_path.stem}")
            sub_out.mkdir(parents=True, exist_ok=True)
            fuzz_bin = sub_out / "fuzz_bin"
            ok, err = compile_fuzz_bin(poc_path, fuzz_bin, extra_include=poc_path.parent)
            if not ok:
                print(f"[ERROR] compile failed for {poc_path.name}:\n{err}", file=sys.stderr)
                batch_summary.append({"poc": str(poc_path), "status": "COMPILE_ERR"})
                continue
            print(f"[REFUZZ {idx}/{len(poc_files)}] compiled {fuzz_bin} from {poc_path}")

            smoke = run_smoke_gate(
                vm=vm,
                fuzz_bin=fuzz_bin,
                ranges_file=ranges_file,
                target_func=eff_func,
                version=args.version,
                setup_in_child=args.setup_in_child,
                usb_remote=usb_remote,
                use_netns=use_netns,
                timeout_sec=15,
            )
            print(
                f"[SMOKE] {poc_path.name}: status={smoke.get('status')} gate={smoke.get('gate')} "
                f"t1={smoke.get('tier1_pcs')} t2={smoke.get('tier2_pcs')} "
                f"crash={smoke.get('crash_summary')!r}"
            )
            if smoke.get("status") in ("TARGET_CRASH_HIT", "OTHER_CRASH"):
                (sub_out / "smoke_crash_report.txt").write_text(smoke.get("crash_block", ""), encoding="utf-8")
                (sub_out / "refuzz_result.json").write_text(json.dumps({"smoke": smoke}, indent=2), encoding="utf-8")
                batch_summary.append({"poc": str(poc_path), "status": smoke.get("status")})
                if smoke.get("status") == "TARGET_CRASH_HIT":
                    any_target_hit = True
                    break
                vm.start()
                continue

            res = run_fast_fuzz(
                vm=vm,
                fuzz_bin=fuzz_bin,
                ranges_file=ranges_file,
                target_func=eff_func,
                out_dir=sub_out,
                version=args.version,
                dict_file=dict_file,
                budget_sec=args.budget,
                min_execs=args.min_execs,
                max_budget_sec=args.max_budget,
                max_execs=args.max_execs,
                stagnate_execs=args.stagnate_execs,
                stagnate_sec=args.stagnate_sec,
                setup_in_child=args.setup_in_child,
                usb_remote=usb_remote,
                use_netns=use_netns,
                fault_inject=not args.no_fault_inject,
                race_focus=args.race_focus,
            )
            cov = res.get("coverage") or {}
            print(
                f"[RESULT] {poc_path.name}: status={res.get('status')} stop={res.get('stop_reason')} "
                f"execs={res.get('execs', res.get('last_exec_id'))} rate={res.get('rate_eps', 0):.1f}/s "
                f"t1={cov.get('hit_pcs', res.get('tier1_pcs'))}/{cov.get('total_pcs', '?')} "
                f"lines={cov.get('hit_lines', [])} crash={res.get('crash_summary')!r} "
                f"fail_nth={res.get('crash_fail_nth', 0)}"
            )
            if res.get("param_audit"):
                print(res["param_audit"])
            if res.get("op_stats"):
                print(res["op_stats"])
            for ts_ln in res.get("top_seeds") or []:
                print(ts_ln)
            if res.get("stagnation_diag"):
                print(res["stagnation_diag"])
            if res.get("progress_tail"):
                for pl in res["progress_tail"][-5:]:
                    print(" ", pl)

            (sub_out / "refuzz_result.json").write_text(
                json.dumps({k: v for k, v in res.items() if k != "pcs"}, indent=2) + "\n",
                encoding="utf-8",
            )
            batch_summary.append({
                "poc": str(poc_path),
                "status": res.get("status"),
                "hit_pcs": cov.get("hit_pcs", res.get("tier1_pcs", 0)),
                "crash": res.get("crash_summary", ""),
            })
            if res.get("status") == "TARGET_CRASH_HIT":
                any_target_hit = True
                break

        if len(poc_files) > 1:
            (base_out_dir / "portfolio_refuzz_summary.json").write_text(
                json.dumps(batch_summary, indent=2) + "\n", encoding="utf-8"
            )
        return 0 if any_target_hit else 1
    finally:
        vm.stop()


if __name__ == "__main__":
    raise SystemExit(main())
