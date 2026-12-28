# `llm_assist` — Isolated QEMU + OpenCode Directed Bypass Module

## Components
- `config.py` — Shared kernel/VM/archive paths, default budgets, and `fs/` target skip rule.
- `harness/kcov_harness.h` — Fixed KCOV (`KCOV_TRACE_PC`), 12s alarm, signal dump, and `CHK()`/`LOG()` macros.
- `kcov_mapper.py` — Cached `nm -S` symbol ranges + fast `addr2line` mapping + `[HIT ]`/`[MISS]` source annotator.
- `qemu_runner.py` — Session-scoped `-snapshot` QEMU/KVM VM (`nokaslr`, `panic_on_warn=0`) with automatic reboot on crash/hang and Unix socket daemon.
- `seed_prep.py` — `syz-prog2c` conversion, readable body extraction, and Round-0 KCOV wrapper.
- `workspace.py` — Builds a strictly isolated workspace under `/tmp/llm_assist_ws/<target>_<ts>/` with:
  - empty `.git/` root boundary,
  - `opencode.json` hard permission allowlist (`external_directory` locked to `kernels/linux-6.6/*`, `edit` locked to `poc.c`, `bash` locked to `./run_poc`),
  - `AGENTS.md` fixed SOP, `task.md` annotated baseline, read-only `kcov_harness.h`, and `./run_poc` wrapper.
- `run_poc_cli.py` — Single entry executed by `./run_poc`; enforces hard exec/call budgets, compiles `poc.c`, executes in isolated QEMU, maps `[HIT ]`/`[MISS]` lines, archives every iteration under `experiments/linux-6.6/runs/llm_assist/<target>/`.
- `watcher.py` — Polls `syz-manager`'s `/directed?format=json` after warmup (default 30min) and periodically feeds unseen Top seeds.
- `orchestrator.py` — End-to-end driver (Dry-run / Direct Pilot / Live Watch).

## Quick Usage

### 1. Dry-run workspace & isolation check (no QEMU / no OpenCode)
```bash
python3 llm_assist/orchestrator.py --target __rate_control_send_low --dry-run --keep-workspace
```

### 2. Pilot run on a target (direct seed or source-guided)
```bash
# Source-guided (or pass --seed /path/to/seed.syz)
python3 llm_assist/orchestrator.py --target __rate_control_send_low --no-seed --keep-workspace
python3 llm_assist/orchestrator.py --target pn_socket_connect --no-seed --keep-workspace
python3 llm_assist/orchestrator.py --target u32_change --no-seed --keep-workspace
```

### 3. Live bypass alongside `syz-manager` (after enabling `/directed?format=json` in `http.go`)
```bash
python3 llm_assist/orchestrator.py --target __rate_control_send_low \
  --http http://127.0.0.1:56741 --warmup 1800 --interval 900
```
