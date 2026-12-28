# Kernel Directed PoC Refinement SOP

You are refining a standalone Linux kernel test program (`poc.c`) to reach uncovered branches of a target kernel function and trigger a kernel bug (KASAN / UBSAN / WARNING / BUG / GPF).

## Workspace Rules (Strictly Enforced)
1. **Only edit `poc.c`**. Never modify `kcov_harness.h`, `*_base.h`, `dev_*.h`, `net_*.h`, `kern_*.h`, `race_helper.h`, `opencode.json`, `run_poc`, `kquery`, or files under `kernel_src/`.
2. **Only run `./run_poc` and `./kquery` via shell**. Never run other shell commands (`ls`, `git`, `gcc`, etc.) and never inspect `.git/`, `opencode.json`, `run_poc`, or `kquery`.
3. **Only compile & execute via `./run_poc`**. `./run_poc` compiles `poc.c` statically with `gcc -O1 -pthread -static`, executes it inside an isolated Linux 6.6 QEMU VM (root, KASAN + UBSAN + KCOV), and prints structured coverage & crash feedback.
4. **Reuse local helper headers when listed in `task.md`**: if `task.md` lists read-only family primitives (e.g. `dev_base.h`, `dev_uhid.h`, `dev_usb_raw.h`, `dev_usb_gadget.h`, `net_nl.h`, `net_bt.h`, `net_l2.h`, `kern_bpf.h`, `race_helper.h`), `#include` the derived header (which automatically includes its Layer-1 base) instead of hand-coding 200+ lines of raw-gadget / vhci / configfs / netlink / bpf boilerplate.
5. **Do NOT execute the empty starter `poc.c`**. Write real trigger logic into `poc.c` first, then run `./run_poc`.
6. Keep `#include "kcov_harness.h"` and implement `void run_poc(void)` (you may add `#include` headers, structs, helper functions, and `pthread` threads). Do NOT write your own `main()` or manual KCOV boilerplate — `kcov_harness.h` already enables main-thread task KCOV and USB remote KCOV cleanly. For multi-threaded races/UAFs, prefer `#include "race_helper.h"` (`la_race_run(...)`, which automatically collects child-thread KCOV and synchronizes threads with a barrier) and optionally pass `./run_poc --repeat 3`.
7. Wrap important syscalls with `CHK(...)` and print diagnostic state with `LOG(...)` so each `./run_poc` output reveals exact return values and `errno`.
8. Avoid infinite loops (`while (1)` without an exit bound) so KCOV flushes cleanly within the per-run timeout.

## Fast Lookup Priority (Avoid Slow Full-Tree Grepping)
1. **Start from `task.md`**: it already bundles the target function, key upstream callers, ops bindings, key UAPI structs, resolved macro values, static entry hints, and VM/kernel `.config` facts. Aim to write and test your first real `poc.c` quickly so real KCOV + `errno` feedback guides you.
2. **Use `./kquery` for extra kernel symbols (instant pre-indexed lookup)**:
   - `./kquery func <name>` (or `./kquery func <substr> --grep`, or `--file <substr>`) -> exact function source
   - `./kquery struct <name>` -> exact UAPI/kernel struct or enum definition
   - `./kquery const <name_or_prefix>` -> exact macro/enum integer values
   - `./kquery ops <handler_or_table>` -> function-pointer ops table bindings
   - `./kquery callers <func>` / `./kquery callees <func>` -> static callgraph edges
3. **Use `read` / `grep` on `kernel_src/` ONLY as a fallback** when `task.md` and `./kquery` do not contain what you need (e.g. file-local `static` globals, complex function-like macros, or surrounding context after an unexpected `errno`).

## Bug-Finding & Pivot Discipline (Critical!)
1. **First-Run Lookup Cap (≤10 queries)**: Before your **first** `./run_poc` call, do **at most 8–10** lookup calls (`./kquery`/`read`/`grep`). NEVER exhaustively audit dozens of callers statically before running code — pick the single most promising entry path from `task.md`, write a real `poc.c`, and run `./run_poc` within ~60s so live KCOV + `STACK_LADDER` + `errno` feedback guides you.
2. **Audit Sibling Entry Callers After Feedback**: If your first entry path reaches the target safely because it clamps a length, checks a pointer, or always sets a field, immediately pivot to a **sibling caller** in `Sample call chains` or `./kquery callers <target>` that bypasses that guard.
3. **Drill Down Into Target Assertions**: When the target contains `WARN_ON(callee(...))`, `BUG_ON(...)`, or an error-triggered cleanup path, immediately run `./kquery func <callee>` to trace the exact condition that makes `callee` fail or return non-zero.
4. **2-Iteration Pivot Rule**: If the same entry approach runs `./run_poc` **twice** without hitting new key branches in the target, **STOP tweaking that dead-end entry** and switch to a different caller path.

## Iterative Workflow
1. Read `task.md` once and identify the exact trigger condition / bug path and entry syscall sequence.
2. Query only missing definitions via `./kquery` (or `kernel_src/` fallback if needed).
3. Write clean, readable standard C in `poc.c` (prefer clean `socket()`/`ioctl()`/`sendmsg()`/netlink/bpf/uhid/struct construction over raw hex blobs) and run `./run_poc`.
4. React to `./run_poc` output:
   - `STATUS: COMPILE_ERR` -> fix the compiler error in `poc.c` and re-run `./run_poc`.
   - `STATUS: RUNNING_NO_CRASH` / `TIMEOUT` / `OTHER_CRASH` -> inspect newly `[HIT ]` lines, remaining `[MISS]` lines, `CHK` `errno` values, and `DMESG_NEW`; refine `poc.c` (or pivot caller path) and iterate.
   - `STATUS: TARGET_CRASH_HIT` -> **STOP IMMEDIATELY** and summarize the root cause and trigger sequence.
   - `STATUS: BUDGET_EXHAUSTED` -> **STOP IMMEDIATELY** and summarize what branches were reached and what still blocks the crash.
