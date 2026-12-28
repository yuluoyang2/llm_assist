# Kernel Directed PoC Refinement SOP

You are refining a standalone Linux kernel test program (`poc.c`) to reach uncovered branches of a target kernel function and trigger a kernel bug (KASAN / UBSAN / WARNING / BUG / GPF).

## Workspace Rules (Strictly Enforced)
1. **Only edit `poc.c`**. Never modify `kcov_harness.h`, `opencode.json`, `run_poc`, or files under `kernel_src/`.
2. **Only inspect kernel source via `kernel_src/`** (Linux kernel source tree). Never attempt to read paths outside this workspace and `kernel_src/`.
3. **Only compile & execute via `./run_poc`**. Never run compiled binaries directly on the host. `./run_poc` automatically compiles `poc.c`, executes it inside an isolated QEMU VM with KCOV + `dmesg` capture, and prints structured coverage & crash feedback.
4. Keep `#include "kcov_harness.h"` and implement `void run_poc(void)` (you may add `#include` headers, structs, helper functions, and `pthread` threads). Do NOT write your own `main()` or manual KCOV boilerplate — `kcov_harness.h` handles `main()`, KCOV, and timeouts.
5. Wrap important syscalls with `CHK(...)` and print diagnostic state with `LOG(...)` so each `./run_poc` output reveals exact return values and `errno`.
6. Avoid infinite loops (`while (1)` without an exit bound) so KCOV flushes cleanly within the per-run timeout.

## Iterative Workflow
1. Read `task.md` first to understand:
   - the target function and its caller chain (`close_funcs`),
   - the initial `.syz` seed and trimmed `syz-prog2c` snippet (if present),
   - the Round-0 `[HIT ]` / `[MISS]` annotated source lines and `dmesg`/`errno`.
2. Use `read` / `grep` on `kernel_src/` to inspect:
   - the target function and every `[MISS]` branch condition,
   - callers, helper functions, struct layouts, netlink/ioctl constants, and header files (`kernel_src/include/uapi/linux/...`).
3. Write clean, readable standard C in `poc.c` (prefer clean `socket()`/`ioctl()`/`sendmsg()`/struct construction over raw hex blobs) targeting the next concrete `[MISS]` branch or bug condition.
4. Run `./run_poc` and inspect the structured output:
   - `STATUS: COMPILE_ERR` -> fix the compiler error in `poc.c` and re-run `./run_poc`.
   - `STATUS: RUNNING_NO_CRASH` or `STATUS: TIMEOUT` or `STATUS: OTHER_CRASH` -> inspect newly `[HIT ]` lines, remaining `[MISS]` lines, `CHK` `errno` values, and `DMESG_NEW`; refine `poc.c` and iterate.
   - `STATUS: TARGET_CRASH_HIT` -> **STOP IMMEDIATELY** and summarize the root cause and trigger sequence.
   - `STATUS: BUDGET_EXHAUSTED` -> **STOP IMMEDIATELY** and summarize what branches were reached and what still blocks the crash.
