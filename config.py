#!/usr/bin/env python3
"""Shared configuration and path defaults for the llm_assist bypass module."""

from pathlib import Path

PROJECT = Path("/home/lab420/Documents/fuzz/pro")
LLM_ASSIST_DIR = PROJECT / "llm_assist"
CACHE_DIR = LLM_ASSIST_DIR / ".cache"

DEFAULT_VERSION = "6.6"
DEFAULT_IMAGE = Path("/home/lab420/Documents/fuzz/demo2/image/bullseye.img")
DEFAULT_SSHKEY = Path("/home/lab420/Documents/fuzz/demo2/image/bullseye.id_rsa")

SYZ_PROG2C = PROJECT / "syzkaller/bin/syz-prog2c"
SYZ_DB = PROJECT / "syzkaller/bin/syz-db"

# Workspaces for OpenCode MUST live outside PROJECT to prevent any accidental
# traversal into syzbot/, analysis/runs/*/syz.txt, or reports/.
WORKSPACE_ROOT = Path("/tmp/llm_assist_ws")

# Default limits and timing
DEFAULT_WARMUP_SEC = 1800       # 30 minutes before evaluating stall
DEFAULT_SEED_INTERVAL_SEC = 900 # 15 minutes between periodic seed refreshes
DEFAULT_POC_TIMEOUT_SEC = 12    # Per-execution timeout inside guest VM
DEFAULT_AGENT_TIMEOUT_SEC = 480 # LLM think timeout per opencode session (8 min)
DEFAULT_MAX_EXEC_ITERS = 6      # Max QEMU executions per seed
DEFAULT_MAX_TOTAL_CALLS = 12    # Max total ./run_poc calls (including compile retries)

# Skip pure disk-image filesystem targets by default.
SKIP_PATH_PREFIXES = ("fs/",)


def kernel_src_dir(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"kernels/linux-{version}"


def kernel_bzimage(version: str = DEFAULT_VERSION) -> Path:
    return kernel_src_dir(version) / "arch/x86/boot/bzImage"


def kernel_vmlinux(version: str = DEFAULT_VERSION) -> Path:
    return kernel_src_dir(version) / "vmlinux"


def results_dir(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"analysis/runs/linux-{version}/results"


def context_eval_dir(version: str = DEFAULT_VERSION) -> Path:
    p = PROJECT / f"context/runs/linux-{version}-eval50"
    if p.is_dir():
        return p
    return PROJECT / f"context/runs/linux-{version}"


def func_jsonl_path(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"data/linux-{version}/source/func.jsonl"


def func_index_path(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"data/linux-{version}/source/func.index.json"


def const_index_path(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"data/linux-{version}/source/const.index.json"


def ops_jsonl_path(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"data/linux-{version}/source/ops.jsonl"


def callers_index_path(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"data/linux-{version}/callgraph/callers.index.json"


def callees_index_path(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"data/linux-{version}/callgraph/callees.index.json"


def kcov_symbols_path(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"data/linux-{version}/kcov_symbols.json"


def target_crashes_path(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"experiments/linux-{version}/target_crashes.json"


def archive_root(version: str = DEFAULT_VERSION) -> Path:
    return PROJECT / f"experiments/linux-{version}/runs/llm_assist"
