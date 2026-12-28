#!/usr/bin/env python3
"""Convert .syz seeds via syz-prog2c and build clean starter poc.c + readable snippets."""

import re
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from config import DEFAULT_VERSION, SYZ_PROG2C, kernel_vmlinux


def infer_prog2c_features(target_path: str, syz_text: str) -> List[str]:
    """Infer minimal syz-prog2c -enable features from target subsystem and seed calls."""
    feats = ["sysctl"]
    tp = (target_path or "").lower()
    st = (syz_text or "").lower()
    if tp.startswith("net/") or any(k in st for k in ("socket$", "sendmsg$", "ioctl$sock_", "nl_")):
        feats.extend(["net_dev", "tun"])
    if "80211" in tp or "wireless" in tp or "nl80211" in st or "wlan" in st:
        feats.append("wifi")
    if "bluetooth" in tp or "vhci" in st or "bt_" in st:
        feats.append("vhci")
    if "usb" in tp or "hid" in tp or "syz_usb_" in st:
        feats.append("usb")
    if "cgroup" in st or "bpf" in tp or "bpf$" in st:
        feats.append("cgroups")
    # Deduplicate preserving order
    out = []
    for f in feats:
        if f not in out:
            out.append(f)
    return out


def convert_syz_to_c(
    syz_path: Path,
    out_c_path: Path,
    target_path: str = "",
    version: str = DEFAULT_VERSION,
) -> Tuple[bool, str]:
    """Run syz-prog2c on `syz_path` and write generated C to `out_c_path`."""
    if not SYZ_PROG2C.is_file():
        return False, f"syz-prog2c not found at {SYZ_PROG2C}"
    syz_text = syz_path.read_text(encoding="utf-8", errors="ignore")
    feats = infer_prog2c_features(target_path, syz_text)
    cmd = [
        str(SYZ_PROG2C),
        "-os", "linux",
        "-arch", "amd64",
        "-prog", str(syz_path),
        "-sandbox", "none",
        "-repeat", "1",
        "-procs", "1",
        "-tmpdir",
        "-trace",
        "-enable", ",".join(feats),
    ]
    vmlinux = kernel_vmlinux(version)
    if vmlinux.is_file():
        cmd.extend(["-vmlinux", str(vmlinux)])
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    if r.returncode != 0 or not r.stdout.strip():
        return False, (r.stderr or r.stdout or "syz-prog2c failed")[:1000]
    out_c_path.parent.mkdir(parents=True, exist_ok=True)
    out_c_path.write_text(r.stdout, encoding="utf-8")
    return True, "ok"


def extract_c_body_snippet(raw_c: str, max_lines: int = 120) -> str:
    """Extract execute_one() / loop() / main() body from syz-prog2c output, skipping boilerplate."""
    for fn_pat in (
        r"(?:static\s+)?void\s+execute_one\s*\([^)]*\)\s*\{",
        r"(?:static\s+)?void\s+loop\s*\([^)]*\)\s*\{",
        r"int\s+main\s*\([^)]*\)\s*\{",
    ):
        m = re.search(fn_pat, raw_c)
        if not m:
            continue
        start = m.start()
        depth = 0
        end = len(raw_c)
        in_str = False
        esc = False
        for i in range(m.end() - 1, len(raw_c)):
            ch = raw_c[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        snippet = raw_c[start:end].splitlines()
        if len(snippet) > max_lines:
            snippet = snippet[:max_lines] + [f"  /* ... ({len(snippet) - max_lines} more lines truncated) */", "}"]
        return "\n".join(snippet)
    tail = raw_c.splitlines()[-max_lines:]
    return "\n".join(tail)


def wrap_prog2c_with_kcov(raw_c: str) -> str:
    """Inject minimal KCOV dump around syz-prog2c's main() for Round-0 baseline measurement."""
    # Lightweight wrapper: prepend debugfs+kcov setup triggered via __attribute__((constructor/destructor))
    # so we never break syz-prog2c's own symbols or main() signature.
    kcov_ctor = r"""
/* === llm_assist Round-0 KCOV constructor/destructor === */
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#ifndef KCOV_INIT_TRACE
#define KCOV_INIT_TRACE _IOR('c', 1, unsigned long)
#define KCOV_ENABLE     _IO('c', 100)
#define KCOV_DISABLE    _IO('c', 101)
#define KCOV_TRACE_PC   0
#endif
static int _la_kcov_fd = -1;
static unsigned long *_la_kcov_buf = NULL;
static volatile sig_atomic_t _la_kcov_done = 0;
static void _la_kcov_dump(void) {
    if (_la_kcov_done || !_la_kcov_buf) return;
    _la_kcov_done = 1;
    if (_la_kcov_fd >= 0) ioctl(_la_kcov_fd, KCOV_DISABLE, 0);
    unsigned long n = __atomic_load_n(&_la_kcov_buf[0], __ATOMIC_RELAXED);
    if (n >= (256UL << 10)) n = (256UL << 10) - 1;
    FILE *fp = fopen("/tmp/kcov.pcs", "w");
    if (fp) {
        for (unsigned long i = 1; i <= n; i++)
            if (_la_kcov_buf[i]) fprintf(fp, "0x%lx\n", _la_kcov_buf[i]);
        fclose(fp);
    }
}
static void _la_sig(int sig) { _la_kcov_dump(); _exit(128 + sig); }
__attribute__((constructor)) static void _la_kcov_init(void) {
    struct stat st;
    if (stat("/sys/kernel/debug/kcov", &st) != 0)
        mount("none", "/sys/kernel/debug", "debugfs", 0, NULL);
    signal(SIGALRM, _la_sig);
    signal(SIGSEGV, _la_sig);
    alarm(12);
    _la_kcov_fd = open("/sys/kernel/debug/kcov", O_RDWR);
    if (_la_kcov_fd < 0) return;
    if (ioctl(_la_kcov_fd, KCOV_INIT_TRACE, (256UL << 10)) != 0) return;
    void *m = mmap(NULL, (256UL << 10) * sizeof(unsigned long),
                   PROT_READ | PROT_WRITE, MAP_SHARED, _la_kcov_fd, 0);
    if (m == MAP_FAILED) return;
    _la_kcov_buf = (unsigned long *)m;
    __atomic_store_n(&_la_kcov_buf[0], 0, __ATOMIC_RELAXED);
    ioctl(_la_kcov_fd, KCOV_ENABLE, KCOV_TRACE_PC);
}
__attribute__((destructor)) static void _la_kcov_fini(void) { _la_kcov_dump(); }
/* === end Round-0 KCOV === */
"""
    return kcov_ctor + "\n" + raw_c


def build_starter_poc_c(target_func: str, target_file: str, syz_text: Optional[str] = None) -> str:
    """Create a clean, compilable starter poc.c using kcov_harness.h."""
    comment_seed = ""
    if syz_text:
        preview = "\n".join(" *   " + ln for ln in syz_text.strip().splitlines()[:20])
        comment_seed = f"\n * Reference .syz seed:\n{preview}\n"
    return f"""/*
 * Target function: {target_func} ({target_file})
 * Edit run_poc() below using standard Linux C APIs and run ./run_poc to test.{comment_seed} */
#include "kcov_harness.h"

#include <arpa/inet.h>
#include <linux/genetlink.h>
#include <linux/if.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <pthread.h>
#include <sys/socket.h>

void run_poc(void) {{
    LOG("starter poc for {target_func} — replace with real trigger logic");
}}
"""
