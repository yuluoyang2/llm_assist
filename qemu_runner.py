#!/usr/bin/env python3
"""Isolated QEMU/KVM runner with persistent -snapshot VM, KCOV capture, and crash matching."""

import json
import os
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from config import (
    DEFAULT_IMAGE,
    DEFAULT_POC_TIMEOUT_SEC,
    DEFAULT_SSHKEY,
    DEFAULT_VERSION,
    kernel_bzimage,
    target_crashes_path,
)

CRASH_MARKER_RE = re.compile(
    r"(BUG:\s+KASAN:|"
    r"UBSAN:|"
    r"BUG:\s+kernel NULL pointer dereference|"
    r"general protection fault|"
    r"divide error:|"
    r"WARNING:\s+CPU:|"
    r"kernel BUG at|"
    r"BUG:\s+unable to handle|"
    r"BUG:\s+sleeping function|"
    r"BUG:\s+scheduling while atomic|"
    r"BUG:\s+Bad page|"
    r"BUG:\s+Dentry|"
    r"BUG:\s+spinlock|"
    r"BUG:\s+workqueue|"
    r"BUG:\s+soft lockup|"
    r"INFO:\s+task\s+[^\n]*blocked for more than|"
    r"INFO:\s+rcu_[^\n]*detected stalls|"
    r"invoked oom-killer:|"
    r"Oops:\s+[0-9a-f]+|"
    r"Kernel panic - not syncing)",
    re.I,
)

REPORT_SPLIT_RE = re.compile(
    r"(?=(?:BUG:\s+|UBSAN:\s+|WARNING:\s+CPU:|general protection fault|divide error:|"
    r"kernel BUG at|INFO:\s+task\s+[^\n]*blocked for more than|"
    r"INFO:\s+rcu_[^\n]*detected stalls|invoked oom-killer:|"
    r"Oops:\s+[0-9a-f]+|Kernel panic - not syncing))",
    re.I,
)

# Strip KASAN auxiliary history sections (allocation/free/workqueue origin stacks)
# before matching the target function, so a crash is only attributed to target_func
# when it appears in the crashing headline, RIP, or primary Call Trace.
KASAN_AUX_SECTION_RE = re.compile(
    r"(?:^|\n)(?:\[\s*[\d.]+\](?:\[\s*[A-Z]\d+\])?\s*)?"
    r"(?:Allocated by|Freed by|Last potentially related work creation|"
    r"Second to last potentially related work creation|"
    r"The buggy address belongs to|Memory state around the buggy address)",
    re.I,
)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ssh_base_args(port: int, sshkey: Path) -> List[str]:
    return [
        "-i", str(sshkey),
        "-p", str(port),
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", "ConnectTimeout=3",
        "-o", "BatchMode=yes",
    ]


def ssh_exec(command: str, port: int, sshkey: Path, timeout: int = 15):
    cmd = ["ssh"] + ssh_base_args(port, sshkey) + ["root@127.0.0.1", command]
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


def scp_to_guest(local_path: Path, remote_path: str, port: int, sshkey: Path, timeout: int = 20) -> bool:
    cmd = [
        "scp",
        "-i", str(sshkey),
        "-P", str(port),
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", "ConnectTimeout=5",
        "-o", "BatchMode=yes",
        str(local_path),
        f"root@127.0.0.1:{remote_path}",
    ]
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
        return r.returncode == 0
    except Exception:
        return False


def scp_from_guest(remote_path: str, local_path: Path, port: int, sshkey: Path, timeout: int = 20) -> bool:
    cmd = [
        "scp",
        "-i", str(sshkey),
        "-P", str(port),
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", "ConnectTimeout=5",
        "-o", "BatchMode=yes",
        f"root@127.0.0.1:{remote_path}",
        str(local_path),
    ]
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
        return r.returncode == 0
    except Exception:
        return False


def load_target_crash_patterns(target_func: str, version: str = DEFAULT_VERSION) -> List[str]:
    p = target_crashes_path(version)
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        pats = data.get(target_func) or []
        return [str(x) for x in pats if x]
    except Exception:
        return []


def analyze_console_crash(
    console_delta: str,
    target_func: str,
    target_patterns: Optional[List[str]] = None,
) -> Tuple[str, str, str]:
    """Analyze console output after banner.

    Returns (kind, summary, full_block):
      kind in {'target_crash', 'other_crash', 'none'}
    """
    blocks = REPORT_SPLIT_RE.split(console_delta)
    if len(blocks) <= 1:
        return "none", "", ""

    fn_pat = re.compile(
        r"(?<![A-Za-z0-9_])" + re.escape(target_func) + r"(?:\.[A-Za-z0-9_.]+)?(?:\+0x[0-9a-f]+|\s*\()"
    )
    compiled_pats = []
    for pat in target_patterns or []:
        try:
            compiled_pats.append(re.compile(pat, re.I))
        except re.error:
            pass

    first_other_summary = ""
    first_other_block = ""
    for blk in blocks[1:]:
        lines = [ln.strip() for ln in blk.splitlines() if ln.strip()]
        if not lines:
            continue
        first_line = lines[0]
        if "UBSAN: object-size-mismatch in ./include/linux/skbuff.h:" in first_line:
            continue
        if not CRASH_MARKER_RE.search(first_line):
            continue
        # Match either target_crashes.json regexes or exact function frame in the
        # primary crash section (excluding KASAN Allocated-by / Freed-by history stacks).
        primary_blk = KASAN_AUX_SECTION_RE.split(blk, maxsplit=1)[0]
        if fn_pat.search(primary_blk) or any(cp.search(first_line) for cp in compiled_pats):
            return "target_crash", first_line[:220], blk[:4000]
        if not first_other_summary:
            first_other_summary = first_line[:220]
            first_other_block = blk[:4000]

    if first_other_summary:
        return "other_crash", first_other_summary, first_other_block
    return "none", "", ""


def extract_dmesg_delta(console_delta: str, max_lines: int = 35) -> str:
    """Return concise new kernel log lines emitted during the run."""
    lines = []
    for ln in console_delta.splitlines():
        s = ln.rstrip()
        if not s:
            continue
        if "===LLM_ASSIST_RUN_" in s:
            continue
        lines.append(s)
    if len(lines) > max_lines:
        return "\n".join(lines[:15] + [f"... ({len(lines) - max_lines} lines omitted) ..."] + lines[-(max_lines - 15):])
    return "\n".join(lines)


class QemuVM:
    """Isolated -snapshot QEMU VM with nokaslr & panic_on_warn=0."""

    def __init__(
        self,
        kernel: Path,
        image: Path = DEFAULT_IMAGE,
        sshkey: Path = DEFAULT_SSHKEY,
        mem_mb: int = 2048,
        cpus: int = 2,
    ):
        self.kernel = kernel
        self.image = image
        self.sshkey = sshkey
        self.mem_mb = mem_mb
        self.cpus = cpus
        self.port = 0
        self.proc: Optional[subprocess.Popen] = None
        self._buf_lock = threading.Lock()
        self._chunks: List[str] = []
        self._reader: Optional[threading.Thread] = None

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self, ssh_timeout: int = 60) -> bool:
        self.stop()
        self.port = pick_free_port()
        with self._buf_lock:
            self._chunks = []
        cmd = [
            "qemu-system-x86_64",
            "-m", str(self.mem_mb),
            "-smp", str(self.cpus),
            "-enable-kvm",
            "-cpu", "host",
            "-nographic",
            "-no-reboot",
            "-snapshot",
            "-kernel", str(self.kernel),
            "-append", "console=ttyS0 root=/dev/sda earlyprintk=serial net.ifnames=0 panic_on_warn=0 nokaslr",
            "-drive", f"file={self.image},format=raw,if=ide",
            "-netdev", f"user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:{self.port}-:22",
            "-device", "e1000,netdev=net0",
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

        deadline = time.time() + ssh_timeout
        while time.time() < deadline:
            if not self.is_alive():
                return False
            try:
                r = ssh_exec("true", self.port, self.sshkey, timeout=4)
                if r.returncode == 0:
                    # Mount debugfs once so /sys/kernel/debug/kcov is ready, and tighten
                    # hung-task / softlockup / RCU stall timeouts post-boot so DoS/hang bugs
                    # can surface within a 60-90s fuzz window without boot-time false positives.
                    ssh_exec(
                        "mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug; "
                        "sysctl -qw kernel.hung_task_timeout_secs=20 kernel.watchdog_thresh=8 2>/dev/null || true; "
                        "echo 20 > /sys/module/rcupdate/parameters/rcu_cpu_stall_timeout 2>/dev/null || true",
                        self.port,
                        self.sshkey,
                        timeout=6,
                    )
                    return True
            except Exception:
                pass
            time.sleep(1.0)
        self.stop()
        return False

    def _read_loop(self):
        assert self.proc is not None and self.proc.stdout is not None
        try:
            for raw in iter(self.proc.stdout.readline, b""):
                line = raw.decode("utf-8", errors="ignore")
                with self._buf_lock:
                    self._chunks.append(line)
        except Exception:
            pass

    def console_len(self) -> int:
        with self._buf_lock:
            return len(self._chunks)

    def console_since(self, idx: int) -> str:
        with self._buf_lock:
            return "".join(self._chunks[idx:])

    def stop(self):
        if self.proc is not None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            try:
                self.proc.wait(timeout=5)
            except Exception:
                pass
            self.proc = None

    def ensure_ready(self) -> bool:
        if self.is_alive():
            try:
                r = ssh_exec("true", self.port, self.sshkey, timeout=4)
                if r.returncode == 0:
                    return True
            except Exception:
                pass
        return self.start()

    def run_binary(
        self,
        bin_path: Path,
        target_func: str,
        target_patterns: Optional[List[str]] = None,
        timeout_sec: int = DEFAULT_POC_TIMEOUT_SEC,
        repeat: int = 1,
        reboot_after_run: bool = False,
    ) -> dict:
        if not self.ensure_ready():
            return {
                "status": "VM_ERROR",
                "error": "failed to boot or reach isolated QEMU VM",
                "pcs": [],
            }

        run_id = uuid.uuid4().hex[:10]
        banner = f"===LLM_ASSIST_RUN_{run_id}==="
        start_idx = self.console_len()
        try:
            ssh_exec(f"echo '{banner}' > /dev/kmsg || true; rm -f /tmp/kcov.pcs /tmp/poc_bin", self.port, self.sshkey, timeout=6)
        except Exception:
            if not self.start():
                return {"status": "VM_ERROR", "error": "VM unresponsive before upload", "pcs": []}
            start_idx = self.console_len()
            ssh_exec(f"echo '{banner}' > /dev/kmsg || true; rm -f /tmp/kcov.pcs /tmp/poc_bin", self.port, self.sshkey, timeout=6)

        if not scp_to_guest(bin_path, "/tmp/poc_bin", self.port, self.sshkey, timeout=20):
            return {"status": "VM_ERROR", "error": "scp binary to guest failed", "pcs": []}

        guest_cmd = (
            f"chmod +x /tmp/poc_bin && "
            f"POC_TIMEOUT_SEC={int(timeout_sec)} POC_REPEAT={int(repeat)} "
            f"timeout -k 3 {int(timeout_sec) + 3} /tmp/poc_bin"
        )
        timed_out = False
        exit_code = -1
        stdout_s = ""
        stderr_s = ""
        try:
            r = ssh_exec(guest_cmd, self.port, self.sshkey, timeout=timeout_sec + 10)
            exit_code = r.returncode
            stdout_s = r.stdout.decode("utf-8", errors="ignore")
            stderr_s = r.stderr.decode("utf-8", errors="ignore")
            if exit_code in (124, 142):
                timed_out = True
        except subprocess.TimeoutExpired as e:
            timed_out = True
            stdout_s = (e.stdout or b"").decode("utf-8", errors="ignore")
            stderr_s = (e.stderr or b"").decode("utf-8", errors="ignore")

        # Small settle window so serial console flushes any warning/KASAN report
        time.sleep(0.5)

        pcs: List[int] = []
        vm_healthy = self.is_alive()
        if vm_healthy:
            with tempfile.NamedTemporaryFile(prefix="kcov_", suffix=".pcs", delete=False) as tf:
                local_pcs = Path(tf.name)
            try:
                if scp_from_guest("/tmp/kcov.pcs", local_pcs, self.port, self.sshkey, timeout=8):
                    seen = set()
                    for ln in local_pcs.read_text(encoding="utf-8", errors="ignore").splitlines():
                        ln = ln.strip()
                        if ln.startswith("0x"):
                            try:
                                v = int(ln, 16)
                                if v not in seen:
                                    seen.add(v)
                                    pcs.append(v)
                            except ValueError:
                                pass
            finally:
                try:
                    local_pcs.unlink()
                except OSError:
                    pass

        console_raw = self.console_since(start_idx)
        b_idx = console_raw.find(banner)
        console_delta = console_raw[b_idx + len(banner):] if b_idx != -1 else console_raw

        crash_kind, crash_summary, crash_block = analyze_console_crash(
            console_delta, target_func, target_patterns=target_patterns
        )
        dmesg_new = extract_dmesg_delta(console_delta)

        if crash_kind == "target_crash":
            status = "TARGET_CRASH_HIT"
        elif crash_kind == "other_crash":
            status = "OTHER_CRASH"
        elif timed_out:
            status = "TIMEOUT"
        else:
            status = "RUNNING_NO_CRASH"

        # Always recycle -snapshot VM after any crash, timeout, or death so next run is clean
        need_reboot = reboot_after_run or crash_kind != "none" or timed_out or not vm_healthy
        vm_restarted = False
        if need_reboot:
            self.stop()
            vm_restarted = True

        return {
            "status": status,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "stdout": stdout_s[-4000:],
            "stderr": stderr_s[-2000:],
            "dmesg_new": dmesg_new,
            "crash_summary": crash_summary,
            "crash_report": crash_block,
            "pcs": pcs,
            "vm_restarted": vm_restarted,
        }


class QemuDaemon:
    """Session-scoped Unix socket server keeping one isolated -snapshot QEMU VM warm."""

    def __init__(self, sock_path: Path, vm: QemuVM):
        self.sock_path = sock_path
        self.vm = vm
        self._stop_evt = threading.Event()
        self._srv: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def start(self) -> bool:
        if not self.vm.start():
            return False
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
        return True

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
                    req = json.loads(data.decode("utf-8"))
                    with self._lock:
                        resp = self.vm.run_binary(
                            bin_path=Path(req["bin_path"]),
                            target_func=req["target_func"],
                            target_patterns=req.get("target_patterns") or [],
                            timeout_sec=int(req.get("timeout_sec", DEFAULT_POC_TIMEOUT_SEC)),
                            repeat=int(req.get("repeat", 1)),
                            reboot_after_run=bool(req.get("reboot_after_run", False)),
                        )
                    conn.sendall(json.dumps(resp).encode("utf-8"))
                except Exception as e:
                    try:
                        conn.sendall(json.dumps({"status": "VM_ERROR", "error": str(e), "pcs": []}).encode("utf-8"))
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
            self._thread.join(timeout=3)
            self._thread = None
        self.vm.stop()
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass


def run_via_daemon(sock_path: Path, req: dict, timeout_sec: int = 120) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout_sec)
        s.connect(str(sock_path))
        s.sendall(json.dumps(req).encode("utf-8"))
        s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            c = s.recv(65536)
            if not c:
                break
            chunks.append(c)
    return json.loads(b"".join(chunks).decode("utf-8"))
