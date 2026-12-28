#!/usr/bin/env python3
"""Create a strictly isolated OpenCode workspace outside PROJECT."""

import json
import os
import re
import shutil
import stat
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from config import (
    DEFAULT_MAX_EXEC_ITERS,
    DEFAULT_MAX_TOTAL_CALLS,
    DEFAULT_POC_TIMEOUT_SEC,
    DEFAULT_VERSION,
    LLM_ASSIST_DIR,
    WORKSPACE_ROOT,
    archive_root,
    context_eval_dir,
    kernel_src_dir,
    results_dir,
)
from kcov_mapper import annotate_function_coverage, load_kcov_counts, load_symbol_ranges
from kquery_service import KQueryService
from seed_prep import build_starter_poc_c, extract_c_body_snippet

PROMPTS_DIR = LLM_ASSIST_DIR / "prompts"


def _load_agents_md(minimal_context: bool, fast_fuzz: bool = False) -> str:
    if fast_fuzz:
        fname = "AGENTS_fast_fuzz.md"
    else:
        fname = "AGENTS_minimal.md" if minimal_context else "AGENTS.md"
    p = PROMPTS_DIR / fname
    if p.is_file():
        return p.read_text(encoding="utf-8")
    raise FileNotFoundError(f"Missing prompt template: {p}")


def _build_fast_fuzz_starter_poc_c(target_func: str, target_path: str) -> str:
    return f"""/*
 * Watch: (optional: list up to 10 non-inlined kernel functions to monitor in Tier-2 KCOV, e.g. caller_fn, callee_fn)
 * Target-Region: (describe which paths/branches in {target_func} and related upstream/downstream code this harness targets)
 * Setup-And-Ops: (summarize key la_setup_env() prerequisites, each op_* role, and dead ends already ruled out)
 * Potential-Issues: (note any suspicious patterns observed while reading target/related source: races/UAF, bounds, error paths, state ordering)
 */
#include "la_fuzz_input.h"

int la_setup_env(void) {{
    /* TODO: one-time environment scaffold (interfaces, netlink/bt/device open). */
    return 0;
}}

void la_cleanup_iter(void) {{
    /* Optional: clean up temporary kernel objects created inside op_* before _exit(). */
}}

static void op_trigger(la_in_t *in) {{
    /* TODO: implement atomic trigger operation consuming named fields from `in`, e.g.:
     *   uint16_t flags = LA_U16(in, "flags");
     *   uint8_t payload[64];
     *   size_t n = LA_BYTES(in, "payload", payload, sizeof(payload));
     */
    (void)in;
}}

static const la_op_fn_t OPS[] = {{
    op_trigger,
}};

void la_fuzz_one(const uint8_t *buf, size_t len) {{
    la_in_t in = la_in_init(buf, len);
    la_run_ops(&in, OPS, sizeof(OPS) / sizeof(OPS[0]));
}}

/* Initial seed for exec=0 probe (hdr=0x00 -> seq mode, 1 step: op0).
 * Extend with valid initial bytes matching every LA_* call in your op(s). */
const uint8_t LA_SEED_INIT[] = {{
    0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
}};
const size_t LA_SEED_INIT_LEN = sizeof(LA_SEED_INIT);
"""


_BRANCH_LINE_RE = re.compile(r"\b(if|else\s+if|switch|while|WARN_ON|WARN_ON_ONCE|BUG_ON)\b")
_ARROW_FIELD_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*->[A-Za-z_][A-Za-z0-9_]*(?:->[A-Za-z_][A-Za-z0-9_]*)?)\b")
_NOISY_FIELD_PREFIXES = ("current->", "this_cpu", "rcu_", "lock->")


def _extract_candidate_branch_fields(annotated_source: str, max_items: int = 12) -> List[str]:
    """Extract struct member expressions read inside branch/check statements of target source."""
    out: List[str] = []
    seen = set()
    for raw in (annotated_source or "").splitlines():
        if not _BRANCH_LINE_RE.search(raw):
            continue
        for m in _ARROW_FIELD_RE.finditer(raw):
            expr = m.group(1)
            if expr.startswith(_NOISY_FIELD_PREFIXES) or expr in seen:
                continue
            seen.add(expr)
            out.append(expr)
            if len(out) >= max_items:
                return out
    return out


def _write_target_dict(
    out_path: Path,
    const_pairs: List[tuple],
    ast_consts: List[str],
    max_vals: int = 128,
) -> int:
    """Export target-specific integer constants for fast_mutator.c --dict."""
    vals: List[int] = []
    seen = set()

    def _add_int(v: int):
        if len(vals) >= max_vals:
            return
        if v < 0:
            if v >= -65536:
                v = v & 0xFFFFFFFF
            else:
                return
        if v > 0xFFFFFFFFFFFFFFFF:
            return
        if v not in seen:
            seen.add(v)
            vals.append(v)

    for _, raw in const_pairs or []:
        if isinstance(raw, bool):
            continue
        if isinstance(raw, int):
            _add_int(raw)
        elif isinstance(raw, str):
            s = raw.strip()
            try:
                _add_int(int(s, 0))
            except ValueError:
                pass

    for tok in ast_consts or []:
        s = str(tok).strip()
        if not s:
            continue
        try:
            _add_int(int(s, 0))
        except ValueError:
            pass

    if not vals:
        return 0
    lines = ["# target-specific integer constants (auto-extracted from source/AST)"]
    for v in vals:
        lines.append(f"0x{v:x}" if v > 255 else str(v))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(vals)


def _load_kernel_config_summary(version: str) -> str:
    """Read key feature flags from kernels/linux-<ver>/.config for VM Environment Facts."""
    cfg_path = kernel_src_dir(version) / ".config"
    if not cfg_path.is_file():
        return ""
    keys = (
        "CONFIG_DEBUG_INFO_BTF",
        "CONFIG_BPF_SYSCALL",
        "CONFIG_NF_TABLES",
        "CONFIG_USB_RAW_GADGET",
        "CONFIG_UHID",
        "CONFIG_USERFAULTFD",
        "CONFIG_IO_URING",
    )
    vals: Dict[str, str] = {}
    try:
        for ln in cfg_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            for k in keys:
                if ln.startswith(k + "="):
                    vals[k] = ln.split("=", 1)[1].strip()
                elif ln == f"# {k} is not set":
                    vals[k] = "n"
    except Exception:
        return ""
    items = []
    for k in keys:
        v = vals.get(k, "n")
        if k == "CONFIG_DEBUG_INFO_BTF" and v != "y":
            items.append("`CONFIG_DEBUG_INFO_BTF=n` (no `/sys/kernel/btf/vmlinux`; use `BPF_BTF_LOAD` if BTF is needed)")
        else:
            items.append(f"`{k}={v}`")
    return ", ".join(items)


# Layer 2 -> Layer 1 parent dependency map (copied automatically into workspace when derived is mounted)
HARNESS_PARENTS = {
    "dev_uhid.h": "dev_base.h",
    "dev_usb_raw.h": "dev_base.h",
    "dev_usb_gadget.h": "dev_base.h",
    "dev_v4l2.h": "dev_base.h",
    "dev_alsa.h": "dev_base.h",
    "net_nl.h": "net_base.h",
    "net_bt.h": "net_base.h",
    "net_l2.h": "net_base.h",
    "kern_bpf.h": "kern_base.h",
    "kern_iouring.h": "kern_base.h",
}

# Declarative family -> Layer 2 derived primitives (aligned with mapping/family-syzlang.json)
FAMILY_DERIVED_MAP = {
    "drivers/hid": ["dev_uhid.h", "dev_usb_raw.h"],
    "drivers/usb/gadget": ["dev_usb_gadget.h"],
    "drivers/usb": ["dev_usb_raw.h"],
    "drivers/media": ["dev_v4l2.h"],
    "sound": ["dev_alsa.h"],
    "sound/usb": ["dev_alsa.h", "dev_usb_raw.h"],
    "io_uring": ["kern_iouring.h"],
    "net/bluetooth": ["net_bt.h"],
    "net/ax25": ["net_l2.h"],
    "net/netrom": ["net_l2.h"],
    "net/rose": ["net_l2.h"],
    "net/phonet": ["net_l2.h"],
    "net/can": ["net_l2.h"],
    "net/ieee802154": ["net_l2.h"],
    "net/x25": ["net_l2.h"],
    "net/netlink": ["net_nl.h"],
    "net/sched": ["net_nl.h"],
    "net/netfilter": ["net_nl.h"],
    "net/ipv4/netfilter": ["net_nl.h"],
    "net/ipv6/netfilter": ["net_nl.h"],
    "net/bridge/netfilter": ["net_nl.h"],
    "net/netfilter/ipset": ["net_nl.h"],
    "net/netfilter/ipvs": ["net_nl.h"],
    "net/xfrm": ["net_nl.h"],
    "net/wireless": ["net_nl.h"],
    "net/mac80211": ["net_nl.h"],
    "net/devlink": ["net_nl.h"],
    "net/ethtool": ["net_nl.h"],
    "net/core": ["net_nl.h"],
    "kernel/bpf": ["kern_bpf.h"],
}

HELPER_DESCRIPTIONS = {
    "race_helper.h": "`#include \"race_helper.h\"` (Layer 0) — `la_race_run(fn_a, fn_b, arg, rounds)` barrier-synchronized 2-thread concurrency with per-thread KCOV",
    "dev_base.h": "`#include \"dev_base.h\"` (Layer 1 Dev Base) — `la_write_file/str`, `la_read_file`, `la_mkdir_p`, `la_mount_configfs`, `la_driver_bind/unbind`, `la_pci_new_id`, `la_pci_driver_override`",
    "dev_uhid.h": "`#include \"dev_uhid.h\"` (inherits `dev_base.h`) — `la_uhid_create(bus, vid, pid, rdesc, len, name)`, `la_uhid_send_input`, `la_uhid_destroy`",
    "dev_usb_raw.h": "`#include \"dev_usb_raw.h\"` (inherits `dev_base.h`) — `/dev/raw-gadget` + `dummy_udc` enumeration (`la_usb_connect`, `la_usb_disconnect`, `la_usb_ep_write/read`, optional `cfg.ctrl_cb`)",
    "dev_usb_gadget.h": "`#include \"dev_usb_gadget.h\"` (inherits `dev_base.h`) — configfs USB Gadget builder (`la_gadget_find_udc(prefer_iso)`, `la_gadget_create`, `la_gadget_link_and_bind`, `la_gadget_unbind`, `la_gadget_cleanup`)",
    "dev_v4l2.h": "`#include \"dev_v4l2.h\"` (inherits `dev_base.h`) — V4L2 device discovery & MMAP streaming (`la_v4l2_open_by_cap`, `la_v4l2_set_fmt`, `la_v4l2_stream_start`, `la_v4l2_stream_stop`)",
    "dev_alsa.h": "`#include \"dev_alsa.h\"` (inherits `dev_base.h`) — ALSA PCM discovery & frozen deterministic setup (`la_alsa_find_and_open_pcm`, `la_alsa_setup_pcm`, `la_alsa_start/drop/drain`)",
    "net_base.h": "`#include \"net_base.h\"` (Layer 1 Net Base) — `la_if_index`, `la_if_up`, `la_if_set_flags`, `la_if_set_ipv4`, `la_tun_open`",
    "net_nl.h": "`#include \"net_nl.h\"` (inherits `net_base.h`) — `la_nl_open`, `la_nl_msg_init`, `la_nla_put*`, `la_nla_nest_start/end`, `la_nl_send_ack`, `la_genl_resolve_family`",
    "net_bt.h": "`#include \"net_bt.h\"` (inherits `net_base.h`) — `/dev/vhci` virtual Bluetooth controller with auto HCI init handshake (`la_bt_vhci_open/close`) + MGMT socket (`la_bt_mgmt_open/send`)",
    "net_l2.h": "`#include \"net_l2.h\"` (inherits `net_base.h`) — `AF_AX25`/`AF_NETROM`/`AF_ROSE`/`AF_PHONET`/`AF_CAN` constants & `la_ax25_mkiss_open`",
    "kern_base.h": "`#include \"kern_base.h\"` (Layer 1 Kern Base) — `la_write_proc`, `la_memfd_create`, `la_perf_event_open`, `la_perf_open_sw_clock`",
    "kern_bpf.h": "`#include \"kern_bpf.h\"` (inherits `kern_base.h`) — Linux 6.6 aligned `union la_bpf_attr`, eBPF instruction macros (`BPF_MOV64_IMM`, `BPF_LD_MAP_FD`, `BPF_EMIT_CALL`, `BPF_EXIT_INSN`), `la_sys_bpf`, `la_bpf_prog_load`",
    "kern_iouring.h": "`#include \"kern_iouring.h\"` (inherits `kern_base.h`) — `io_uring` ring setup & submission (`la_uring_setup`, `la_uring_get_sqe`, `la_uring_enter`, `la_uring_register`, `la_uring_close`)",
}


_SKIP_CALLER_FILES = (
    "drivers/base/core.c",
    "drivers/base/dd.c",
    "drivers/base/bus.c",
    "fs/ioctl.c",
    "fs/read_write.c",
)


def _select_helper_headers(target_meta: dict) -> tuple:
    """Select Layer 1/2 subsystem helpers from static families/path/boundaries.

    Returns (primary_headers_for_task_md, all_files_to_copy_including_parents).
    """
    tpath = (target_meta.get("path") or "").strip("/").lower()
    sub = (target_meta.get("subsystem") or "").strip("/").lower()
    fams = [f.strip("/").lower() for f in (target_meta.get("families") or []) if f]
    ifaces = " ".join(target_meta.get("interfaces") or []).lower()
    bnds = " ".join(target_meta.get("boundaries") or []).lower()
    ecs = target_meta.get("entry_constraints") or []
    ec_kinds = {str(ec.get("kind") or "").lower() for ec in ecs if isinstance(ec, dict)}

    cand_fams: List[str] = []
    for f in fams + [sub]:
        if f and f not in cand_fams:
            cand_fams.append(f)
    if tpath:
        parts = tpath.split("/")
        for depth in (3, 2, 1):
            if len(parts) >= depth:
                pref = "/".join(parts[:depth])
                if pref not in cand_fams:
                    cand_fams.append(pref)

    primary: List[str] = []
    def add_prim(h: str):
        if h not in primary and (LLM_ASSIST_DIR / "harness" / h).is_file():
            primary.append(h)

    for cf in cand_fams:
        if cf in FAMILY_DERIVED_MAP:
            for h in FAMILY_DERIVED_MAP[cf]:
                add_prim(h)
        elif cf.startswith("drivers/usb/gadget"):
            add_prim("dev_usb_gadget.h")

    if "usb_id" in ec_kinds or "usb_connect" in ifaces or "usb_disconnect" in ifaces or "usb_driver" in bnds:
        add_prim("dev_usb_raw.h")
    if "hid_id" in ec_kinds or "hid_driver" in bnds:
        add_prim("dev_uhid.h")
        add_prim("dev_usb_raw.h")
    if "configfs" in bnds or "configfs" in " ".join(ec_kinds):
        if any("usb" in cf for cf in cand_fams):
            add_prim("dev_usb_gadget.h")
        else:
            add_prim("dev_base.h")
    if "netlink" in bnds or "rtnetlink" in bnds or "genl" in bnds:
        add_prim("net_nl.h")
    if "bpf" in ifaces or "bpf_func_proto" in bnds or "bpf_link" in bnds:
        add_prim("kern_bpf.h")

    tops = {cf.split("/")[0] for cf in cand_fams if cf}
    has_dev = any(h.startswith("dev_") for h in primary)
    has_net = any(h.startswith("net_") for h in primary)
    has_kern = any(h.startswith("kern_") for h in primary)

    if not has_dev and (tops & {"drivers", "block", "sound"} or ec_kinds & {"sysfs_attr", "driver_bind", "module_param"}):
        add_prim("dev_base.h")
    if not has_net and (tops & {"net", "crypto"}):
        add_prim("net_base.h")
    if not has_kern and (tops & {"kernel", "io_uring", "mm", "ipc", "security"}):
        add_prim("kern_base.h")

    add_prim("race_helper.h")

    copy_files: List[str] = []
    for h in primary:
        parent = HARNESS_PARENTS.get(h)
        if parent and parent not in copy_files and (LLM_ASSIST_DIR / "harness" / parent).is_file():
            copy_files.append(parent)
        if h not in copy_files:
            copy_files.append(h)
    return primary, copy_files


def _vm_runtime_env_lines(version: str) -> List[str]:
    lines = [
        "## VM Runtime Environment",
        f"- **Kernel**: Linux `{version}` `x86_64` (`nokaslr`, `panic_on_warn=0`, **KASAN + UBSAN + KCOV** enabled).",
        "- **Privilege & Build**: `poc.c` runs as `root (uid=0, all CAP_*)` inside an isolated `-snapshot` QEMU VM, compiled on host via `gcc -O1 -pthread -static` (note: host glibc/UAPI headers may be slightly older than kernel 6.6; define missing 6.6 UAPI macros/structs directly in `poc.c` if needed).",
        "- **Pre-configured Network Interfaces**: `lo`, `eth0`, `wlan0`/`wlan1` (`mac80211_hwsim`, `phy0..2`), `bond0`, `dummy0`, `gre0`, `gretap0`, `ip6gre0`, `ip6tnl0`, `sit0`, `tunl0`, `ifb0`, `wpan0..1`, `nr0..9`, `rose0..9` (bring interfaces UP via netlink/ioctl if required).",
        "- **Available Device Nodes & FS**: `/dev/raw-gadget` (dummy_hcd USB device emulation), `/dev/uhid`, `/dev/vhci`, `/dev/nbd0..15`, `/dev/net/tun`, `/sys/kernel/debug` (mounted), `/sys/fs/bpf`.",
    ]
    kcfg = _load_kernel_config_summary(version)
    if kcfg:
        lines.append(f"- **Key Kernel `.config` Flags**: {kcfg}.")
    return lines


def _format_entry_constraint(ec: dict) -> str:
    kind = ec.get("kind") or "entry"
    parts = [f"kind=`{kind}`"]
    if ec.get("driver"):
        parts.append(f"driver=`{ec['driver']}`")
    if ec.get("handler"):
        parts.append(f"handler=`{ec['handler']}`")
    if ec.get("file"):
        parts.append(f"file=`kernel_src/{ec['file']}`")
    if ec.get("ids"):
        id_strs = []
        for item in ec["ids"][:6]:
            if isinstance(item, dict):
                id_strs.append("{" + ", ".join(f"{k}={v}" for k, v in item.items()) + "}")
            else:
                id_strs.append(str(item))
        more = f" (+{len(ec['ids']) - 6} more)" if len(ec["ids"]) > 6 else ""
        parts.append("ids=[" + ", ".join(id_strs) + "]" + more)
    if ec.get("usb_probe"):
        up = ec["usb_probe"]
        parts.append("usb_probe=" + json.dumps(up, ensure_ascii=False))
    if ec.get("path"):
        parts.append(f"path=`{ec['path']}`")
    if ec.get("attr"):
        parts.append(f"attr=`{ec['attr']}`")
    if ec.get("name"):
        parts.append(f"name=`{ec['name']}`")
    return ", ".join(parts)


def _diversify_callpaths(raw_entries: List[dict], max_paths: int = 12) -> List[dict]:
    """Select up to max_paths diverse callpath entries via round-robin over distinct boundaries.

    Prevents repetitive sibling drivers (e.g. 10x ndo_start_xmit or 6x read_folio) from
    crowding out distinct entry mechanisms (e.g. nft_expr_ops.eval, file_operations.unlocked_ioctl).
    """
    buckets: Dict[str, List[dict]] = {}
    bucket_order: List[str] = []
    seen_chains = set()
    for entry in raw_entries:
        chain = [f for f in (entry.get("path") or []) if f]
        if not chain:
            continue
        trimmed = chain[-6:]
        entry_fn = chain[0]
        sig = (entry_fn, tuple(trimmed))
        if sig in seen_chains:
            continue
        seen_chains.add(sig)
        bnd = str(entry.get("boundary") or entry.get("interface") or entry_fn)
        if bnd not in buckets:
            buckets[bnd] = []
            bucket_order.append(bnd)
        buckets[bnd].append({
            "entry": entry_fn,
            "path": trimmed,
            "truncated": len(chain) > 6,
            "boundary": str(entry.get("boundary") or ""),
            "interface": str(entry.get("interface") or ""),
        })

    selected: List[dict] = []
    # Round-robin across distinct boundaries so every distinct entry mechanism gets at least 1 slot
    while len(selected) < max_paths and bucket_order:
        next_order = []
        for bnd in bucket_order:
            if len(selected) >= max_paths:
                break
            lst = buckets[bnd]
            if lst:
                selected.append(lst.pop(0))
            if lst:
                next_order.append(bnd)
        bucket_order = next_order
    return selected


def load_target_metadata(target_func: str, version: str = DEFAULT_VERSION) -> dict:
    """Load pure kernel static analysis metadata (directed_target, callpath, AST constraints).

    NEVER reads syz.txt, syz.json, syzbot/, reports/, or syzlang relations.json.
    """
    rdir = results_dir(version) / target_func
    dt_path = rdir / "directed_target.json"
    dt = {}
    if dt_path.is_file():
        dt = (json.loads(dt_path.read_text(encoding="utf-8")).get("directed") or {}).get("target") or {}

    # Load diverse callpath chains (eval50 -> full context/runs -> results)
    cp_entries: List[dict] = []
    total_callpaths = 0
    cand_paths = (
        context_eval_dir(version) / target_func / "callpath.json",
        context_eval_dir(version).parent / f"linux-{version}" / target_func / "callpath.json",
        rdir / "callpath.json",
    )
    for cand in cand_paths:
        if cand.is_file():
            try:
                cp = json.loads(cand.read_text(encoding="utf-8"))
                raw_paths = cp.get("paths") or []
                total_callpaths = len(raw_paths)
                cp_entries = _diversify_callpaths(raw_paths, max_paths=12)
                break
            except Exception:
                pass
    cp_paths: List[List[str]] = [e["path"] for e in cp_entries]

    # Load pure kernel AST constraints (families, interface, boundary, entryConstraints, structTypes, consts)
    families: List[str] = []
    interfaces: List[str] = []
    boundaries: List[str] = []
    struct_types: List[str] = []
    ast_consts: List[str] = []
    ast_strings: List[str] = []
    entry_constraints: List[dict] = []

    c_path = rdir / "constraints.json"
    if c_path.is_file():
        try:
            cdata = json.loads(c_path.read_text(encoding="utf-8"))
            seen_ec = set()
            for p in (cdata.get("paths") or [])[:12]:
                for fm in p.get("families") or []:
                    if fm and str(fm) not in families:
                        families.append(str(fm))
                iface = p.get("interface")
                if iface and iface not in interfaces:
                    interfaces.append(str(iface))
                bnd = p.get("boundary")
                if bnd and bnd not in boundaries:
                    boundaries.append(str(bnd))
                cons = p.get("constraints") or {}
                for st in cons.get("structTypes") or []:
                    if st and st not in struct_types:
                        struct_types.append(str(st))
                for key in ("switchConstSet", "ifConstSet", "flagUnionConstraints", "constValues"):
                    vals = cons.get(key) or []
                    if isinstance(vals, dict):
                        vals = list(vals.keys())
                    for v in vals:
                        sv = str(v)
                        if sv and sv not in ast_consts:
                            ast_consts.append(sv)
                for s in cons.get("stringConstraint") or cons.get("strings") or []:
                    ss = str(s)
                    if ss and ss not in ast_strings:
                        ast_strings.append(ss)
                for ec in cons.get("entryConstraints") or []:
                    if isinstance(ec, dict):
                        sig = json.dumps(ec, sort_keys=True)
                        if sig not in seen_ec:
                            seen_ec.add(sig)
                            entry_constraints.append(ec)
        except Exception:
            pass

    return {
        "func": dt.get("func") or target_func,
        "path": dt.get("path") or "",
        "subsystem": dt.get("subsystem") or "",
        "close_funcs": dt.get("close_funcs") or [],
        "callpaths": cp_paths,
        "callpath_entries": cp_entries,
        "total_callpaths": total_callpaths,
        "families": families,
        "interfaces": interfaces,
        "boundaries": boundaries,
        "struct_types": struct_types[:16],
        "ast_consts": ast_consts[:25],
        "ast_strings": ast_strings[:12],
        "entry_constraints": entry_constraints[:6],
    }


def build_opencode_json(
    version: str = DEFAULT_VERSION,
    use_bwrap: bool = True,
    model: str = "",
    enable_kquery: bool = True,
    mcp_cmd: Optional[List[str]] = None,
) -> dict:
    """Build strict least-privilege opencode.json locking OpenCode to workspace + MCP tools."""
    ksrc = str(kernel_src_dir(version).resolve())
    ext_perm = {"*": "deny"} if use_bwrap else {"*": "deny", f"{ksrc}/*": "allow"}
    use_mcp = bool(mcp_cmd)
    if use_mcp:
        shell_perm: object = "deny"
    else:
        shell_perm = {
            "*": "deny",
            "./run_poc": "allow",
            "./run_poc *": "allow",
        }
        if enable_kquery:
            shell_perm["./kquery"] = "allow"
            shell_perm["./kquery *"] = "allow"

    if enable_kquery:
        read_perm: object = {
            "*": "allow",
            "kernel_src": "deny",
            "kernel_src/*": "deny",
            "*kernel_src*": "deny",
        }
        grep_perm = "deny"
        glob_perm = "deny"
    else:
        read_perm = "allow"
        grep_perm = "allow"
        glob_perm = "allow"

    perm: Dict[str, object] = {
        "*": "deny",
        "read": read_perm,
        "grep": grep_perm,
        "glob": glob_perm,
        "list": "allow",
        "external_directory": ext_perm,
        "edit": {
            "*": "deny",
            "poc.c": "allow",
        },
        "write": {
            "*": "deny",
            "poc.c": "allow",
        },
        "bash": dict(shell_perm) if isinstance(shell_perm, dict) else shell_perm,
        "shell": dict(shell_perm) if isinstance(shell_perm, dict) else shell_perm,
        "execute": "deny",
    }
    if use_mcp:
        perm["la_*"] = "allow"

    cfg: Dict[str, object] = {
        "$schema": "https://opencode.ai/config.json",
        "permission": perm,
    }
    if use_mcp:
        cfg["mcp"] = {
            "servers": {
                "la": {
                    "type": "local",
                    "command": list(mcp_cmd),
                }
            }
        }
    if model:
        cfg["model"] = model
    return cfg


def render_task_md(
    target_meta: dict,
    annotated_target: dict,
    annotated_callers: List[dict],
    version: str = DEFAULT_VERSION,
    syz_text: Optional[str] = None,
    raw_c_snippet: Optional[str] = None,
    baseline_exec: Optional[dict] = None,
    ops_summary: str = "",
    paired_lifecycle_md: str = "",
    key_structs_md: str = "",
    const_pairs: Optional[List[tuple]] = None,
    helper_headers: Optional[List[str]] = None,
    watch_candidates: Optional[dict] = None,
    minimal_context: bool = False,
) -> str:
    fn = target_meta["func"]
    tpath = target_meta["path"]
    callpaths = target_meta["callpaths"]

    parts = [
        f"# Directed Target Task: `{fn}`",
        "",
        f"- **Target function**: `{fn}`",
        f"- **Kernel source file**: `kernel_src/{tpath}`" if tpath else "- **Kernel source file**: (locate via `./kquery func` or grep in `kernel_src/`)",
        f"- **Subsystem**: `{target_meta['subsystem']}`" if target_meta["subsystem"] else "- **Subsystem**: (see source)",
    ]
    cp_entries = target_meta.get("callpath_entries") or []
    total_cp = int(target_meta.get("total_callpaths") or len(callpaths))
    if cp_entries:
        shown = cp_entries[:4] if minimal_context else cp_entries[:12]
        hdr_extra = f" (showing {len(shown)} diverse paths out of {total_cp})" if total_cp > len(shown) else ""
        parts.append(f"- **Sample call chains**{hdr_extra} (pick the single most promising path first; only inspect another path after `./run_poc` shows the first is guarded):")
        for e in shown:
            ch = e["path"]
            ent = e.get("entry") or (ch[0] if ch else "")
            disp = (f"{ent} -> ... -> " + " -> ".join(ch)) if (e.get("truncated") and ent and ch and ent != ch[0]) else " -> ".join(ch)
            bnd = e.get("boundary") or ""
            if bnd and not minimal_context:
                parts.append(f"  - `[{bnd}]` `{disp}`")
            else:
                parts.append(f"  - `{disp}`")
        distinct_entries = []
        for e in shown:
            ch = e["path"]
            ent = e.get("entry") or (ch[0] if ch else "")
            if ent and ent != fn and ent not in distinct_entries:
                distinct_entries.append(ent)
        if len(distinct_entries) > 1 and not minimal_context:
            parts.append(
                "- **Distinct sibling entry candidates**: "
                + ", ".join(f"`{e}`" for e in distinct_entries)
                + " (inspect via `./kquery func <name>` if your first entry is guarded)"
            )

    if not minimal_context:
        # 1. VM Runtime Environment Facts
        parts.append("")
        parts.extend(_vm_runtime_env_lines(version))

        if helper_headers:
            parts.append("")
            parts.append("## Available Local Helper Headers (Read-Only, Optional `#include`)")
            for h in helper_headers:
                desc = HELPER_DESCRIPTIONS.get(h) or ('`#include "' + h + '"`')
                parts.append(f"- {desc}")

        # 2. Static Analysis Hints (Pure Kernel AST & Entry — zero syzlang coupling)
        hint_lines: List[str] = []
        if target_meta.get("interfaces") or target_meta.get("boundaries"):
            ifaces = ", ".join(f"`{x}`" for x in target_meta["interfaces"][:4]) or "(none)"
            bnds = ", ".join(f"`{x}`" for x in target_meta["boundaries"][:4]) or "(none)"
            hint_lines.append(f"- **Entry interface / boundary**: {ifaces} | {bnds}")
        if target_meta.get("entry_constraints"):
            hint_lines.append("- **Driver / device entry constraints**:")
            for ec in target_meta["entry_constraints"][:5]:
                hint_lines.append(f"  - {_format_entry_constraint(ec)}")
        if target_meta.get("ast_consts"):
            hint_lines.append(
                "- **AST branch constants**: "
                + ", ".join(f"`{c}`" for c in target_meta["ast_consts"][:20])
            )
        if target_meta.get("ast_strings"):
            hint_lines.append(
                "- **AST string hints**: "
                + ", ".join(f"`{s}`" for s in target_meta["ast_strings"][:10])
            )
        cand_fields = _extract_candidate_branch_fields(annotated_target.get("annotated_source") or "")
        if cand_fields:
            hint_lines.append(
                "- **Candidate branch-read fields** (align `LA_*` names with these): "
                + ", ".join(f"`{f}`" for f in cand_fields)
            )
        if target_meta.get("exec_ctx_warning"):
            ew_lines = [ln.strip() for ln in str(target_meta["exec_ctx_warning"]).splitlines() if ln.strip()]
            hint_lines.append("- **Execution context / KCOV note**: " + " | ".join(ew_lines[1:4]))
        scen_lines = (target_meta.get("scenario_info") or {}).get("summary_lines") or []
        if scen_lines:
            hint_lines.append("- **Auto-detected trigger scenarios**:")
            for sl in scen_lines[:5]:
                hint_lines.append(f"  - {sl}")

        if hint_lines:
            parts.append("")
            parts.append("## Static Analysis Hints (Interface & AST Constraints)")
            parts.extend(hint_lines)

        if watch_candidates:
            wc_lines: List[str] = []
            c_up = watch_candidates.get("callers") or []
            c_dn = watch_candidates.get("callees") or []
            c_sf = watch_candidates.get("same_file") or []
            if c_up:
                wc_lines.append("- **1-hop upstream callers**: " + ", ".join(f"`{x}`" for x in c_up))
            if c_dn:
                wc_lines.append("- **1-hop downstream callees**: " + ", ".join(f"`{x}`" for x in c_dn))
            if c_sf:
                wc_lines.append("- **Same-file / lifecycle peers**: " + ", ".join(f"`{x}`" for x in c_sf))
            if wc_lines:
                parts.append("")
                parts.append("## Candidate Watch Functions (Dynamic Tier-2 KCOV Menu)")
                parts.append(
                    "KCOV monitors **ONLY** two tiers: **Tier 1** (`" + fn + "`) and **Tier 2** (functions you declare in "
                    "`/* Watch: fn1, fn2, ... */` at the top of `poc.c`, up to **10** symbols). "
                    "No static 1-hop functions are auto-monitored. Pick from this menu or add/remove **any** non-inlined "
                    "kernel function you discover while reading source:"
                )
                parts.extend(wc_lines)

    if baseline_exec or minimal_context:
        parts.append("")
        parts.append("## Round-0 Baseline Coverage")
        parts.append(
            f"- Target `{fn}`: **{annotated_target['hit_pcs']}/{annotated_target['total_pcs']}** KCOV PCs hit"
        )
        for ac in annotated_callers:
            parts.append(f"- Caller `{ac['func']}` (`kernel_src/{ac['file']}`): **{ac['hit_pcs']}/{ac['total_pcs']}** KCOV PCs hit")

    if baseline_exec:
        parts.append(f"- Baseline status: `{baseline_exec.get('status')}` (exit={baseline_exec.get('exit_code')})")
        if baseline_exec.get("dmesg_new"):
            parts.append("- Baseline new `dmesg` lines:")
            parts.append("```text")
            parts.append(baseline_exec["dmesg_new"][:1500])
            parts.append("```")
        if baseline_exec.get("stdout"):
            parts.append("- Baseline stdout (tail):")
            parts.append("```text")
            parts.append(baseline_exec["stdout"][-1200:])
            parts.append("```")

    if annotated_target.get("annotated_source"):
        parts.append("")
        parts.append(f"## Target Source (`kernel_src/{annotated_target['file']}`)")
        parts.append("```c")
        parts.append(annotated_target["annotated_source"])
        parts.append("```")

    for ac in annotated_callers:
        if ac.get("annotated_source"):
            parts.append("")
            parts.append(f"## Upstream Caller Source: `{ac['func']}` (`kernel_src/{ac['file']}`)")
            parts.append("```c")
            parts.append(ac["annotated_source"])
            parts.append("```")

    if not minimal_context:
        if ops_summary:
            parts.append("")
            parts.append("## Pre-extracted Ops Table Bindings")
            parts.append("```c")
            parts.append(ops_summary[:2500])
            parts.append("```")

        if paired_lifecycle_md:
            parts.append("")
            parts.append("## Pre-extracted Ops-Paired Lifecycle Source")
            parts.append(paired_lifecycle_md[:6000])

        if key_structs_md:
            parts.append("")
            parts.append("## Pre-extracted Key Struct / Enum Definitions")
            parts.append(key_structs_md[:5500])

        if const_pairs:
            parts.append("")
            parts.append("## Pre-extracted Macro / Enum Values (`const.index.json`)")
            parts.append("```text")
            rows = []
            for k, v in const_pairs[:36]:
                if isinstance(v, int) and v >= 0:
                    rows.append(f"{k} = {v} (0x{v:x})")
                else:
                    rows.append(f"{k} = {v}")
            # Pack 2 per line for compactness
            for i in range(0, len(rows), 2):
                if i + 1 < len(rows):
                    parts.append(f"{rows[i]:<38s} | {rows[i + 1]}")
                else:
                    parts.append(rows[i])
            parts.append("```")

    if syz_text:
        parts.append("")
        parts.append("## Initial Seed (`.syz` representation)")
        parts.append("```text")
        parts.append(syz_text.strip()[:3000])
        parts.append("```")

    if raw_c_snippet:
        parts.append("")
        parts.append("## Reference `syz-prog2c` Body Snippet")
        parts.append("```c")
        parts.append(raw_c_snippet[:4000])
        parts.append("```")

    parts.append("")
    parts.append("## Next Step")
    if minimal_context:
        parts.append(
            "Inspect the `[MISS]` lines above and related code in `kernel_src/`, "
            "write a clean standard-C trigger inside `poc.c` (`run_poc()`), and run `./run_poc`."
        )
    else:
        parts.append(
            "Using the pre-extracted source, structs, constants, and entry hints above, write a clean standard-C harness "
            "inside `poc.c` and call the `la_run_poc` MCP tool right away. All kernel-source lookups MUST go through the "
            "native MCP tools: `la_kernel_lookup` (`func`, `struct`, `const`, `ops`, `callers`, `callees`, `field`, "
            "`exec_ctx`, `config`, `vm_caps`, `errpaths`), `la_kernel_search`, and `la_kernel_snippet`."
        )
    return "\n".join(parts) + "\n"


def _select_caller_funcs(target_meta: dict, max_callers: int) -> List[str]:
    """Pick top upstream caller functions combining close_funcs and shortest callpath."""
    fn = target_meta["func"]
    chosen: List[str] = []
    seen = {fn}
    # 1. Primary close_funcs first
    for cf in target_meta.get("close_funcs") or []:
        if cf and cf not in seen:
            seen.add(cf)
            chosen.append(cf)
            if len(chosen) >= max_callers:
                return chosen
    # 2. Fill remaining slots from shortest callpaths (walking backwards from target)
    for ch in target_meta.get("callpaths") or []:
        for cf in reversed(ch):
            if cf and cf not in seen:
                seen.add(cf)
                chosen.append(cf)
                if len(chosen) >= max_callers:
                    return chosen
    return chosen


def create_isolated_workspace(
    target_func: str,
    version: str = DEFAULT_VERSION,
    seed_id: str = "seed0",
    syz_text: Optional[str] = None,
    raw_c_text: Optional[str] = None,
    baseline_exec: Optional[dict] = None,
    vm_sock: Optional[Path] = None,
    run_poc_sock: Optional[Path] = None,
    kquery_sock: Optional[Path] = None,
    kquery_svc: Optional[KQueryService] = None,
    minimal_context: bool = False,
    fast_fuzz: bool = False,
    fuzz_budget_sec: int = 35,
    fuzz_min_execs: int = 500,
    fuzz_max_budget_sec: int = 300,
    refine_fuzz_budget_sec: int = 60,
    refine_min_execs: int = 500,
    fuzz_max_execs: int = 10000,
    per_exec_netns: bool = False,
    use_bwrap: bool = True,
    model: str = "",
    max_exec_iters: int = DEFAULT_MAX_EXEC_ITERS,
    max_total_calls: int = DEFAULT_MAX_TOTAL_CALLS,
    timeout_sec: int = DEFAULT_POC_TIMEOUT_SEC,
) -> Dict[str, Path]:
    """Create isolated workspace in /tmp/llm_assist_ws/ plus private archive/state dir."""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:4]
    safe_target = "".join(c if c.isalnum() or c == "_" else "_" for c in target_func)
    ws_dir = WORKSPACE_ROOT / f"{safe_target}_{seed_id}_{ts}"
    ws_dir.mkdir(parents=True, exist_ok=True)

    # Private archive/state directory lives in experiments/.../runs/llm_assist/,
    # completely OUTSIDE ws_dir so OpenCode cannot edit budget or inspect private files.
    priv_dir = archive_root(version) / target_func / f"session_{seed_id}_{ts}"
    priv_dir.mkdir(parents=True, exist_ok=True)

    # 1. Empty .git/ directory stops OpenCode from traversing upward
    (ws_dir / ".git").mkdir(exist_ok=True)

    # 2. Prepare kernel_src ONLY when kquery is disabled (minimal-context ablation);
    #    otherwise all kernel lookups go strictly through bounded `./kquery`.
    ksrc = kernel_src_dir(version).resolve()
    klink = ws_dir / "kernel_src"
    if klink.is_symlink():
        klink.unlink()
    elif klink.is_dir():
        try:
            klink.rmdir()
        except OSError:
            pass
    if minimal_context:
        if use_bwrap:
            klink.mkdir(exist_ok=True)
        else:
            os.symlink(ksrc, klink)

    # 3. Copy kcov_harness.h (read-only) and optional la_fuzz_input.h for --fast-fuzz
    harness_src = LLM_ASSIST_DIR / "harness/kcov_harness.h"
    harness_dst = ws_dir / "kcov_harness.h"
    shutil.copy2(harness_src, harness_dst)
    os.chmod(harness_dst, 0o444)

    if fast_fuzz:
        ff_hdr_src = LLM_ASSIST_DIR / "fast_fuzz/la_fuzz_input.h"
        ff_hdr_dst = ws_dir / "la_fuzz_input.h"
        shutil.copy2(ff_hdr_src, ff_hdr_dst)
        os.chmod(ff_hdr_dst, 0o444)

    # 4. Write mcp_bridge.py, opencode.json & AGENTS.md (read-only)
    enable_kquery = not minimal_context
    sock_timeout = (
        max(180, max(int(fuzz_budget_sec), int(fuzz_max_budget_sec), int(refine_fuzz_budget_sec)) + 120)
        if fast_fuzz
        else 180
    )
    mcp_cmd: Optional[List[str]] = None
    if run_poc_sock is not None or (enable_kquery and kquery_sock is not None):
        bridge_src = LLM_ASSIST_DIR / "mcp_bridge.py"
        bridge_dst = ws_dir / "mcp_bridge.py"
        shutil.copy2(bridge_src, bridge_dst)
        os.chmod(bridge_dst, 0o444)
        mcp_cmd = ["python3", str(bridge_dst), "--run-poc-timeout", str(sock_timeout)]
        if enable_kquery and kquery_sock is not None:
            mcp_cmd.extend(["--kquery-sock", str(kquery_sock)])
        if run_poc_sock is not None:
            mcp_cmd.extend(["--run-poc-sock", str(run_poc_sock)])

    oc_cfg = build_opencode_json(
        version,
        use_bwrap=use_bwrap,
        model=model,
        enable_kquery=enable_kquery,
        mcp_cmd=mcp_cmd,
    )
    oc_path = ws_dir / "opencode.json"
    oc_path.write_text(json.dumps(oc_cfg, indent=2) + "\n", encoding="utf-8")
    os.chmod(oc_path, 0o444)

    agents_path = ws_dir / "AGENTS.md"
    agents_path.write_text(_load_agents_md(minimal_context, fast_fuzz=fast_fuzz), encoding="utf-8")
    os.chmod(agents_path, 0o444)

    # 5. Annotate target & key upstream callers using baseline PCs
    target_meta = load_target_metadata(target_func, version=version)
    syms = load_symbol_ranges(version)
    kcov_counts = load_kcov_counts(version)
    baseline_pcs = (baseline_exec or {}).get("pcs") or []

    ann_target = annotate_function_coverage(
        target_meta["func"],
        baseline_pcs,
        syms,
        kcov_counts,
        version=version,
        file_hint=target_meta["path"],
    )

    caller_names = _select_caller_funcs(target_meta, max_callers=2 if minimal_context else 5)
    ann_callers = []
    max_kept_callers = 2 if minimal_context else 3
    for cf in caller_names:
        ac = annotate_function_coverage(
            cf,
            baseline_pcs,
            syms,
            kcov_counts,
            version=version,
            max_lines=100 if minimal_context else 90,
        )
        if not minimal_context and ac.get("file") in _SKIP_CALLER_FILES and ac.get("file") != target_meta.get("path"):
            continue
        ann_callers.append(ac)
        if len(ann_callers) >= max_kept_callers:
            break
    caller_names = [ac["func"] for ac in ann_callers]

    # 5b. Pre-pack indexed kernel facts (ops, paired lifecycle, key structs, macro values) + generic helpers
    ops_summary = ""
    paired_lifecycle_md = ""
    key_structs_md = ""
    const_pairs: List[tuple] = []
    helper_headers: List[str] = []
    if not minimal_context:
        helper_headers, copy_headers = _select_helper_headers(target_meta)
        for h in copy_headers:
            hsrc = LLM_ASSIST_DIR / "harness" / h
            hdst = ws_dir / h
            shutil.copy2(hsrc, hdst)
            os.chmod(hdst, 0o444)

        svc = kquery_svc if kquery_svc is not None else KQueryService(version=version)
        ops_candidates = [target_meta["func"]]
        cp_entries = target_meta.get("callpath_entries") or []
        if cp_entries:
            for ent in cp_entries:
                ef = ent.get("entry") or ""
                if ef and ef not in ops_candidates:
                    ops_candidates.append(ef)
        else:
            for ch in target_meta.get("callpaths") or []:
                if ch and ch[0] not in ops_candidates:
                    ops_candidates.append(ch[0])
        ops_candidates.extend(caller_names)
        ops_summary = svc.get_ops_summary_for_funcs(ops_candidates, max_tables=2)
        paired_lifecycle_md = svc.get_paired_lifecycle_sources(
            target_meta["func"],
            exclude_funcs=caller_names,
            max_funcs=2,
            max_lines=90,
        )
        key_structs_md = svc.get_key_structs_for_task(
            target_meta.get("struct_types") or [],
            file_hint=target_meta.get("path") or "",
            max_structs=4,
            max_lines_each=50,
        )
        src_texts = [ann_target.get("annotated_source") or ""]
        src_texts.extend(ac.get("annotated_source") or "" for ac in ann_callers)
        src_texts.append(" ".join(target_meta.get("ast_consts") or []))
        const_pairs = svc.extract_source_constants(src_texts, limit=36)
        exec_ctx_txt = svc.query_exec_ctx(target_meta["func"], file_filter=target_meta.get("path") or "")
        target_meta = dict(target_meta)
        if any(k in exec_ctx_txt for k in ("BLINDSPOT", "UNINSTRUMENTED", "USB_URB_CALLBACK", "TIMER_OR_SOFTIRQ")):
            target_meta["exec_ctx_warning"] = exec_ctx_txt
        target_meta["scenario_info"] = svc.analyze_target_scenarios(
            target_meta["func"], file_hint=target_meta.get("path") or ""
        )
        watch_candidates = svc.get_watch_candidates(
            target_meta["func"], target_path=target_meta.get("path") or "", max_each=16
        )
    else:
        watch_candidates = None

    raw_snippet = extract_c_body_snippet(raw_c_text) if raw_c_text else None
    task_md = render_task_md(
        target_meta=target_meta,
        annotated_target=ann_target,
        annotated_callers=ann_callers,
        version=version,
        syz_text=syz_text,
        raw_c_snippet=raw_snippet,
        baseline_exec=baseline_exec,
        ops_summary=ops_summary,
        paired_lifecycle_md=paired_lifecycle_md,
        key_structs_md=key_structs_md,
        const_pairs=const_pairs,
        helper_headers=helper_headers,
        watch_candidates=watch_candidates,
        minimal_context=minimal_context,
    )
    task_path = ws_dir / "task.md"
    task_path.write_text(task_md, encoding="utf-8")
    os.chmod(task_path, 0o444)

    # 6. Write writable starter poc.c
    poc_path = ws_dir / "poc.c"
    if fast_fuzz:
        poc_path.write_text(
            _build_fast_fuzz_starter_poc_c(target_meta["func"], target_meta["path"]),
            encoding="utf-8",
        )
    else:
        poc_path.write_text(
            build_starter_poc_c(target_meta["func"], target_meta["path"], syz_text),
            encoding="utf-8",
        )

    # 6b. In fast-fuzz mode, pre-build Target-Scoped KCOV address ranges & target integer dictionary in priv_dir
    ranges_file = ""
    dict_file = ""
    tpath_s = target_meta.get("path") or ""
    usb_remote = any(
        tpath_s.startswith(p)
        for p in ("drivers/usb/", "drivers/hid/", "drivers/media/usb/", "drivers/net/usb/", "drivers/nfc/")
    )
    use_netns = any(
        tpath_s.startswith(p)
        for p in (
            "net/netfilter/",
            "net/ipv4/netfilter/",
            "net/ipv6/netfilter/",
            "net/bridge/netfilter/",
            "net/ipv4/",
            "net/ipv6/",
            "net/xfrm/",
            "net/sched/",
            "net/openvswitch/",
        )
    )
    if fast_fuzz:
        from fast_fuzz.fast_fuzz_runner import build_target_ranges

        rf = priv_dir / "target_ranges.txt"
        build_target_ranges(
            target_meta["func"],
            rf,
            version=version,
            watch_funcs=[],
            file_hint=target_meta.get("path") or "",
        )
        ranges_file = str(rf)

        df = priv_dir / "target_dict.txt"
        n_dict = _write_target_dict(df, const_pairs, target_meta.get("ast_consts") or [])
        if n_dict > 0:
            dict_file = str(df)

    # 7. Write private session state JSON (outside workspace!)
    state_path = priv_dir / "session_state.json"
    state = {
        "version": version,
        "target": target_func,
        "eff_func": target_meta["func"],
        "target_path": target_meta["path"],
        "close_funcs": target_meta["close_funcs"][:4],
        "callpaths": (target_meta.get("callpaths") or [])[:12],
        "callpath_entries": (target_meta.get("callpath_entries") or [])[:12],
        "minimal_context": minimal_context,
        "fast_fuzz": fast_fuzz,
        "fuzz_budget_sec": int(fuzz_budget_sec),
        "fuzz_min_execs": int(fuzz_min_execs),
        "fuzz_max_budget_sec": int(fuzz_max_budget_sec),
        "refine_fuzz_budget_sec": int(refine_fuzz_budget_sec),
        "refine_min_execs": int(refine_min_execs),
        "fuzz_max_execs": int(fuzz_max_execs),
        "auto_scenarios": (target_meta.get("scenario_info") or {}).get("scenarios") or [],
        "auto_scenario_lines": (target_meta.get("scenario_info") or {}).get("summary_lines") or [],
        "auto_race_focus": bool((target_meta.get("scenario_info") or {}).get("auto_race_focus", False)),
        "auto_fault_inject": bool((target_meta.get("scenario_info") or {}).get("auto_fault_inject", True)),
        "ranges_file": ranges_file,
        "dict_file": dict_file,
        "usb_remote": usb_remote,
        "use_netns": use_netns,
        "per_exec_netns": bool(per_exec_netns and use_netns),
        "ws_dir": str(ws_dir),
        "priv_dir": str(priv_dir),
        "vm_sock": str(vm_sock) if vm_sock else "",
        "max_exec_iters": max_exec_iters,
        "max_total_calls": max_total_calls,
        "timeout_sec": timeout_sec,
        "exec_iters": 0,
        "total_calls": 0,
        "best_target_pcs": ann_target["hit_pcs"],
        "best_target_lines": ann_target["hit_lines"],
        "seen_target_lines": ann_target["hit_lines"],
        "best_iter": 0,
        "phase_mode": "explore" if fast_fuzz else "single",
        "refine_slot": "",
        "portfolio": [],
        "hit_crash": False,
    }
    state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    if syz_text:
        (priv_dir / "seed.syz").write_text(syz_text, encoding="utf-8")
    if raw_c_text:
        (priv_dir / "seed_raw.c").write_text(raw_c_text, encoding="utf-8")

    # 8. Write executable ./run_poc inside workspace.
    # When run_poc_sock is provided (bwrap mode), ./run_poc is a pure Unix-socket
    # client with ZERO references to host project/archive/vmlinux paths.
    sock_timeout = (
        max(180, max(int(fuzz_budget_sec), int(fuzz_max_budget_sec), int(refine_fuzz_budget_sec)) + 120)
        if fast_fuzz
        else 180
    )
    wrapper = ws_dir / "run_poc"
    if run_poc_sock is not None:
        wrapper.write_text(
            f"#!/usr/bin/env python3\n"
            f"import argparse, json, socket, sys\n"
            f"ap = argparse.ArgumentParser()\n"
            f"ap.add_argument('--repeat', type=int, default=1)\n"
            f"ap.add_argument('--reboot', action='store_true')\n"
            f"args = ap.parse_args()\n"
            f"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            f"s.settimeout({sock_timeout})\n"
            f"s.connect({str(run_poc_sock)!r})\n"
            f"s.sendall(json.dumps({{'repeat': args.repeat, 'reboot': args.reboot}}).encode('utf-8'))\n"
            f"s.shutdown(socket.SHUT_WR)\n"
            f"chunks = []\n"
            f"while True:\n"
            f"    c = s.recv(65536)\n"
            f"    if not c: break\n"
            f"    chunks.append(c)\n"
            f"s.close()\n"
            f"sys.stdout.write(b''.join(chunks).decode('utf-8', errors='replace'))\n",
            encoding="utf-8",
        )
    else:
        run_poc_cli = LLM_ASSIST_DIR / "run_poc_cli.py"
        wrapper.write_text(
            f"#!/usr/bin/env python3\n"
            f"import argparse, subprocess, sys\n"
            f"ap = argparse.ArgumentParser(prog='./run_poc')\n"
            f"ap.add_argument('--repeat', type=int, default=1)\n"
            f"ap.add_argument('--reboot', action='store_true')\n"
            f"args = ap.parse_args()\n"
            f"cmd = [sys.executable, {str(run_poc_cli)!r}, '--state', {str(state_path)!r}, '--repeat', str(args.repeat)]\n"
            f"if args.reboot: cmd.append('--reboot')\n"
            f"raise SystemExit(subprocess.call(cmd))\n",
            encoding="utf-8",
        )
    os.chmod(wrapper, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

    # 9. Write executable ./kquery inside workspace (enhanced mode only).
    if enable_kquery:
        kq_wrapper = ws_dir / "kquery"
        if kquery_sock is not None:
            kq_wrapper.write_text(
                f"#!/usr/bin/env python3\n"
                f"import argparse, json, socket, sys\n"
                f"ap = argparse.ArgumentParser(prog='./kquery')\n"
                f"ap.add_argument('cmd', choices=['func', 'struct', 'const', 'ops', 'callers', 'callees', 'field', 'exec_ctx', 'config', 'vm_caps', 'errpaths', 'search', 'snippet'])\n"
                f"ap.add_argument('arg', nargs='?', default='')\n"
                f"ap.add_argument('--file', default='')\n"
                f"ap.add_argument('--grep', action='store_true')\n"
                f"args = ap.parse_args()\n"
                f"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                f"s.settimeout(30)\n"
                f"s.connect({str(kquery_sock)!r})\n"
                f"req = {{'cmd': args.cmd, 'arg': args.arg, 'file': args.file, 'grep': args.grep}}\n"
                f"s.sendall(json.dumps(req).encode('utf-8'))\n"
                f"s.shutdown(socket.SHUT_WR)\n"
                f"chunks = []\n"
                f"while True:\n"
                f"    c = s.recv(65536)\n"
                f"    if not c: break\n"
                f"    chunks.append(c)\n"
                f"s.close()\n"
                f"sys.stdout.write(b''.join(chunks).decode('utf-8', errors='replace') + '\\n')\n",
                encoding="utf-8",
            )
        else:
            kq_cli = LLM_ASSIST_DIR / "kquery_service.py"
            kq_wrapper.write_text(
                f"#!/usr/bin/env bash\n"
                f"set -euo pipefail\n"
                f"exec python3 {kq_cli} -v {version} \"$@\"\n",
                encoding="utf-8",
            )
        os.chmod(kq_wrapper, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

    return {
        "ws_dir": ws_dir,
        "priv_dir": priv_dir,
        "state_path": state_path,
        "poc_path": poc_path,
    }
