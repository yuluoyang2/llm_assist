#!/usr/bin/env python3
"""Read-only fast kernel symbol/AST/callgraph query service for llm_assist.

Backs both:
  1. Pre-packing compact context into task.md (workspace.py)
  2. In-sandbox `./kquery` Unix-socket CLI (KQueryDaemon) so OpenCode can query
     functions, structs/enums, macros/constants, ops tables, and callers/callees
     in milliseconds without exposing host paths or scanning kernel_src/.

STRICT ZERO-LEAKAGE GUARANTEE:
  Only reads data/linux-<ver>/{source,callgraph}/, llm_assist/.cache/, and
  kernels/linux-<ver>/ source files. Never touches syzbot/, syz.txt, reports/,
  or experiments/.
"""

import argparse
import json
import os
import re
import socket
import subprocess
import threading
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from config import (
    CACHE_DIR,
    DEFAULT_VERSION,
    callees_index_path,
    callers_index_path,
    const_index_path,
    func_index_path,
    kcov_symbols_path,
    kernel_src_dir,
    ops_jsonl_path,
)

# Regex matching top-level struct / enum / union definitions in kernel headers.
_STRUCT_DEF_RE = re.compile(
    r"^\s*(?:typedef\s+)?(struct|enum|union)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:__[a-zA-Z0-9_() ]+\s*)?(\{)?\s*$"
)
_STRUCT_SINGLELINE_RE = re.compile(
    r"^\s*(?:typedef\s+)?(struct|enum|union)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{.*\};"
)

_GENERIC_FRAMEWORK_STRUCTS = frozenset({
    "class_interface", "subsys_private", "hid_driver", "usb_driver",
    "device_driver", "device", "kobject", "file_operations", "inode",
    "dentry", "file", "sk_buff", "net_device", "sock", "net", "module",
    "task_struct", "mm_struct", "vm_area_struct", "work_struct", "delayed_work",
})

# Common boilerplate macros to skip when auto-extracting constants for task.md
_BORING_MACROS = frozenset({
    "NULL", "TRUE", "FALSE", "EOF", "EINVAL", "ENOMEM", "ENOENT", "EEXIST",
    "EBUSY", "EPERM", "EACCES", "EAGAIN", "EWOULDBLOCK", "EFAULT", "ENODEV",
    "ENOSPC", "ERANGE", "EOPNOTSUPP", "ENOTSUPP", "EPROTONOSUPPORT", "EAFNOSUPPORT",
    "EPROTO", "EINTR", "ETIMEDOUT", "ENOBUFS", "EMSGSIZE", "EPIPE", "EIO",
    "ENXIO", "ESRCH", "E2BIG", "EALREADY", "EINPROGRESS", "EISCONN", "ENOTCONN",
    "ECONNREFUSED", "ECONNRESET", "ENETUNREACH", "EHOSTUNREACH", "EADDRINUSE",
    "EADDRNOTAVAIL", "ENOPROTOOPT", "ESOCKTNOSUPPORT", "EDESTADDRREQ", "EBADF",
    "GFP_KERNEL", "GFP_ATOMIC", "GFP_NOWAIT", "GFP_NOIO", "GFP_NOFS", "GFP_USER",
    "__GFP_ZERO", "__GFP_NOWARN", "KERN_ERR", "KERN_WARNING", "KERN_INFO",
    "KERN_DEBUG", "KERN_NOTICE", "KERN_CRIT", "KERN_ALERT", "KERN_EMERG",
    "WARN_ON", "WARN_ON_ONCE", "BUG_ON", "BUG", "WARN", "WARN_ONCE",
    "LIKELY", "UNLIKELY", "IS_ERR", "PTR_ERR", "ERR_PTR", "IS_ERR_OR_NULL",
    "ARRAY_SIZE", "BIT", "BITS_PER_LONG", "PAGE_SIZE", "PAGE_SHIFT", "PAGE_MASK",
    "INT_MAX", "INT_MIN", "UINT_MAX", "LONG_MAX", "ULONG_MAX", "U8_MAX", "U16_MAX",
    "U32_MAX", "U64_MAX", "S32_MAX", "SIZE_MAX", "HZ", "NSEC_PER_SEC", "USEC_PER_SEC",
    "MSEC_PER_SEC", "MAX_ERRNO", "O_RDONLY", "O_WRONLY", "O_RDWR", "O_NONBLOCK",
    "O_CLOEXEC", "O_CREAT", "SEEK_SET", "SEEK_CUR", "SEEK_END",
    "TASK_RUNNING", "TASK_INTERRUPTIBLE", "TASK_UNINTERRUPTIBLE",
    "EXPORT_SYMBOL", "EXPORT_SYMBOL_GPL", "MODULE_LICENSE",
    "MAX", "MIN", "ALIGN", "ROUND_UP", "DIV_ROUND_UP",
})


def _extract_brace_block(
    file_path: Path,
    start_line: int,
    max_lines: Optional[int] = None,
    stop_on_semicolon: bool = False,
) -> str:
    """Extract a C function, struct/enum, or static table starting at 1-based start_line."""
    if not file_path.is_file():
        return ""
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return ""
    idx = max(0, start_line - 1)
    if idx >= len(lines):
        return ""

    # Include 1-2 lines above if signature/declaration starts on previous line (e.g. return type)
    begin = idx
    if not stop_on_semicolon and begin > 0:
        prev = lines[begin - 1].strip()
        if prev and not prev.endswith((";", "{", "}", "*/", ":")) and not prev.startswith(("#", "//", "/*")):
            begin -= 1

    out: List[str] = []
    depth = 0
    seen_brace = False
    cap = max_lines if (max_lines is not None and max_lines > 0) else 2000
    end = min(len(lines), begin + cap)
    for i in range(begin, end):
        ln = lines[i]
        out.append(f"{i + 1:6d} | {ln}")
        # Strip string/char literals and // comments crudely for brace counting
        code = ln.split("//", 1)[0]
        in_str = ""
        esc = False
        for ch in code:
            if esc:
                esc = False
                continue
            if ch == "\\" and in_str:
                esc = True
                continue
            if in_str:
                if ch == in_str:
                    in_str = ""
                continue
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                depth += 1
                seen_brace = True
            elif ch == "}":
                depth = max(0, depth - 1)
        if seen_brace and depth == 0:
            if not stop_on_semicolon or ";" in code:
                break
        elif stop_on_semicolon and not seen_brace and ";" in code and i > idx:
            break
    if max_lines is not None and len(out) >= max_lines and (not seen_brace or depth > 0):
        out.append(f"       | ... (truncated at {max_lines} lines; see kernel_src for full definition)")
    return "\n".join(out)


def _normalize_rel_path(raw: str, ksrc: Path) -> str:
    s = raw.strip()
    prefix = str(ksrc.resolve()).rstrip("/") + "/"
    if s.startswith(prefix):
        return s[len(prefix):]
    # Handle alternate absolute root ending in /linux-<ver>/
    m = re.search(r"/linux-[0-9]+\.[0-9]+(?:\.[0-9]+)?/(.+)$", s)
    if m:
        return m.group(1)
    return s.lstrip("/")


def _build_or_load_struct_index(version: str) -> Dict[str, List[dict]]:
    """Build or load cached header index of struct/enum/union definitions."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = CACHE_DIR / f"struct_index_{version}.json"
    if cache_path.is_file():
        try:
            return json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            pass

    ksrc = kernel_src_dir(version)
    index: Dict[str, List[dict]] = {}
    scan_roots = [
        (ksrc / "include/uapi", True),
        (ksrc / "arch/x86/include/uapi", True),
        (ksrc / "include/linux", False),
        (ksrc / "include/net", False),
        (ksrc / "include/scsi", False),
        (ksrc / "include/sound", False),
        (ksrc / "include/media", False),
        (ksrc / "include/rdma", False),
    ]
    for root, is_uapi in scan_roots:
        if not root.is_dir():
            continue
        for hpath in sorted(root.rglob("*.h")):
            rel = str(hpath.relative_to(ksrc))
            try:
                lines = hpath.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            n = len(lines)
            for i, ln in enumerate(lines):
                if "struct " not in ln and "enum " not in ln and "union " not in ln:
                    continue
                if ln.lstrip().startswith(("*", "//", "/*", "extern ", "static inline")):
                    continue
                m1 = _STRUCT_SINGLELINE_RE.match(ln)
                if m1:
                    kind, name = m1.group(1), m1.group(2)
                    index.setdefault(name, []).append(
                        {"kind": kind, "file": rel, "line": i + 1, "uapi": is_uapi}
                    )
                    continue
                m = _STRUCT_DEF_RE.match(ln)
                if not m:
                    continue
                kind, name, has_brace = m.group(1), m.group(2), bool(m.group(3))
                if not has_brace:
                    # Only record if next non-empty line opens '{' (skip forward decls `struct foo;`)
                    if i + 1 < n and lines[i + 1].lstrip().startswith("{"):
                        has_brace = True
                if has_brace:
                    index.setdefault(name, []).append(
                        {"kind": kind, "file": rel, "line": i + 1, "uapi": is_uapi}
                    )

    # Sort each symbol's entries so UAPI headers come first
    for name in list(index.keys()):
        index[name].sort(key=lambda e: (0 if e["uapi"] else 1, e["file"], e["line"]))

    tmp = cache_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(index), encoding="utf-8")
    os.replace(tmp, cache_path)
    return index


def _build_or_load_ops_index(version: str) -> dict:
    """Build or load compact ops index from data/linux-<ver>/source/ops.jsonl.

    Stores both `by_handler` and `by_table` with file + table_line (no duplicated
    table_source text, which is read directly from kernel_src on demand).
    """
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = CACHE_DIR / f"ops_index_{version}.json"
    ops_src = ops_jsonl_path(version)
    if cache_path.is_file():
        try:
            if not ops_src.is_file() or cache_path.stat().st_mtime >= ops_src.stat().st_mtime:
                return json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            pass

    ksrc = kernel_src_dir(version)
    by_handler: Dict[str, List[dict]] = {}
    by_table: Dict[str, List[dict]] = {}
    seen_table = set()

    if ops_src.is_file():
        with open(ops_src, encoding="utf-8", errors="ignore") as f:
            for raw in f:
                if not raw.strip():
                    continue
                try:
                    rec = json.loads(raw)
                except Exception:
                    continue
                handler = rec.get("handler") or ""
                table = rec.get("table") or ""
                rel_file = _normalize_rel_path(rec.get("file") or "", ksrc)
                tline = int(rec.get("table_line") or rec.get("line") or 0)
                line = int(rec.get("line") or 0)
                entry = {
                    "kind": rec.get("kind") or "",
                    "table": table,
                    "table_type": rec.get("table_type") or "",
                    "field": rec.get("field") or "",
                    "index": rec.get("index") or "",
                    "file": rel_file,
                    "line": line,
                    "table_line": tline,
                    "function": rec.get("function") or "",
                }
                if handler:
                    lst = by_handler.setdefault(handler, [])
                    if len(lst) < 12:
                        lst.append(entry)
                if table and rec.get("kind") == "ops_init":
                    tkey = (table, rel_file, tline)
                    if tkey not in seen_table:
                        seen_table.add(tkey)
                        tlst = by_table.setdefault(table, [])
                        if len(tlst) < 6:
                            tlst.append({
                                "table": table,
                                "table_type": rec.get("table_type") or "",
                                "file": rel_file,
                                "table_line": tline,
                            })

    data = {"by_handler": by_handler, "by_table": by_table}
    tmp = cache_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, cache_path)
    return data


class KQueryService:
    """Thread-safe lazy-loading read-only query engine over data/linux-<ver>/."""

    def __init__(self, version: str = DEFAULT_VERSION):
        self.version = version
        self.ksrc = kernel_src_dir(version)
        self._lock = threading.Lock()
        self._func_index: Optional[Dict[str, List[dict]]] = None
        self._const_index: Optional[Dict[str, int]] = None
        self._struct_index: Optional[Dict[str, List[dict]]] = None
        self._ops_index: Optional[dict] = None
        self._callers_index: Optional[Dict[str, List[dict]]] = None
        self._callees_index: Optional[Dict[str, List[dict]]] = None
        self._kcov_counts: Optional[Dict[str, int]] = None
        self._kconfig_map: Optional[Dict[str, str]] = None
        self._file_funcs_cache: Dict[str, List[Tuple[int, str]]] = {}

    def _get_func_index(self) -> Dict[str, List[dict]]:
        if self._func_index is None:
            with self._lock:
                if self._func_index is None:
                    p = func_index_path(self.version)
                    self._func_index = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
        return self._func_index

    def _get_const_index(self) -> Dict[str, int]:
        if self._const_index is None:
            with self._lock:
                if self._const_index is None:
                    p = const_index_path(self.version)
                    self._const_index = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
        return self._const_index

    def _get_struct_index(self) -> Dict[str, List[dict]]:
        if self._struct_index is None:
            with self._lock:
                if self._struct_index is None:
                    self._struct_index = _build_or_load_struct_index(self.version)
        return self._struct_index

    def _get_ops_index(self) -> dict:
        if self._ops_index is None:
            with self._lock:
                if self._ops_index is None:
                    self._ops_index = _build_or_load_ops_index(self.version)
        return self._ops_index

    def _get_callers_index(self) -> Dict[str, List[dict]]:
        if self._callers_index is None:
            with self._lock:
                if self._callers_index is None:
                    p = callers_index_path(self.version)
                    self._callers_index = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
        return self._callers_index

    def _get_callees_index(self) -> Dict[str, List[dict]]:
        if self._callees_index is None:
            with self._lock:
                if self._callees_index is None:
                    p = callees_index_path(self.version)
                    self._callees_index = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
        return self._callees_index

    def _get_kcov_counts(self) -> Dict[str, int]:
        if self._kcov_counts is None:
            with self._lock:
                if self._kcov_counts is None:
                    p = kcov_symbols_path(self.version)
                    if p.is_file():
                        try:
                            self._kcov_counts = json.loads(p.read_text(encoding="utf-8")).get("symbols") or {}
                        except Exception:
                            self._kcov_counts = {}
                    else:
                        self._kcov_counts = {}
        return self._kcov_counts

    def _get_kconfig_map(self) -> Dict[str, str]:
        if self._kconfig_map is None:
            with self._lock:
                if self._kconfig_map is None:
                    cfg: Dict[str, str] = {}
                    p = self.ksrc / ".config"
                    if p.is_file():
                        for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                            if ln.startswith("CONFIG_") and "=" in ln:
                                k, v = ln.split("=", 1)
                                cfg[k.strip()] = v.strip()
                            elif ln.startswith("# CONFIG_") and ln.endswith(" is not set"):
                                k = ln[2:-len(" is not set")].strip()
                                cfg[k] = "n"
                    self._kconfig_map = cfg
        return self._kconfig_map

    def _enclosing_func_for_line(self, rel_file: str, line_no: int) -> str:
        """Find enclosing function name in rel_file for 1-based line_no via func.index.json."""
        if rel_file not in self._file_funcs_cache:
            fidx = self._get_func_index()
            items: List[Tuple[int, str]] = []
            for fname, locs in fidx.items():
                for loc in locs:
                    if loc.get("file") == rel_file:
                        items.append((int(loc.get("line") or 0), fname))
            items.sort()
            self._file_funcs_cache[rel_file] = items
        items = self._file_funcs_cache[rel_file]
        best = "<file-scope>"
        for start_l, fname in items:
            if start_l <= line_no:
                best = fname
            else:
                break
        return best

    # ---- High-level lookup methods ----

    def query_func(
        self,
        name: str,
        file_filter: str = "",
        max_lines: Optional[int] = None,
        grep: bool = False,
    ) -> str:
        idx = self._get_func_index()
        if grep:
            matches = []
            low = name.lower()
            for fname, locs in idx.items():
                if low in fname.lower():
                    for loc in locs:
                        if file_filter and file_filter not in loc.get("file", ""):
                            continue
                        matches.append(f"{fname}  ({loc['file']}:{loc['line']})")
                        if len(matches) >= 50:
                            break
                if len(matches) >= 50:
                    break
            if not matches:
                return f"No functions matching '{name}'."
            return f"Functions matching '{name}' (showing up to 50):\n" + "\n".join(matches)

        locs = list(idx.get(name) or [])
        if file_filter:
            filtered = [l for l in locs if file_filter in l.get("file", "")]
            if filtered:
                locs = filtered
        if not locs:
            # Suggest prefix matches
            cands = [k for k in idx.keys() if name in k][:15]
            hint = f"\nDid you mean: {', '.join(cands)}" if cands else ""
            return f"Function '{name}' not found in func.index.json.{hint}"

        blocks = []
        for loc in locs[:3]:
            rel = loc["file"]
            line = int(loc["line"])
            src = _extract_brace_block(self.ksrc / rel, line, max_lines=max_lines, stop_on_semicolon=False)
            blocks.append(f"### {name} (kernel_src/{rel}:{line})\n{src}")
        if len(locs) > 3:
            blocks.append(f"... ({len(locs) - 3} more definitions; use --file <substr> to filter)")
        return "\n\n".join(blocks)

    def _find_local_struct(self, name: str, rel_file: str) -> Optional[Tuple[str, int, str]]:
        p = self.ksrc / rel_file
        if not p.is_file():
            return None
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            return None
        pat = re.compile(rf"^\s*(?:typedef\s+)?(struct|enum|union)\s+{re.escape(name)}\b")
        for i, ln in enumerate(lines):
            m = pat.match(ln)
            if not m:
                continue
            if "{" in ln or (i + 1 < len(lines) and lines[i + 1].lstrip().startswith("{")):
                return (rel_file, i + 1, m.group(1))
        return None

    def query_struct(
        self,
        name: str,
        file_hint: str = "",
        max_lines: int = 120,
        uapi_only: bool = False,
    ) -> str:
        clean = re.sub(r"^(?:struct|enum|union)\s+", "", name.strip())
        idx = self._get_struct_index()
        locs = list(idx.get(clean) or [])
        if uapi_only:
            locs = [l for l in locs if l.get("uapi")]

        if not locs and file_hint:
            # Fallback: search the target's own .c file or same-directory .h files
            found = self._find_local_struct(clean, file_hint)
            if found:
                locs = [{"file": found[0], "line": found[1], "kind": found[2], "uapi": False}]
            else:
                parent_dir = (self.ksrc / file_hint).parent
                if parent_dir.is_dir():
                    for h in sorted(parent_dir.glob("*.h"))[:20]:
                        rel = str(h.relative_to(self.ksrc))
                        found = self._find_local_struct(clean, rel)
                        if found:
                            locs.append({"file": found[0], "line": found[1], "kind": found[2], "uapi": False})
                            break

        if not locs:
            cands = [k for k in idx.keys() if clean.lower() in k.lower()][:15]
            hint = f"\nSimilar structs/enums: {', '.join(cands)}" if cands else ""
            return f"Struct/enum '{clean}' not found in header index.{hint}"

        blocks = []
        for loc in locs[:2]:
            rel = loc["file"]
            line = int(loc["line"])
            kind = loc.get("kind", "struct")
            src = _extract_brace_block(self.ksrc / rel, line, max_lines=max_lines, stop_on_semicolon=True)
            tag = " [UAPI]" if loc.get("uapi") else ""
            blocks.append(f"### {kind} {clean}{tag} (kernel_src/{rel}:{line})\n{src}")
        return "\n\n".join(blocks)

    def query_const(self, pattern: str, limit: int = 40) -> str:
        cidx = self._get_const_index()
        q = pattern.strip()
        if q in cidx:
            val = cidx[q]
            lines = [f"{q} = {val} (0x{val:x})" if isinstance(val, int) and val >= 0 else f"{q} = {val}"]
            # Also include sibling prefix matches if short exact hit is a base prefix
            pref = [k for k in cidx.keys() if k != q and k.startswith(q + "_")][:15]
            for k in pref:
                v = cidx[k]
                lines.append(f"{k} = {v} (0x{v:x})" if isinstance(v, int) and v >= 0 else f"{k} = {v}")
            return "\n".join(lines)

        # Prefix match first, then substring match
        pref = sorted(k for k in cidx.keys() if k.startswith(q))
        if not pref:
            qlow = q.lower()
            pref = sorted(k for k in cidx.keys() if qlow in k.lower())
        if not pref:
            return f"No constants matching '{q}' in const.index.json."
        out = []
        for k in pref[:limit]:
            v = cidx[k]
            out.append(f"{k} = {v} (0x{v:x})" if isinstance(v, int) and v >= 0 else f"{k} = {v}")
        if len(pref) > limit:
            out.append(f"... ({len(pref) - limit} more matches; narrow your prefix)")
        return "\n".join(out)

    def query_ops(self, name: str, max_tables: int = 3, max_lines: int = 60) -> str:
        oidx = self._get_ops_index()
        by_h = oidx.get("by_handler") or {}
        by_t = oidx.get("by_table") or {}

        entries = list(by_h.get(name) or [])
        tables = list(by_t.get(name) or [])
        if not entries and not tables:
            cands = [k for k in by_h.keys() if name in k][:8] + [k for k in by_t.keys() if name in k][:8]
            hint = f"\nSimilar ops handlers/tables: {', '.join(cands)}" if cands else ""
            return f"No ops bindings found for '{name}'.{hint}"

        out: List[str] = []
        shown_tables = set()
        for e in entries[:max_tables]:
            kind = e.get("kind")
            rel = e.get("file", "")
            tline = int(e.get("table_line") or e.get("line") or 0)
            hdr = (
                f"### ops ({kind}): {e.get('table_type')} {e.get('table')}.{e.get('field')}"
                + (f"[{e.get('index')}]" if e.get("index") else "")
                + f" = {name}  (kernel_src/{rel}:{e.get('line')})"
            )
            if kind == "ops_init" and tline > 0:
                tkey = (rel, tline)
                if tkey not in shown_tables:
                    shown_tables.add(tkey)
                    src = _extract_brace_block(self.ksrc / rel, tline, max_lines=max_lines, stop_on_semicolon=True)
                    out.append(f"{hdr}\n{src}")
                else:
                    out.append(hdr)
            else:
                fn = e.get("function") or ""
                out.append(f"{hdr} (assigned inside `{fn}`)")

        for t in tables[:max_tables]:
            rel = t.get("file", "")
            tline = int(t.get("table_line") or 0)
            tkey = (rel, tline)
            if tkey in shown_tables:
                continue
            shown_tables.add(tkey)
            src = _extract_brace_block(self.ksrc / rel, tline, max_lines=max_lines, stop_on_semicolon=True)
            out.append(f"### ops table: {t.get('table_type')} {t.get('table')} (kernel_src/{rel}:{tline})\n{src}")
        return "\n\n".join(out)

    def query_callers(self, name: str, limit: int = 30) -> str:
        cidx = self._get_callers_index()
        recs = cidx.get(name) or []
        if not recs:
            return f"No callers recorded for '{name}' in callers.index.json."
        # Direct/both first, then indirect
        ordered = sorted(recs, key=lambda r: (0 if r.get("kind") in ("direct", "both") else 1, r.get("file", ""), r.get("function", "")))
        lines = [f"Callers of `{name}` ({len(ordered)} total, showing up to {limit}):"]
        for r in ordered[:limit]:
            lines.append(f"  - [{r.get('kind', '?'):8s}] {r.get('function')}  (kernel_src/{r.get('file')})")
        if len(ordered) > limit:
            lines.append(f"  ... ({len(ordered) - limit} more)")
        return "\n".join(lines)

    def query_callees(self, name: str, file_filter: str = "", limit: int = 40) -> str:
        cidx = self._get_callees_index()
        recs = cidx.get(name) or []
        if file_filter:
            filtered = [r for r in recs if file_filter in r.get("file", "")]
            if filtered:
                recs = filtered
        if not recs:
            return f"No callees recorded for '{name}' in callees.index.json."
        out = []
        for r in recs[:2]:
            direct = r.get("direct") or []
            indirect = r.get("indirect") or []
            out.append(f"Callees of `{name}` (kernel_src/{r.get('file')}):")
            out.append(f"  direct ({len(direct)}): {', '.join(direct[:limit])}" + (" ..." if len(direct) > limit else ""))
            if indirect:
                out.append(f"  indirect/MLTA ({len(indirect)}): {', '.join(indirect[:20])}" + (" ..." if len(indirect) > 20 else ""))
        return "\n".join(out)

    def query_field(self, spec: str, file_filter: str = "", limit: int = 25) -> str:
        """Find cross-function writers and readers of `<field>` or `<struct>.<field>` in a file/dir."""
        raw = spec.strip()
        if not raw:
            return "ERROR: usage: ./kquery field <struct.field|field> [--file <rel_dir_or_file>]"
        struct_hint = ""
        field = raw
        if "." in raw:
            struct_hint, field = raw.rsplit(".", 1)
            struct_hint = re.sub(r"^(?:struct|union)\s+", "", struct_hint.strip())
        elif "->" in raw:
            struct_hint, field = raw.rsplit("->", 1)
        field = field.strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", field):
            return f"ERROR: invalid C field identifier '{field}'."

        # Determine search scope: --file filter (file or dir), else struct header's directory
        scan_files: List[Path] = []
        scope_desc = ""
        if file_filter:
            cand = self.ksrc / file_filter.lstrip("/")
            if cand.is_file():
                scan_files = [cand]
                scope_desc = file_filter.lstrip("/")
            elif cand.is_dir():
                scan_files = sorted(cand.rglob("*.c"))[:80] + sorted(cand.rglob("*.h"))[:40]
                scope_desc = file_filter.lstrip("/")
            else:
                # Substring match across files in func.index.json
                seen_f = set()
                for locs in self._get_func_index().values():
                    for loc in locs:
                        rf = loc.get("file") or ""
                        if file_filter in rf and rf not in seen_f:
                            seen_f.add(rf)
                            p = self.ksrc / rf
                            if p.is_file():
                                scan_files.append(p)
                            if len(scan_files) >= 60:
                                break
                    if len(scan_files) >= 60:
                        break
                scope_desc = f"*{file_filter}*"
        elif struct_hint:
            locs = self._get_struct_index().get(struct_hint) or []
            if locs:
                hdr_dir = (self.ksrc / locs[0]["file"]).parent
                if hdr_dir.is_dir():
                    scan_files = sorted(hdr_dir.glob("*.c"))[:50] + sorted(hdr_dir.glob("*.h"))[:30]
                    scope_desc = str(hdr_dir.relative_to(self.ksrc))

        if not scan_files:
            return (
                f"No source files resolved for field '{raw}'. "
                f"Pass `--file <drivers/... or net/...>` to scope the search (e.g. `./kquery field {raw} --file drivers/media/test-drivers/vivid`)."
            )

        acc_re = re.compile(rf"(?:->|\.){re.escape(field)}\b")
        write_re = re.compile(
            rf"(?:(?:->|\.){re.escape(field)}\s*(?:\[[^\]]*\])?\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)"
            rf"|(?:->|\.){re.escape(field)}\s*(?:\+\+|--)"
            rf"|(?:--|\+\+)\s*[A-Za-z0-9_.\->]*?(?:->|\.){re.escape(field)}\b"
            rf"|\b(?:memset|memcpy|memmove|strscpy|strncpy|strcpy|atomic_set|atomic_inc|atomic_dec|set_bit|clear_bit|INIT_WORK|INIT_DELAYED_WORK|INIT_LIST_HEAD|list_add|list_del)\s*\([^;\n]*(?:->|\.){re.escape(field)}\b)"
        )
        writers: List[str] = []
        readers: List[str] = []
        for fpath in scan_files:
            try:
                rel = str(fpath.relative_to(self.ksrc))
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if field not in text:
                continue
            for idx, ln in enumerate(text.splitlines(), 1):
                if field not in ln or not acc_re.search(ln):
                    continue
                stripped = ln.strip()
                if stripped.startswith(("//", "/*", "*")):
                    continue
                enclosing = self._enclosing_func_for_line(rel, idx)
                entry = f"  - {enclosing} (kernel_src/{rel}:{idx}): {stripped[:130]}"
                if write_re.search(ln):
                    if len(writers) < limit:
                        writers.append(entry)
                else:
                    if len(readers) < limit:
                        readers.append(entry)
            if len(writers) >= limit and len(readers) >= limit:
                break

        out = [f"Field def-use for `{raw}` in scope `{scope_desc}` ({len(scan_files)} files scanned):"]
        out.append(f"WRITERS ({len(writers)} shown):")
        out.extend(writers if writers else ["  (none found in scope)"])
        out.append(f"READERS / CONSUMERS ({len(readers)} shown):")
        out.extend(readers if readers else ["  (none found in scope)"])
        return "\n".join(out)

    def query_exec_ctx(self, name: str, file_filter: str = "") -> str:
        """Analyze execution context (syscall / USB callback / kthread / workqueue / timer) & KCOV visibility."""
        fidx = self._get_func_index()
        locs = list(fidx.get(name) or [])
        if file_filter:
            filt = [l for l in locs if file_filter in l.get("file", "")]
            if filt:
                locs = filt
        rel_file = locs[0]["file"] if locs else ""
        kcov_cnt = int(self._get_kcov_counts().get(name, 0))

        # Check Makefile KCOV_INSTRUMENT := n in parent dirs
        kcov_disabled_by = ""
        if rel_file:
            cur_dir = (self.ksrc / rel_file).parent
            for _ in range(3):
                mk = cur_dir / "Makefile"
                if mk.is_file():
                    mtxt = mk.read_text(encoding="utf-8", errors="ignore")
                    if re.search(r"KCOV_INSTRUMENT\s*[:?]?=\s*n\b", mtxt):
                        kcov_disabled_by = str(mk.relative_to(self.ksrc))
                        break
                if cur_dir == self.ksrc:
                    break
                cur_dir = cur_dir.parent

        # BFS callers up to 3 hops to detect async/kthread/workqueue/timer/USB dispatchers
        cidx = self._get_callers_index()
        async_hits: List[str] = []
        visited = {name}
        frontier = [(name, 0)]
        async_kw = {
            "worker_thread": "WORKQUEUE",
            "process_one_work": "WORKQUEUE",
            "kthread": "KTHREAD",
            "call_timer_fn": "TIMER_SOFTIRQ",
            "__hrtimer_run_queues": "HRTIMER",
            "__usb_hcd_giveback_urb": "USB_URB_CALLBACK",
            "usb_hcd_giveback_urb": "USB_URB_CALLBACK",
            "dummy_timer": "USB_DUMMY_UDC_TIMER",
            "net_rx_action": "NET_SOFTIRQ",
            "rcu_core": "RCU_CALLBACK",
            "tasklet_action_common": "TASKLET",
        }
        while frontier:
            fn, depth = frontier.pop(0)
            if depth >= 3:
                continue
            for rec in (cidx.get(fn) or [])[:30]:
                cf = rec.get("function") or ""
                if not cf:
                    continue
                if cf in async_kw:
                    async_hits.append(f"{async_kw[cf]} via caller `{cf}` (hop {depth + 1})")
                if cf not in visited:
                    visited.add(cf)
                    frontier.append((cf, depth + 1))

        # Scan source file for direct registration of `name` into workqueue/kthread/timer/URB
        reg_hits: List[str] = []
        if rel_file:
            fp = self.ksrc / rel_file
            if fp.is_file():
                reg_re = re.compile(
                    rf"\b(INIT_WORK|INIT_DELAYED_WORK|kthread_run|kthread_create|timer_setup|hrtimer_init|tasklet_init|usb_fill_(?:bulk|int|control|iso)_urb|call_rcu|request_irq|request_threaded_irq)\s*\([^;\n]*\b{re.escape(name)}\b"
                )
                for idx, ln in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                    if name in ln:
                        m = reg_re.search(ln)
                        if m:
                            reg_hits.append(f"{m.group(1)} at kernel_src/{rel_file}:{idx}: {ln.strip()[:120]}")

        verdict = "SYSCALL_OR_DIRECT_CONTEXT (KCOV visible)"
        advice = "Normal thread KCOV traces this function directly."
        if kcov_disabled_by or kcov_cnt == 0:
            verdict = "KCOV_UNINSTRUMENTED_OR_INLINED"
            advice = (
                f"kcov_pcs={kcov_cnt}"
                + (f", disabled in {kcov_disabled_by}" if kcov_disabled_by else "")
                + ". Verify reachability via non-inlined caller/callee PCs or dmesg."
            )
        elif any("KTHREAD" in h or "WORKQUEUE" in h for h in async_hits) or any(
            k in " ".join(reg_hits) for k in ("INIT_WORK", "INIT_DELAYED_WORK", "kthread_run", "kthread_create")
        ):
            verdict = "ASYNC_KTHREAD_OR_WORKQUEUE (KCOV BLINDSPOT WARNING)"
            advice = (
                "Runs in a background kworker/kthread outside syscall KCOV context! "
                "Zero target_pcs does NOT necessarily mean unreached — check caller/enqueue PCs, dmesg, or synchronous flush/drain ops."
            )
        elif any("USB_" in h for h in async_hits) or any("usb_fill_" in h for h in reg_hits):
            verdict = "USB_URB_CALLBACK_CONTEXT (needs --usb-remote KCOV)"
            advice = "Runs in USB softirq/completion context; KCOV remote USB collection is required (enabled automatically for USB targets)."
        elif any("TIMER" in h or "RCU" in h or "TASKLET" in h for h in async_hits) or any(
            k in " ".join(reg_hits) for k in ("timer_setup", "hrtimer_init", "call_rcu", "tasklet_init")
        ):
            verdict = "TIMER_OR_SOFTIRQ_CALLBACK (partial KCOV blindspot)"
            advice = "Triggered asynchronously by timer/RCU/tasklet; watch child_timeout (<=2s per exec) and trigger flush/cancel paths explicitly."

        out = [
            f"Execution context analysis for `{name}`" + (f" (kernel_src/{rel_file})" if rel_file else "") + ":",
            f"  VERDICT: {verdict}",
            f"  KCOV_INSTRUMENTED_PCS: {kcov_cnt}" + (f" (KCOV_INSTRUMENT:=n in {kcov_disabled_by})" if kcov_disabled_by else ""),
            f"  ADVICE: {advice}",
        ]
        if reg_hits:
            out.append("  ASYNC_REGISTRATIONS_IN_FILE:")
            out.extend(f"    - {h}" for h in reg_hits[:8])
        if async_hits:
            out.append("  ASYNC_CALLGRAPH_ANCESTORS:")
            out.extend(f"    - {h}" for h in sorted(set(async_hits))[:8])
        return "\n".join(out)

    def query_config(self, pattern: str, limit: int = 40) -> str:
        """Query kernel .config flags matching exact or substring pattern."""
        cfg = self._get_kconfig_map()
        if not cfg:
            return f"Kernel .config not found at {self.ksrc / '.config'}."
        q = pattern.strip().upper()
        if not q:
            return "ERROR: usage: ./kquery config <CONFIG_NAME_OR_SUBSTR>"
        cand_exact = q if q.startswith("CONFIG_") else f"CONFIG_{q}"
        if cand_exact in cfg:
            lines = [f"{cand_exact}={cfg[cand_exact]}"]
            pref = sorted(k for k in cfg if k != cand_exact and k.startswith(cand_exact + "_"))[:15]
            for k in pref:
                lines.append(f"{k}={cfg[k]}")
            return "\n".join(lines)
        matches = sorted(k for k in cfg if q in k)
        if not matches:
            return f"No CONFIG_* entries matching '{pattern}' in .config."
        out = [f"{k}={cfg[k]}" for k in matches[:limit]]
        if len(matches) > limit:
            out.append(f"... ({len(matches) - limit} more matches; narrow pattern)")
        return "\n".join(out)

    def query_vm_caps(self, subsystem: str = "") -> str:
        """Summarize VM kernel features, virtual devices, UDCs, and fault-injection capabilities."""
        cfg = self._get_kconfig_map()
        sub = subsystem.strip().lower()

        def cv(k: str) -> str:
            return cfg.get(k, "n")

        sections = [
            ("usb", "USB & Gadget Virtual Devices", [
                f"CONFIG_USB_RAW_GADGET={cv('CONFIG_USB_RAW_GADGET')} (/dev/raw-gadget)",
                f"CONFIG_USB_DUMMY_HCD={cv('CONFIG_USB_DUMMY_HCD')} (dummy_udc.0 — bulk/int/ctrl only, NO isoc endpoints)",
                f"CONFIG_USBIP_VUDC={cv('CONFIG_USBIP_VUDC')} (usbip-vudc.0 — supports ISO endpoints for UVC/UAC gadgets!)",
                f"CONFIG_USB_CONFIGFS={cv('CONFIG_USB_CONFIGFS')} (mount -t configfs none /sys/kernel/config)",
                f"CONFIG_USB_CONFIGFS_F_UVC={cv('CONFIG_USB_CONFIGFS_F_UVC')}, F_ACM={cv('CONFIG_USB_CONFIGFS_ACM')}, F_SERIAL={cv('CONFIG_USB_CONFIGFS_SERIAL')}, MASS_STORAGE={cv('CONFIG_USB_CONFIGFS_MASS_STORAGE')}, UAC2={cv('CONFIG_USB_CONFIGFS_F_UAC2')}",
            ]),
            ("hid", "HID / Input Virtual Devices", [
                f"CONFIG_UHID={cv('CONFIG_UHID')} (/dev/uhid)",
                f"CONFIG_INPUT_UINPUT={cv('CONFIG_INPUT_UINPUT')} (/dev/uinput)",
                f"CONFIG_HID_WACOM={cv('CONFIG_HID_WACOM')}, CONFIG_HID_MAGICMOUSE={cv('CONFIG_HID_MAGICMOUSE')}",
            ]),
            ("bt", "Bluetooth Virtual Controller", [
                f"CONFIG_BT_VHCI={cv('CONFIG_BT_VHCI')} (/dev/vhci — virtual HCI controller)",
                f"CONFIG_BT_RFCOMM={cv('CONFIG_BT_RFCOMM')}, CONFIG_BT_RFCOMM_TTY={cv('CONFIG_BT_RFCOMM_TTY')}, CONFIG_BT_BNEP={cv('CONFIG_BT_BNEP')}, CONFIG_BT_HIDP={cv('CONFIG_BT_HIDP')}",
            ]),
            ("net", "Networking / Netfilter / XFRM / L2", [
                f"CONFIG_TUN={cv('CONFIG_TUN')} (/dev/net/tun), CONFIG_MACVTAP={cv('CONFIG_MACVTAP')}, CONFIG_VETH={cv('CONFIG_VETH')}",
                f"CONFIG_XFRM_INTERFACE={cv('CONFIG_XFRM_INTERFACE')}, CONFIG_XDP_SOCKETS={cv('CONFIG_XDP_SOCKETS')}, CONFIG_NET_IPGRE={cv('CONFIG_NET_IPGRE')}",
                f"CONFIG_NF_TABLES={cv('CONFIG_NF_TABLES')}, CONFIG_NFT_SYNPROXY={cv('CONFIG_NFT_SYNPROXY')}",
                f"CONFIG_AX25={cv('CONFIG_AX25')}, CONFIG_NETROM={cv('CONFIG_NETROM')}, CONFIG_MKISS={cv('CONFIG_MKISS')}, CONFIG_ROSE={cv('CONFIG_ROSE')}",
                f"CONFIG_CEPH_LIB={cv('CONFIG_CEPH_LIB')}, CONFIG_CEPH_FS={cv('CONFIG_CEPH_FS')}",
            ]),
            ("media", "Media / V4L2 / Sound Virtual Devices", [
                f"CONFIG_VIDEO_VIVID={cv('CONFIG_VIDEO_VIVID')} (/dev/video* virtual V4L2 device)",
                f"CONFIG_VIDEO_VIM2M={cv('CONFIG_VIDEO_VIM2M')}, CONFIG_SND_DUMMY={cv('CONFIG_SND_DUMMY')}, CONFIG_SND_ALOOP={cv('CONFIG_SND_ALOOP')}",
            ]),
            ("core", "Core / BPF / io_uring / Fault Injection", [
                f"CONFIG_IO_URING={cv('CONFIG_IO_URING')}, CONFIG_BPF_SYSCALL={cv('CONFIG_BPF_SYSCALL')}, CONFIG_DEBUG_INFO_BTF={cv('CONFIG_DEBUG_INFO_BTF')}",
                f"CONFIG_USERFAULTFD={cv('CONFIG_USERFAULTFD')}, CONFIG_FUSE_FS={cv('CONFIG_FUSE_FS')}",
                f"CONFIG_FAILSLAB={cv('CONFIG_FAILSLAB')}, CONFIG_FAIL_PAGE_ALLOC={cv('CONFIG_FAIL_PAGE_ALLOC')}, CONFIG_FAULT_INJECTION_DEBUG_FS={cv('CONFIG_FAULT_INJECTION_DEBUG_FS')} (fast_mutator auto-sweeps /proc/self/fail-nth 1..40!)",
            ]),
        ]
        out = [f"VM & Kernel Capabilities (linux-{self.version}, root in QEMU VM):"]
        matched = False
        for key, title, items in sections:
            if sub and sub not in key and sub not in title.lower():
                continue
            matched = True
            out.append(f"\n[{title}]")
            out.extend(f"  - {it}" for it in items)
        if not matched:
            for _, title, items in sections:
                out.append(f"\n[{title}]")
                out.extend(f"  - {it}" for it in items)
        return "\n".join(out)

    def query_errpaths(self, name: str, file_filter: str = "") -> str:
        """Summarize allocation sites, error jumps/returns, free/put calls, and lock pairs in a function."""
        src = self.query_func(name, file_filter=file_filter, max_lines=400)
        if "not found in func.index.json" in src:
            return src
        alloc_re = re.compile(
            r"\b(k[zm]alloc|kv[zm]alloc|kmem_cache_alloc|kfifo_alloc|alloc_skb|__alloc_skb|skb_clone|skb_copy|usb_alloc_urb|kstrdup|vmalloc|vzalloc|alloc_pages|__get_free_pages|kzalloc_node|devm_kzalloc)\s*\("
        )
        free_re = re.compile(
            r"\b(kfree|kvfree|vfree|kmem_cache_free|kfifo_free|kfree_skb|consume_skb|usb_free_urb|usb_kill_urb|usb_poison_urb|put_device|kref_put|kobject_put|sock_put|fput|module_put|usb_put_dev|usb_put_intf)\s*\("
        )
        lock_re = re.compile(
            r"\b(mutex_lock|mutex_unlock|spin_lock|spin_unlock|read_lock|write_lock|rcu_read_lock|rcu_read_unlock|rtnl_lock|rtnl_unlock|down_read|down_write|up_read|up_write|lock_sock|release_sock)\b"
        )
        err_re = re.compile(r"\b(goto\s+\w+|return\s+-[A-Z0-9_]+|IS_ERR|ERR_PTR|WARN_ON|BUG_ON)\b")

        allocs, frees, locks, errs = [], [], [], []
        header = src.splitlines()[0] if src.splitlines() else name
        for ln in src.splitlines()[1:]:
            code = ln.split("|", 1)[1] if "|" in ln else ln
            stripped = code.strip()
            if stripped.startswith(("//", "/*", "*")):
                continue
            if alloc_re.search(code) and len(allocs) < 15:
                allocs.append("  " + ln.strip())
            if free_re.search(code) and len(frees) < 15:
                frees.append("  " + ln.strip())
            if lock_re.search(code) and len(locks) < 15:
                locks.append("  " + ln.strip())
            if err_re.search(code) and len(errs) < 20:
                errs.append("  " + ln.strip())

        out = [f"Error / Resource / Lock Path Summary for {header}:"]
        out.append(f"ALLOCATIONS ({len(allocs)}):")
        out.extend(allocs if allocs else ["  (none directly in body)"])
        out.append(f"FREES / PUTS / TEARDOWN ({len(frees)}):")
        out.extend(frees if frees else ["  (none directly in body)"])
        out.append(f"LOCKS ({len(locks)}):")
        out.extend(locks if locks else ["  (none directly in body)"])
        out.append(f"ERROR JUMPS / RETURNS / ASSERTS ({len(errs)}):")
        out.extend(errs if errs else ["  (none directly in body)"])

        # Also attach lightweight cross-function lock-order / lock-context clues
        scen = self.analyze_target_scenarios(name, file_hint=file_filter)
        if scen.get("lock_order_hints"):
            out.append("CROSS-FUNCTION LOCK-ORDER / LOCKDEP CLUES:")
            out.extend(f"  - {h}" for h in scen["lock_order_hints"][:6])
        return "\n".join(out)

    def analyze_target_scenarios(self, func_name: str, file_hint: str = "") -> dict:
        """Lightweight static 5-scenario detector (Def-Use, Lifecycle, OOM, Lock-Order, Protocol)."""
        fidx = self._get_func_index()
        locs = list(fidx.get(func_name) or [])
        if file_hint:
            filt = [l for l in locs if file_hint in l.get("file", "")]
            if filt:
                locs = filt
        rel_file = locs[0]["file"] if locs else file_hint
        src = self.query_func(func_name, file_filter=rel_file or file_hint, max_lines=320)
        if "not found in func.index.json" in src:
            src = ""
        code_lines = [
            (ln.split("|", 1)[1] if "|" in ln else ln)
            for ln in src.splitlines()[1:]
        ]
        code_text = "\n".join(code_lines)
        fn_low = func_name.lower()

        scenarios: List[str] = []
        summary_lines: List[str] = []
        def_use_hints: List[str] = []
        lock_order_hints: List[str] = []
        protocol_hint = ""

        # --- Scenario 1 (sub-hint): Protocol / packet parser (keep raw header channel) ---
        if (
            "struct sk_buff" in code_text
            or "ip_hdr(" in code_text
            or "ipv6_hdr(" in code_text
            or any(k in fn_low for k in ("xmit", "rcv", "parse", "decode", "packet", "frame"))
        ):
            scenarios.append("PROTOCOL_RAW_HDR")
            protocol_hint = (
                "Packet/protocol parser detected: keep at least one raw-frame channel so `LA_BYTES` can mutate "
                "L2/L3 header fields and truncated lengths (do NOT hardcode only valid headers + payload-only fuzzing)."
            )
            summary_lines.append(f"[Scenario: PROTOCOL_RAW_HDR] {protocol_hint}")

        # --- Scenario 3: Lifecycle concurrency (auto_race_focus) ---
        lifecycle_kw = (
            "close", "release", "disconnect", "shutdown", "remove",
            "free", "destroy", "destruct", "cleanup", "detach", "unbind",
        )
        teardown_re = re.compile(
            r"\b(kfree|kvfree|kfifo_free|put_device|kref_put|kobject_put|usb_poison_urb|usb_kill_urb|sock_put|del_timer_sync|cancel_work_sync|cancel_delayed_work_sync)\s*\("
        )
        auto_race_focus = bool(
            any(k in fn_low for k in lifecycle_kw) or teardown_re.search(code_text)
        )
        if auto_race_focus:
            scenarios.append("LIFECYCLE_RACE")
            summary_lines.append(
                "[Scenario: LIFECYCLE_RACE] Teardown/lifecycle handler detected — `fast_mutator` auto-enables "
                "`--race-focus` (65% RACE/PREP_RACE); include paired create/use/close ops in `OPS[]`."
            )

        # --- Scenario 4: OOM / allocation rollback (auto_fault_inject) ---
        alloc_re = re.compile(
            r"\b(k[zm]alloc|kv[zm]alloc|kmem_cache_alloc|kfifo_alloc|alloc_skb|__alloc_skb|skb_clone|skb_copy|usb_alloc_urb|kstrdup|vmalloc|vzalloc|alloc_pages|devm_kzalloc)\s*\("
        )
        has_alloc = bool(alloc_re.search(code_text))
        if not has_alloc:
            # Check up to 5 direct 1-hop callees in the same directory
            callees = self._get_callees_index().get(func_name) or []
            parent_dir = str(Path(rel_file).parent) if rel_file and "/" in rel_file else ""
            checked = 0
            for item in callees:
                for cfn in (item.get("direct") or [])[:12]:
                    clocs = fidx.get(cfn) or []
                    if parent_dir and any(parent_dir in (cl.get("file") or "") for cl in clocs):
                        csrc = self.query_func(cfn, file_filter=parent_dir, max_lines=120)
                        if alloc_re.search(csrc):
                            has_alloc = True
                            break
                        checked += 1
                        if checked >= 5:
                            break
                if has_alloc or checked >= 5:
                    break
        # Keep fail-nth sweep enabled by default even when allocations live in deeper callees/macros
        auto_fault_inject = True
        if has_alloc:
            scenarios.append("OOM_ROLLBACK")
            summary_lines.append(
                "[Scenario: OOM_ROLLBACK] Allocation + error rollback path detected — `/proc/self/fail-nth` "
                "auto-sweep is active; keep error/teardown paths reachable."
            )

        # --- Helper: scan sibling .c files in same directory (capped for speed) ---
        scan_files: List[Path] = []
        if rel_file:
            pdir = (self.ksrc / rel_file).parent
            if pdir.is_dir():
                scan_files = sorted(pdir.glob("*.c"))[:35]

        # --- Scenario 2: Cross-function Def-Use (Producer -> Consumer) ---
        boring_fields = frozenset({
            "next", "prev", "len", "flags", "err", "ret", "type", "size", "status", "state",
            "count", "index", "offset", "data", "buf", "ptr", "private_data", "dev", "ops",
            "owner", "sk", "skb", "lock", "mutex", "list", "work", "name", "id", "val", "value",
            "width", "height", "bytesperline", "sizeimage", "pixelformat", "field",
        })
        write_field_re = re.compile(
            r"(?:\b[A-Za-z_][A-Za-z0-9_]*->([A-Za-z_][A-Za-z0-9_]{2,})\s*=(?!=)"
            r"|\bWRITE_ONCE\s*\(\s*[A-Za-z_][A-Za-z0-9_]*->([A-Za-z_][A-Za-z0-9_]{2,})\s*,"
            r"|\b(?:memset|memcpy)\s*\(\s*&?[A-Za-z_][A-Za-z0-9_]*->([A-Za-z_][A-Za-z0-9_]{2,})\s*,)"
        )
        written_fields: List[str] = []
        for m in write_field_re.finditer(code_text):
            fld = m.group(1) or m.group(2) or m.group(3)
            if fld and fld not in boring_fields and fld not in written_fields:
                written_fields.append(fld)

        # For try_/check_/validate_ helpers, also inspect 1-hop same-file caller's written fields
        if any(fn_low.startswith(p) or f"_{p}" in fn_low for p in ("try_", "check_", "validate_")) and rel_file:
            for crec in (self._get_callers_index().get(func_name) or [])[:6]:
                if crec.get("file") == rel_file:
                    csrc = self.query_func(crec.get("function") or "", file_filter=rel_file, max_lines=160)
                    for m in write_field_re.finditer(csrc):
                        fld = m.group(1) or m.group(2) or m.group(3)
                        if fld and fld not in boring_fields and fld not in written_fields:
                            written_fields.append(fld)

        consumer_kw = (
            "fill", "xmit", "stream", "queue_setup", "buf_prepare", "read", "write",
            "recv", "send", "tx", "rx", "dump", "show", "work", "thread", "irq",
            "poll", "output", "input", "flush", "exec", "run",
        )
        if written_fields and scan_files:
            # Prefer driver-state fields (dev-> / priv-> / ctx->) over local output struct fields
            for fld in written_fields[:12]:
                acc_re = re.compile(rf"->{re.escape(fld)}\b")
                wr_re = re.compile(rf"->{re.escape(fld)}\s*(?:\[[^\]]*\])?\s*=(?!=)")
                consumers: List[str] = []
                for sf in scan_files:
                    try:
                        rel_s = str(sf.relative_to(self.ksrc))
                        txt = sf.read_text(encoding="utf-8", errors="ignore")
                    except Exception:
                        continue
                    if fld not in txt:
                        continue
                    for lno, ln in enumerate(txt.splitlines(), 1):
                        if fld not in ln or not acc_re.search(ln) or wr_re.search(ln):
                            continue
                        enc = self._enclosing_func_for_line(rel_s, lno)
                        if enc == func_name or enc.startswith("<") or enc in consumers:
                            continue
                        el = enc.lower()
                        if any(k in el for k in consumer_kw):
                            consumers.append(enc)
                            if len(consumers) >= 5:
                                break
                    if len(consumers) >= 5:
                        break
                if consumers:
                    def_use_hints.append(f"`->{fld}` -> consumers: {', '.join(consumers)}")

        if def_use_hints:
            scenarios.append("DEF_USE")
            summary_lines.append(
                "[Scenario: DEF_USE] State-writer -> downstream consumer detected: "
                + " | ".join(def_use_hints[:3])
                + ". Invoke a downstream consumer after target in `poc.c`!"
            )

        # --- Scenario 5: Lock-Order Deadlock / Lock Context Mismatch (Lockdep) ---
        lock_call_re = re.compile(
            r"\b((?:[a-z0-9_]+_)?(?:spin_lock(?:_bh|_irq|_irqsave)?|mutex_lock(?:_interruptible|_nested)?|read_lock(?:_bh|_irqsave)?|write_lock(?:_bh|_irqsave)?|down_read|down_write|lock_sock|rtnl_lock|hci_dev_lock))\s*\(([^;)\n]+)\)"
        )
        unlock_call_re = re.compile(
            r"\b(?:[a-z0-9_]+_)?(?:spin_unlock|mutex_unlock|read_unlock|write_unlock|up_read|up_write|release_sock|rtnl_unlock|hci_dev_unlock)\w*\s*\("
        )
        fp_call_re = re.compile(r"->([A-Za-z_][A-Za-z0-9_]*)\s*\(")

        def _norm_lock_name(arg: str) -> str:
            a = arg.split(",", 1)[0].strip().lstrip("&")
            m_tail = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", a)
            return m_tail.group(1) if m_tail else a

        target_locks: List[Tuple[str, str]] = []  # (api, lock_field)
        held_locks: List[str] = []
        cb_under_lock: List[str] = []
        calls_under_lock: List[Tuple[str, str]] = []  # (callee_fn, held_lock)
        direct_call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
        skip_call_kw = frozenset({"if", "for", "while", "switch", "return", "sizeof", "list_for_each_entry", "list_for_each_entry_safe"})
        for ln in code_lines:
            s = ln.strip()
            if s.startswith(("//", "/*", "*")):
                continue
            lm = lock_call_re.search(ln)
            if lm:
                api, raw_arg = lm.group(1), lm.group(2)
                lname = _norm_lock_name(raw_arg)
                if lname and (api, lname) not in target_locks:
                    target_locks.append((api, lname))
                if lname and lname not in held_locks:
                    held_locks.append(lname)
            elif unlock_call_re.search(ln):
                if held_locks:
                    held_locks.pop()
            elif held_locks:
                fm = fp_call_re.search(ln)
                if fm:
                    cb = f"`->{fm.group(1)}()` while holding `{held_locks[-1]}`"
                    if cb not in cb_under_lock:
                        cb_under_lock.append(cb)
                for cm in direct_call_re.finditer(ln):
                    cfn = cm.group(1)
                    if cfn not in skip_call_kw and cfn in fidx and len(calls_under_lock) < 6:
                        calls_under_lock.append((cfn, held_locks[-1]))

        # Inspect 1-hop helpers called while holding a lock for nested callbacks or nested locks
        for cfn, hlock in calls_under_lock[:4]:
            csrc = self.query_func(cfn, file_filter=str(Path(rel_file).parent) if rel_file else "", max_lines=100)
            for cln in csrc.splitlines()[1:]:
                fm = fp_call_re.search(cln)
                if fm:
                    cb = f"`{cfn}()` invokes `->{fm.group(1)}()` while `{func_name}` holds `{hlock}`"
                    if cb not in cb_under_lock:
                        cb_under_lock.append(cb)
                clm = lock_call_re.search(cln)
                if clm:
                    nl = _norm_lock_name(clm.group(2))
                    if nl and nl != hlock and (clm.group(1), nl) not in target_locks:
                        target_locks.append((clm.group(1), nl))

        for cb in cb_under_lock[:3]:
            lock_order_hints.append(f"Callback under lock: {cb} (possible ABBA lockdep cycle)")

        # Check same-directory files for lock context mismatch (spin_lock vs _bh/_irqsave) & reverse lock order
        if target_locks and scan_files:
            seen_lock_names = []
            for api, lname in target_locks:
                if lname in seen_lock_names or len(lname) < 4:
                    continue
                seen_lock_names.append(lname)
                t_is_bh = ("_bh" in api or "_irq" in api)
                t_is_spin = ("spin_lock" in api or "read_lock" in api or "write_lock" in api)
                other_apis: Dict[str, List[str]] = {}
                for sf in scan_files:
                    try:
                        rel_s = str(sf.relative_to(self.ksrc))
                        txt = sf.read_text(encoding="utf-8", errors="ignore")
                    except Exception:
                        continue
                    if lname not in txt:
                        continue
                    for lno, ln in enumerate(txt.splitlines(), 1):
                        if lname not in ln:
                            continue
                        om = lock_call_re.search(ln)
                        if not om:
                            continue
                        o_api, o_arg = om.group(1), om.group(2)
                        if _norm_lock_name(o_arg) != lname:
                            continue
                        enc = self._enclosing_func_for_line(rel_s, lno)
                        if enc == func_name or enc.startswith("<"):
                            continue
                        other_apis.setdefault(o_api, [])
                        if enc not in other_apis[o_api] and len(other_apis[o_api]) < 3:
                            other_apis[o_api].append(enc)
                if t_is_spin:
                    for o_api, fns in other_apis.items():
                        o_is_bh = ("_bh" in o_api or "_irq" in o_api)
                        if o_is_bh != t_is_bh and ("spin_lock" in o_api or "read_lock" in o_api or "write_lock" in o_api):
                            lock_order_hints.append(
                                f"Lock context mismatch on `{lname}`: `{func_name}` uses `{api}` vs `{o_api}` in {', '.join(fns)}"
                            )
                            break

            # ABBA check when target acquires >=2 distinct locks in order (A -> B)
            if len(seen_lock_names) >= 2:
                la, lb = seen_lock_names[0], seen_lock_names[1]
                for sf in scan_files:
                    try:
                        rel_s = str(sf.relative_to(self.ksrc))
                        txt = sf.read_text(encoding="utf-8", errors="ignore")
                    except Exception:
                        continue
                    if la not in txt or lb not in txt:
                        continue
                    # Track per-function first appearance of lock la vs lb
                    fn_pos: Dict[str, Dict[str, int]] = {}
                    for lno, ln in enumerate(txt.splitlines(), 1):
                        if la not in ln and lb not in ln:
                            continue
                        om = lock_call_re.search(ln)
                        if not om:
                            continue
                        nm = _norm_lock_name(om.group(2))
                        if nm in (la, lb):
                            enc = self._enclosing_func_for_line(rel_s, lno)
                            if enc != func_name and not enc.startswith("<"):
                                fn_pos.setdefault(enc, {}).setdefault(nm, lno)
                    for enc, pos in fn_pos.items():
                        if la in pos and lb in pos and pos[lb] < pos[la]:
                            lock_order_hints.append(
                                f"Reverse ABBA lock order: `{func_name}` takes `{la} -> {lb}`, whereas `{enc}` takes `{lb} -> {la}`"
                            )
                            break

        if lock_order_hints:
            scenarios.append("LOCK_ORDER")
            summary_lines.append(
                "[Scenario: LOCK_ORDER] "
                + " | ".join(lock_order_hints[:2])
                + ". Include both lock paths in `OPS[]` to trigger Lockdep!"
            )

        return {
            "scenarios": scenarios,
            "auto_race_focus": auto_race_focus,
            "auto_fault_inject": auto_fault_inject,
            "def_use_hints": def_use_hints,
            "lock_order_hints": lock_order_hints,
            "protocol_hint": protocol_hint,
            "summary_lines": summary_lines,
        }

    def get_refiner_context_pack(
        self,
        func_name: str,
        file_hint: str = "",
        hit_lines: Optional[List[int]] = None,
        max_funcs: int = 3,
        max_lines_each: int = 60,
    ) -> dict:
        """Pre-pack errpaths + top related concurrent writers/callbacks/consumers for refine_task.md."""
        fidx = self._get_func_index()
        locs = list(fidx.get(func_name) or [])
        if file_hint:
            filt = [l for l in locs if file_hint in (l.get("file") or "")]
            if filt:
                locs = filt
        rel_file = locs[0]["file"] if locs else file_hint

        errpaths_raw = self.query_errpaths(func_name, file_filter=rel_file or file_hint)
        errpaths_lines = [ln for ln in (errpaths_raw or "").splitlines() if ln.strip()][:28]

        src = self.query_func(func_name, file_filter=rel_file or file_hint, max_lines=320)
        if "not found in func.index.json" in src:
            return {"errpaths": "\n".join(errpaths_lines), "related_funcs": []}

        hit_set = set(int(x) for x in (hit_lines or []))
        boring_fields = frozenset({
            "next", "prev", "len", "flags", "err", "ret", "type", "size", "status", "state",
            "count", "index", "offset", "data", "buf", "ptr", "private_data", "dev", "ops",
            "owner", "sk", "skb", "lock", "mutex", "list", "work", "name", "id", "val", "value",
            "width", "height", "bytesperline", "sizeimage", "pixelformat", "field", "card",
            "running", "opened",
        })
        field_re = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*->([A-Za-z_][A-Za-z0-9_]{3,})\b")
        hot_fields: List[str] = []
        other_fields: List[str] = []
        direct_calls_in_target: List[str] = []
        call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{3,})\s*\(")
        skip_calls = frozenset({
            "if", "for", "while", "switch", "return", "sizeof", "unlikely", "likely",
            "mutex_lock", "mutex_unlock", "spin_lock", "spin_unlock", "spin_lock_irqsave",
            "spin_unlock_irqrestore", "atomic_read", "atomic_set", "kfree", "kvfree",
            "list_for_each_entry", "list_for_each_entry_safe", "INIT_LIST_HEAD",
            "cancel_work_sync", "cancel_delayed_work_sync", "del_timer_sync",
        })

        for ln in src.splitlines()[1:]:
            lno = 0
            code = ln
            if "|" in ln:
                l_s, code = ln.split("|", 1)
                try:
                    lno = int(l_s.strip())
                except ValueError:
                    lno = 0
            near_hit = bool(hit_set) and any(abs(lno - h) <= 4 for h in hit_set)
            for m in field_re.finditer(code):
                fld = m.group(1)
                if fld in boring_fields:
                    continue
                if near_hit:
                    if fld not in hot_fields:
                        hot_fields.append(fld)
                else:
                    if fld not in other_fields and fld not in hot_fields:
                        other_fields.append(fld)
            for cm in call_re.finditer(code):
                cfn = cm.group(1)
                if cfn != func_name and cfn not in skip_calls and cfn in fidx:
                    clocs = fidx.get(cfn) or []
                    if rel_file and any(cl.get("file") == rel_file for cl in clocs):
                        if cfn not in direct_calls_in_target:
                            direct_calls_in_target.append(cfn)

        # For try_/check_/validate_ helpers, also pull fields written by same-file 1-hop caller
        fn_low = func_name.lower()
        if any(fn_low.startswith(p) or f"_{p}" in fn_low for p in ("try_", "check_", "validate_")) and rel_file:
            for crec in (self._get_callers_index().get(func_name) or [])[:4]:
                if crec.get("file") == rel_file:
                    csrc = self.query_func(crec.get("function") or "", file_filter=rel_file, max_lines=160)
                    for m in field_re.finditer(csrc):
                        fld = m.group(1)
                        if fld not in boring_fields and fld not in hot_fields:
                            hot_fields.append(fld)

        cand_fields = (hot_fields + other_fields)[:10]

        scan_files: List[Path] = []
        if rel_file:
            target_abs = self.ksrc / rel_file
            if target_abs.is_file():
                scan_files.append(target_abs)
            pdir = target_abs.parent
            if pdir.is_dir():
                for sf in sorted(pdir.glob("*.c"))[:30]:
                    if sf not in scan_files:
                        scan_files.append(sf)

        # Score candidate related functions: {fn_name: [score, rel_s, matched_fields_list, direct_reason]}
        scored: Dict[str, List] = {}
        high_signal_kw = (
            "push", "queue", "submit", "complete", "work", "fill", "stream", "xmit",
            "cancel", "destroy", "close", "free", "release", "disconnect", "unbind",
            "setup", "prepare", "start", "stop", "urb", "irq", "timer", "rx", "tx",
        )
        low_signal_kw = ("debugfs", "proc_", "_show", "_store", "init_module", "exit_module")
        # Stem tokens of target function (e.g. hci_cmd_sync_clear -> {"hci", "cmd", "sync"})
        target_parts = [p for p in func_name.lower().split("_") if len(p) >= 3]
        target_prefix = "_".join(target_parts[:2]) if len(target_parts) >= 2 else ""

        # 1. Include same-file direct helper calls (e.g. _hci_cmd_sync_cancel_entry)
        for cfn in direct_calls_in_target[:4]:
            cl = cfn.lower()
            if any(k in cl for k in low_signal_kw):
                continue
            sc = 8 + (2 if any(k in cl for k in high_signal_kw) else 0)
            scored[cfn] = [sc, rel_file, [], f"same-file helper called by `{func_name}`"]

        # 2. Scan same-file / same-dir functions sharing hot struct/list/lock fields
        # Accumulate distinct shared fields so genuine lifecycle/consumer peers outrank 1-field readers.
        for f_idx, fld in enumerate(cand_fields):
            acc_re = re.compile(rf"->{re.escape(fld)}\b")
            f_bonus = 4 if fld in hot_fields else 2
            for sf in scan_files:
                try:
                    rel_s = str(sf.relative_to(self.ksrc))
                    txt = sf.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                if fld not in txt:
                    continue
                same_file_bonus = 3 if rel_s == rel_file else 0
                seen_in_file: Dict[str, int] = {}
                for lno, ln in enumerate(txt.splitlines(), 1):
                    if fld not in ln or not acc_re.search(ln):
                        continue
                    enc = self._enclosing_func_for_line(rel_s, lno)
                    if enc == func_name or enc.startswith("<"):
                        continue
                    el = enc.lower()
                    if any(k in el for k in low_signal_kw):
                        continue
                    op_bonus = 2 if any(
                        tok in ln for tok in ("list_add", "list_del", "INIT_LIST_HEAD", "kfree", "mutex_lock", "spin_lock", " = ")
                    ) else 0
                    if op_bonus > seen_in_file.get(enc, -1):
                        seen_in_file[enc] = op_bonus
                for enc, op_bonus in seen_in_file.items():
                    el = enc.lower()
                    kw_bonus = 3 if any(k in el for k in high_signal_kw) else 0
                    prefix_bonus = 2 if (target_prefix and target_prefix in el) else 0
                    base_sc = f_bonus + same_file_bonus + kw_bonus + op_bonus + prefix_bonus - (f_idx // 3)
                    cur = scored.get(enc)
                    if cur is None:
                        scored[enc] = [base_sc, rel_s, [fld], ""]
                    else:
                        if fld not in cur[2]:
                            cur[2].append(fld)
                            # Multi-field overlap strongly indicates a true lifecycle/Def-Use peer
                            cur[0] = max(cur[0], base_sc) + (4 if fld in hot_fields else 2)
                        elif base_sc > cur[0]:
                            cur[0] = base_sc

        ranked = sorted(scored.items(), key=lambda kv: (-kv[1][0], kv[0]))
        related_funcs: List[Tuple[str, str, str, str]] = []
        for fn, (_sc, rel_s, flds, direct_reason) in ranked[: max_funcs * 2]:
            fsrc = self.query_func(fn, file_filter=rel_s, max_lines=max_lines_each)
            if not fsrc or "not found in func.index.json" in fsrc:
                continue
            if direct_reason and flds:
                reason = f"{direct_reason}; shares `{', '.join('->' + x for x in flds[:3])}`"
            elif direct_reason:
                reason = direct_reason
            else:
                reason = f"shares `{', '.join('->' + x for x in flds[:3])}` with `{func_name}` ({rel_s})"
            related_funcs.append((fn, rel_s, reason, fsrc))
            if len(related_funcs) >= max_funcs:
                break

        return {
            "errpaths": "\n".join(errpaths_lines),
            "related_funcs": related_funcs,
        }

    # ---- Pre-packing helpers for workspace.py (task.md) ----

    def extract_source_constants(self, source_texts: List[str], limit: int = 40) -> List[Tuple[str, int]]:
        """Scan uppercase macro/enum tokens in source snippets and resolve via const.index.json."""
        cidx = self._get_const_index()
        if not cidx:
            return []
        seen = set()
        found: List[Tuple[str, int]] = []
        tok_re = re.compile(r"\b([A-Z][A-Z0-9_]{2,})\b")
        for txt in source_texts:
            for tok in tok_re.findall(txt or ""):
                if tok in seen or tok in _BORING_MACROS:
                    continue
                if tok.startswith(("__NR_", "CONFIG_", "IS_ENABLED", "KASAN_", "LOCKDEP_")):
                    continue
                if tok in cidx and isinstance(cidx[tok], int):
                    seen.add(tok)
                    found.append((tok, cidx[tok]))
                    if len(found) >= limit:
                        return found
        return found

    def get_ops_summary_for_funcs(self, funcs: List[str], max_tables: int = 2) -> str:
        """Return compact ops bindings for target + entry functions."""
        blocks = []
        used = 0
        seen_funcs = set()
        for fn in funcs:
            if not fn or fn in seen_funcs or used >= max_tables:
                continue
            seen_funcs.add(fn)
            oidx = self._get_ops_index()
            if fn in (oidx.get("by_handler") or {}):
                blocks.append(self.query_ops(fn, max_tables=1, max_lines=35))
                used += 1
        return "\n\n".join(blocks)

    def get_paired_lifecycle_sources(
        self,
        target_func: str,
        exclude_funcs: Optional[List[str]] = None,
        max_funcs: int = 2,
        max_lines: int = 90,
    ) -> str:
        """For a target bound in an ops_init table, extract paired setup/teardown handlers."""
        oidx = self._get_ops_index()
        entries = (oidx.get("by_handler") or {}).get(target_func) or []
        if not entries:
            return ""

        setup_fields = (
            "probe", "init", "open", "create", "attach", "connect", "bind",
            "alloc", "add", "new", "register", "start", "setup", "report_fixup",
        )
        teardown_fields = (
            "remove", "release", "disconnect", "destroy", "free", "delete",
            "detach", "close", "stop", "exit", "dealloc",
        )
        excluded = set(exclude_funcs or [])
        excluded.add(target_func)

        field_re = re.compile(r"\.([A-Za-z0-9_]+)\s*=\s*&?([A-Za-z_][A-Za-z0-9_]*)")
        blocks: List[str] = []
        picked = set()

        for e in entries:
            if e.get("kind") != "ops_init":
                continue
            rel = e.get("file") or ""
            tline = int(e.get("table_line") or e.get("line") or 0)
            if not rel or tline <= 0:
                continue
            table_src = _extract_brace_block(self.ksrc / rel, tline, max_lines=50, stop_on_semicolon=True)
            if not table_src:
                continue
            target_field = (e.get("field") or "").lower()
            want_fields = teardown_fields if target_field in setup_fields else setup_fields

            pairs = field_re.findall(table_src)
            # Rank candidate sibling handlers by priority in want_fields
            ranked = []
            for fld, handler in pairs:
                if handler in excluded or handler in picked or handler in ("NULL", "0"):
                    continue
                fl = fld.lower()
                if fl in want_fields:
                    ranked.append((want_fields.index(fl), fld, handler))
            ranked.sort(key=lambda x: x[0])

            for _, fld, handler in ranked:
                if len(blocks) >= max_funcs:
                    break
                src = self.query_func(handler, file_filter=rel, max_lines=max_lines)
                if "not found in func.index.json" in src:
                    continue
                # Strip leading `### func (file:line)` header line so code fence is pure C
                src_lines = src.splitlines()
                if src_lines and src_lines[0].startswith("### "):
                    src_lines = src_lines[1:]
                clean_src = "\n".join(src_lines)
                picked.add(handler)
                blocks.append(
                    f"### Paired ops handler `{e.get('table')}.{fld} = {handler}` (`kernel_src/{rel}`)\n```c\n{clean_src}\n```"
                )
            if len(blocks) >= max_funcs:
                break
        return "\n\n".join(blocks)

    def get_key_structs_for_task(
        self,
        struct_names: List[str],
        file_hint: str = "",
        max_structs: int = 4,
        max_lines_each: int = 55,
    ) -> str:
        """Return compact definitions of key UAPI/target-local structs for task.md."""
        idx = self._get_struct_index()
        # Prioritize UAPI structs (directly usable in poc.c) and target-local structs;
        # skip generic kernel framework structs (class_interface, hid_driver, device, etc.).
        ranked = []
        seen = set()
        target_dir = str(Path(file_hint).parent) if file_hint else ""
        for raw in struct_names:
            name = re.sub(r"^(?:struct|enum|union)\s+", "", raw.strip())
            if not name or name in seen or name in _GENERIC_FRAMEWORK_STRUCTS:
                continue
            seen.add(name)
            locs = idx.get(name) or []
            if locs and locs[0].get("uapi"):
                ranked.append((0, name, locs[0]))
            elif file_hint:
                found = self._find_local_struct(name, file_hint)
                if found:
                    ranked.append((1, name, {"file": found[0], "line": found[1], "kind": found[2], "uapi": False}))
                elif locs:
                    # Prefer header from same subsystem if available
                    prio = 2 if (target_dir and target_dir in locs[0].get("file", "")) else 3
                    ranked.append((prio, name, locs[0]))
            elif locs:
                ranked.append((3, name, locs[0]))
        ranked.sort(key=lambda x: x[0])

        blocks = []
        for _, name, loc in ranked[:max_structs]:
            src = _extract_brace_block(
                self.ksrc / loc["file"],
                int(loc["line"]),
                max_lines=max_lines_each,
                stop_on_semicolon=True,
            )
            if src:
                tag = " [UAPI]" if loc.get("uapi") else ""
                blocks.append(f"### {loc.get('kind', 'struct')} {name}{tag} (`kernel_src/{loc['file']}:{loc['line']}`)\n```c\n{src}\n```")
        return "\n\n".join(blocks)

    def get_watch_candidates(
        self,
        func_name: str,
        target_path: str = "",
        max_each: int = 16,
    ) -> dict:
        """Build a read-only candidate menu of non-inlined vmlinux symbols for LLM `/* Watch: ... */` selection.

        Groups:
          - callers: 1-hop upstream callers
          - callees: 1-hop downstream callees (excluding generic allocator/lock/trace noise)
          - same_file: other non-inlined functions in target_path (lifecycle/shared-state peers)
        """
        from kcov_mapper import load_symbol_ranges

        syms = load_symbol_ranges(self.version)
        noisy = {
            "kfree", "kmalloc", "kzalloc", "kvfree", "kvmalloc", "kmem_cache_alloc", "kmem_cache_free",
            "__kmalloc", "__kmalloc_node", "__kmalloc_noprof", "printk", "_printk", "__warn_printk",
            "mutex_lock", "mutex_unlock", "spin_lock", "spin_unlock", "spin_lock_irqsave",
            "spin_unlock_irqrestore", "_raw_spin_lock", "_raw_spin_unlock", "_raw_spin_lock_bh",
            "_raw_spin_unlock_bh", "rcu_read_lock", "rcu_read_unlock", "call_rcu", "synchronize_rcu",
            "schedule", "__schedule", "cond_resched", "memcpy", "memset", "memmove", "memcmp",
            "strlen", "strcmp", "strncmp", "snprintf", "vsnprintf", "copy_from_user", "copy_to_user",
            "_copy_from_user", "_copy_to_user", "__check_object_size", "kfree_skb_reason", "consume_skb",
            "__rcu_read_lock", "__rcu_read_unlock", "debug_lockdep_rcu_enabled", "rcu_is_watching",
            "ktime_get", "ktime_get_with_offset", "ktime_get_real_ns", "ktime_get_coarse_real_ts64",
        }
        noisy_pfx = ("__kasan_", "kasan_", "__ubsan_", "trace_", "__trace_", "lockdep_", "__sanitizer_", "debug_lockdep_")

        def _valid(fn: str) -> bool:
            return bool(fn) and fn != func_name and fn in syms and fn not in noisy and not fn.startswith(noisy_pfx)

        callers: List[str] = []
        seen_c = set()
        for item in (self._get_callers_index().get(func_name) or []):
            fn = item if isinstance(item, str) else str(item.get("function") or item.get("name") or "")
            if _valid(fn) and fn not in seen_c:
                seen_c.add(fn)
                callers.append(fn)
                if len(callers) >= max_each:
                    break

        callees: List[str] = []
        seen_d = set()
        for item in (self._get_callees_index().get(func_name) or []):
            cands: List[str] = []
            if isinstance(item, str):
                cands.append(item)
            elif isinstance(item, dict):
                for k in ("called", "direct", "indirect"):
                    for fn in (item.get(k) or []):
                        cands.append(str(fn))
            for fn in cands:
                if _valid(fn) and fn not in seen_d:
                    seen_d.add(fn)
                    callees.append(fn)
                    if len(callees) >= max_each:
                        break
            if len(callees) >= max_each:
                break

        same_file: List[str] = []
        if target_path:
            norm_tp = target_path.lstrip("./")
            seen_sf = set(callers) | set(callees) | {func_name}
            fidx = self._get_func_index()
            sf_cands: List[Tuple[int, str]] = []
            lifecycle_kw = ("open", "close", "release", "free", "destroy", "unbind", "disconnect", "remove", "stop", "reset", "flush", "ioctl", "work", "init", "alloc", "create", "bind", "start", "recv", "send", "xmit")
            for fn, locs in fidx.items():
                if fn in seen_sf or not _valid(fn):
                    continue
                for loc in locs:
                    lf = str(loc.get("file") or "").lstrip("./")
                    if lf == norm_tp:
                        prio = 0 if any(k in fn.lower() for k in lifecycle_kw) else 1
                        sf_cands.append((prio, fn))
                        seen_sf.add(fn)
                        break
            sf_cands.sort(key=lambda x: (x[0], x[1]))
            same_file = [fn for _, fn in sf_cands[:max_each]]

        return {"callers": callers, "callees": callees, "same_file": same_file}

    def _safe_ksrc_target(self, rel_path: str) -> Optional[Path]:
        rp = (rel_path or "").strip().lstrip("/")
        if rp.startswith("kernel_src/"):
            rp = rp[len("kernel_src/"):]
        if not rp or ".." in Path(rp).parts:
            return None
        cand = (self.ksrc / rp).resolve()
        try:
            cand.relative_to(self.ksrc.resolve())
        except ValueError:
            return None
        return cand if cand.exists() else None

    def query_search(self, pattern: str, file_filter: str = "", limit: int = 15) -> str:
        """Bounded regex/text search inside a specific kernel_src subdir/file (max 15 hits)."""
        pat = (pattern or "").strip()
        if not pat:
            return "ERROR: missing search pattern. Usage: ./kquery search <pattern> --file <subdir_or_file>"
        if not file_filter:
            return (
                "ERROR: `--file <subdir_or_file>` is REQUIRED for `./kquery search` "
                "(e.g. `./kquery search HCI_AUTO_OFF --file net/bluetooth` or `--file include/net/bluetooth`)."
            )
        target = self._safe_ksrc_target(file_filter)
        if target is None:
            return f"ERROR: invalid or missing kernel path `{file_filter}`."
        try:
            r = subprocess.run(
                ["grep", "-rnE", "--include=*.c", "--include=*.h", "-m", str(limit), pat, str(target)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="ignore",
                timeout=10,
            )
        except Exception as e:
            return f"ERROR: search failed ({e})"
        kroot = str(self.ksrc.resolve()).rstrip("/") + "/"
        hits: List[str] = []
        for raw in (r.stdout or "").splitlines():
            ln = raw[len(kroot):] if raw.startswith(kroot) else raw
            if len(ln) > 150:
                ln = ln[:147] + "..."
            hits.append(ln)
            if len(hits) >= limit:
                break
        if not hits:
            return f"NO_MATCH: `{pat}` in `{file_filter}`."
        header = f"SEARCH `{pat}` in `{file_filter}` ({len(hits)} hit(s), capped at {limit}; use `./kquery func` or `./kquery snippet <file>:<start>-<end>` for details):"
        return header + "\n" + "\n".join(f"  {h}" for h in hits)

    def query_snippet(self, spec: str, max_lines: int = 60) -> str:
        """Read a bounded slice (<= 60 lines) of a kernel source file: `<rel_file>:<start>[-<end>]`."""
        s = (spec or "").strip()
        if ":" not in s:
            return "ERROR: invalid snippet spec. Usage: ./kquery snippet <rel_file>:<start>-<end> (max 60 lines)."
        rel_part, range_part = s.rsplit(":", 1)
        target = self._safe_ksrc_target(rel_part)
        if target is None or not target.is_file():
            return f"ERROR: invalid or missing kernel file `{rel_part}`."
        m = re.match(r"^\s*(\d+)(?:\s*-\s*(\d+))?\s*$", range_part)
        if not m:
            return f"ERROR: invalid line range `{range_part}`. Use `<start>-<end>` (e.g. `120-165`)."
        start = max(1, int(m.group(1)))
        end = int(m.group(2)) if m.group(2) else (start + 39)
        if end < start:
            end = start + 39
        truncated = False
        if (end - start + 1) > max_lines:
            end = start + max_lines - 1
            truncated = True
        try:
            all_lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception as e:
            return f"ERROR: failed reading `{rel_part}` ({e})"
        total = len(all_lines)
        start = min(start, max(1, total))
        end = min(end, total)
        norm_rel = str(target.relative_to(self.ksrc.resolve()))
        out = [f"SNIPPET `{norm_rel}:{start}-{end}` (total_lines={total}):"]
        for lno in range(start, end + 1):
            out.append(f"{lno:5d} | {all_lines[lno - 1]}")
        if truncated:
            out.append(f"  ... (capped at {max_lines} lines per snippet call)")
        return "\n".join(out)

    def dispatch(self, req: dict) -> str:
        cmd = (req.get("cmd") or "").strip().lower()
        arg = (req.get("arg") or "").strip()
        file_filter = (req.get("file") or "").strip()
        grep = bool(req.get("grep", False))
        if cmd == "vm_caps":
            return self.query_vm_caps(arg)
        if not arg:
            return (
                "ERROR: missing query argument. Usage: ./kquery "
                "<func|struct|const|ops|callers|callees|field|exec_ctx|config|vm_caps|errpaths|search|snippet> <arg> [--file <path>]"
            )
        if cmd == "func":
            return self.query_func(arg, file_filter=file_filter, grep=grep)
        if cmd == "struct":
            return self.query_struct(arg, file_hint=file_filter)
        if cmd == "const":
            return self.query_const(arg)
        if cmd == "ops":
            return self.query_ops(arg)
        if cmd == "callers":
            return self.query_callers(arg)
        if cmd == "callees":
            return self.query_callees(arg, file_filter=file_filter)
        if cmd == "field":
            return self.query_field(arg, file_filter=file_filter)
        if cmd == "exec_ctx":
            return self.query_exec_ctx(arg, file_filter=file_filter)
        if cmd == "config":
            return self.query_config(arg)
        if cmd == "errpaths":
            return self.query_errpaths(arg, file_filter=file_filter)
        if cmd == "search":
            return self.query_search(arg, file_filter=file_filter)
        if cmd == "snippet":
            return self.query_snippet(arg)
        return (
            f"ERROR: unknown kquery subcommand '{cmd}'. "
            "Valid: func, struct, const, ops, callers, callees, field, exec_ctx, config, vm_caps, errpaths, search, snippet."
        )


class KQueryDaemon:
    """Host-side read-only Unix socket server answering `./kquery` from inside bwrap."""

    def __init__(self, sock_path: Path, service: KQueryService):
        self.sock_path = sock_path
        self.service = service
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self.sock_path.exists():
            self.sock_path.unlink()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        s.listen(8)
        s.settimeout(1.0)
        self._sock = s
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(30)
                chunks = []
                while True:
                    d = conn.recv(65536)
                    if not d:
                        break
                    chunks.append(d)
                req = json.loads(b"".join(chunks).decode("utf-8") or "{}")
                out = self.service.dispatch(req)
                conn.sendall(out.encode("utf-8"))
            except Exception as e:
                try:
                    conn.sendall(f"KQUERY_ERROR: {e}\n".encode("utf-8"))
                except Exception:
                    pass
            finally:
                conn.close()

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=3)
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except Exception:
                pass


def main() -> None:
    ap = argparse.ArgumentParser(description="CLI test entrypoint for KQueryService")
    ap.add_argument("-v", "--version", default=DEFAULT_VERSION)
    ap.add_argument(
        "cmd",
        choices=[
            "func", "struct", "const", "ops", "callers", "callees",
            "field", "exec_ctx", "config", "vm_caps", "errpaths",
            "search", "snippet",
        ],
    )
    ap.add_argument("arg", nargs="?", default="")
    ap.add_argument("--file", default="")
    ap.add_argument("--grep", action="store_true")
    args = ap.parse_args()
    svc = KQueryService(version=args.version)
    print(svc.dispatch({"cmd": args.cmd, "arg": args.arg, "file": args.file, "grep": args.grep}))


if __name__ == "__main__":
    main()
