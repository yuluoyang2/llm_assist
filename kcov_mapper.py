#!/usr/bin/env python3
"""Map KCOV PCs to target/close functions and [HIT]/[MISS] annotated kernel source."""

import bisect
import json
import re
import subprocess
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from config import (
    CACHE_DIR,
    DEFAULT_VERSION,
    callees_index_path,
    func_index_path,
    func_jsonl_path,
    kcov_symbols_path,
    kernel_src_dir,
    kernel_vmlinux,
)

# Lines that are purely structural/comments should not be labeled [MISS].
NON_EXEC_LINE_RE = re.compile(
    r"^\s*(?:"
    r"$|"
    r"[{}();,]+$|"
    r"//.*$|"
    r"/\*.*$|"
    r"\*.*$|"
    r"#.*$|"
    r"[A-Za-z_][A-Za-z0-9_]*:\s*$|"
    r"else\s*\{?\s*$|"
    r"default\s*:\s*$"
    r")"
)


def _vmlinux_sig(vmlinux: Path) -> dict:
    st = vmlinux.stat()
    return {"path": str(vmlinux), "size": st.st_size, "mtime_ns": st.st_mtime_ns}


def load_symbol_ranges(version: str = DEFAULT_VERSION) -> Dict[str, Tuple[int, int]]:
    """Return {symbol_name: (start_addr, end_addr)} cached from nm -S vmlinux."""
    vmlinux = kernel_vmlinux(version)
    sig = _vmlinux_sig(vmlinux)
    cache_path = CACHE_DIR / f"vmlinux_syms_{version}.json"
    if cache_path.is_file():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if cached.get("signature") == sig and isinstance(cached.get("symbols"), dict):
                return {k: (v[0], v[1]) for k, v in cached["symbols"].items()}
        except Exception:
            pass

    nm_out = subprocess.check_output(
        ["nm", "-S", "--defined-only", str(vmlinux)],
        text=True,
        errors="ignore",
    )
    syms: Dict[str, List[int]] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in ("t", "T"):
            addr = int(parts[0], 16)
            size = int(parts[1], 16)
            name = parts[3]
            if size > 0 and name not in syms:
                syms[name] = [addr, addr + size]

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(
        json.dumps({"signature": sig, "symbols": syms}, indent=None),
        encoding="utf-8",
    )
    return {k: (v[0], v[1]) for k, v in syms.items()}


def load_kcov_counts(version: str = DEFAULT_VERSION) -> Dict[str, int]:
    p = kcov_symbols_path(version)
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8")).get("symbols") or {}
    except Exception:
        return {}


def resolve_pcs_addr2line(pcs: Iterable[int], version: str = DEFAULT_VERSION) -> Dict[int, Tuple[str, str, int]]:
    """Batch-resolve a set of kernel PCs to (func, rel_file, line) via addr2line."""
    uniq = sorted({int(pc) for pc in pcs if pc})
    if not uniq:
        return {}
    vmlinux = kernel_vmlinux(version)
    src_prefix = str(kernel_src_dir(version)).rstrip("/") + "/"
    # KCOV records return address right after `call __sanitizer_cov_trace_pc` (5 bytes).
    # Subtract 1 byte (or 5) so addr2line maps accurately to the instrumented statement.
    query = "\n".join(f"0x{pc - 1:x}" for pc in uniq) + "\n"
    out = subprocess.check_output(
        ["addr2line", "-f", "-e", str(vmlinux)],
        input=query,
        text=True,
        errors="ignore",
    )
    lines = out.splitlines()
    res: Dict[int, Tuple[str, str, int]] = {}
    for i, pc in enumerate(uniq):
        if 2 * i + 1 >= len(lines):
            break
        fn = lines[2 * i].strip()
        loc = lines[2 * i + 1].strip()
        if ":" not in loc or loc.startswith("?"):
            continue
        fpath, lno_s = loc.rsplit(":", 1)
        lno_s = lno_s.split()[0]
        try:
            lno = int(lno_s)
        except ValueError:
            continue
        if fpath.startswith(src_prefix):
            fpath = fpath[len(src_prefix):]
        elif "/kernels/linux-" in fpath:
            fpath = fpath.split("/kernels/linux-", 1)[1].split("/", 1)[-1]
        res[pc] = (fn, fpath, lno)
    return res


def extract_function_source(
    func_name: str,
    version: str = DEFAULT_VERSION,
    file_hint: str = "",
) -> Optional[Tuple[str, int, List[str]]]:
    """Return (rel_file, start_line_1based, source_lines) for `func_name`."""
    fjsonl = func_jsonl_path(version)
    src_root = kernel_src_dir(version)
    src_prefix = str(src_root).rstrip("/") + "/"

    best_match = None
    if fjsonl.is_file():
        needle = f'"name":"{func_name}"'
        needle_sp = f'"name": "{func_name}"'
        with open(fjsonl, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if needle not in line and needle_sp not in line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                if rec.get("name") != func_name:
                    continue
                fn_loc = rec.get("filename") or ""
                if ":" not in fn_loc:
                    continue
                raw_path, lno_s = fn_loc.rsplit(":", 1)
                try:
                    start_line = int(lno_s)
                except ValueError:
                    continue
                if raw_path.startswith(src_prefix):
                    rel_file = raw_path[len(src_prefix):]
                elif f"/kernels/linux-{version}/" in raw_path:
                    rel_file = raw_path.split(f"/kernels/linux-{version}/", 1)[1]
                else:
                    rel_file = raw_path.lstrip("/")
                src_text = rec.get("source") or ""
                if not src_text:
                    continue
                cand = (rel_file, start_line, src_text.splitlines())
                if file_hint and rel_file == file_hint:
                    return cand
                if best_match is None:
                    best_match = cand

    if best_match is not None:
        return best_match

    # Fallback: locate via addr2line on symbol start address
    syms = load_symbol_ranges(version)
    if func_name in syms:
        lo, _ = syms[func_name]
        loc = resolve_pcs_addr2line([lo + 1], version).get(lo + 1)
        if loc:
            _, rel_file, start_line = loc
            full = src_root / rel_file
            if full.is_file():
                all_lines = full.read_text(encoding="utf-8", errors="ignore").splitlines()
                idx = max(0, start_line - 2)
                out_lines = []
                depth = 0
                seen_brace = False
                for i in range(idx, min(len(all_lines), idx + 220)):
                    ln = all_lines[i]
                    out_lines.append(ln)
                    depth += ln.count("{") - ln.count("}")
                    if "{" in ln:
                        seen_brace = True
                    if seen_brace and depth <= 0:
                        break
                return (rel_file, idx + 1, out_lines)
    return None


def resolve_symbol_range(
    func_name: str,
    syms: Dict[str, Tuple[int, int]],
    version: str = DEFAULT_VERSION,
    file_hint: str = "",
) -> Tuple[int, int]:
    """Return (lo, hi) for `func_name`, disambiguating duplicate static symbols via `file_hint`."""
    lo, hi = syms.get(func_name, (0, 0))
    if not file_hint or not lo:
        return lo, hi
    loc = resolve_pcs_addr2line([lo + 1], version).get(lo + 1)
    if loc and loc[1] == file_hint:
        return lo, hi

    vmlinux = kernel_vmlinux(version)
    nm_out = subprocess.check_output(
        ["nm", "-S", "--defined-only", str(vmlinux)],
        text=True,
        errors="ignore",
    )
    cands: List[Tuple[int, int]] = []
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in ("t", "T") and parts[3] == func_name:
            addr = int(parts[0], 16)
            size = int(parts[1], 16)
            if size > 0:
                cands.append((addr, addr + size))
    if len(cands) > 1:
        resolved = resolve_pcs_addr2line([c[0] + 1 for c in cands], version)
        for clo, chi in cands:
            cloc = resolved.get(clo + 1)
            if cloc and cloc[1] == file_hint:
                return clo, chi
    return lo, hi


_BB_LINES_CACHE: Dict[Tuple[str, int, int, str], Dict[int, Set[int]]] = {}
_OBJDUMP_INST_RE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)\s*(.*)$")
_OBJDUMP_JMP_TGT_RE = re.compile(r"\b([0-9a-f]{8,16})\b")


def _load_func_bb_lines(
    lo: int,
    hi: int,
    rel_file: str,
    start_line: int,
    end_line: int,
    version: str = DEFAULT_VERSION,
) -> Dict[int, Set[int]]:
    """Map each KCOV return PC inside [lo, hi) to ALL source lines in `rel_file` covered by its basic block."""
    key = (version, lo, hi, rel_file)
    if key in _BB_LINES_CACHE:
        return _BB_LINES_CACHE[key]

    bb_map: Dict[int, Set[int]] = {}
    if not lo or hi <= lo or not rel_file:
        _BB_LINES_CACHE[key] = bb_map
        return bb_map

    vmlinux = kernel_vmlinux(version)
    src_prefix = str(kernel_src_dir(version)).rstrip("/") + "/"
    try:
        out = subprocess.check_output(
            [
                "objdump", "-d", "-l",
                f"--start-address=0x{lo:x}",
                f"--stop-address=0x{hi:x}",
                str(vmlinux),
            ],
            text=True,
            errors="ignore",
            timeout=15,
        )
    except Exception:
        _BB_LINES_CACHE[key] = bb_map
        return bb_map

    # Pass 1: parse instructions with normalized (rel_file, line)
    insts: List[Tuple[int, int, str, str, str, int]] = []  # (addr, next_addr, op, asm, file, line)
    addr_to_idx: Dict[int, int] = {}
    trace_pc_indices: List[int] = []
    cur_file = ""
    cur_line = 0
    for ln in out.splitlines():
        if ln.startswith("/") and ":" in ln:
            p, lno_s = ln.rsplit(":", 1)
            lno_s = lno_s.split()[0]
            if lno_s.isdigit():
                if p.startswith(src_prefix):
                    p = p[len(src_prefix):]
                elif "/kernels/linux-" in p:
                    p = p.split("/kernels/linux-", 1)[1].split("/", 1)[-1]
                cur_file = p.lstrip("./")
                cur_line = int(lno_s)
            continue
        m = _OBJDUMP_INST_RE.match(ln)
        if not m:
            continue
        addr = int(m.group(1), 16)
        n_bytes = len(m.group(2).split())
        next_addr = addr + n_bytes
        asm = m.group(3).strip()
        op = asm.split()[0] if asm else ""
        idx = len(insts)
        addr_to_idx[addr] = idx
        insts.append((addr, next_addr, op, asm, cur_file, cur_line))
        if "__sanitizer_cov_trace_pc" in asm:
            trace_pc_indices.append(idx)

    norm_rel = rel_file.lstrip("./")
    # Pass 2: walk from each trace_pc return address through its basic block
    for t_idx in trace_pc_indices:
        t_addr, ret_pc, _, _, t_file, t_line = insts[t_idx]
        lines_hit: Set[int] = set()
        cur = addr_to_idx.get(ret_pc)
        hops = 0
        visited: Set[int] = set()
        while cur is not None and cur < len(insts) and cur not in visited:
            visited.add(cur)
            i_addr, i_next, op, asm, fpath, lno = insts[cur]
            if "__sanitizer_cov_trace_pc" in asm:
                break
            if fpath == norm_rel and start_line <= lno < end_line:
                lines_hit.add(lno)
            if op in ("ret", "retq", "ud2", "int3"):
                break
            if op in ("jmp", "jmpq"):
                tm = _OBJDUMP_JMP_TGT_RE.search(asm)
                if tm and hops < 2:
                    tgt = int(tm.group(1), 16)
                    tgt_idx = addr_to_idx.get(tgt)
                    if tgt_idx is not None and "__sanitizer_cov_trace_pc" not in insts[tgt_idx][3]:
                        cur = tgt_idx
                        hops += 1
                        continue
                break
            cur += 1
        # Fallback if the basic block only executed inlined/helper instructions before returning
        if not lines_hit and t_file == norm_rel and start_line <= t_line < end_line:
            lines_hit.add(t_line)
        bb_map[ret_pc] = lines_hit

    _BB_LINES_CACHE[key] = bb_map
    return bb_map


def format_line_ranges(lines: Iterable[int]) -> str:
    """Format sorted line numbers into compact ranges like '2921-2925, 2932, 2965-2974'."""
    uniq = sorted({int(x) for x in lines})
    if not uniq:
        return ""
    spans: List[str] = []
    s = e = uniq[0]
    for x in uniq[1:]:
        if x <= e + 1:
            e = x
        else:
            spans.append(f"{s}-{e}" if e > s else f"{s}")
            s = e = x
    spans.append(f"{s}-{e}" if e > s else f"{s}")
    return ", ".join(spans)


def format_hit_regions(
    src_lines: List[str],
    start_line: int,
    hit_lines: Set[int],
    max_lines: int = 40,
) -> Tuple[str, str]:
    """Render ONLY executed basic-block source regions (zero [MISS] lines).

    Bridges 1-line non-code gaps (e.g. blank lines/braces) inside an executed hunk
    so blocks read naturally, separating disjoint regions with `  ...`.
    """
    if not src_lines or not hit_lines:
        return "", ""
    end_line = start_line + len(src_lines)
    valid_hits = sorted(l for l in hit_lines if start_line <= l < end_line)
    if not valid_hits:
        return "", ""

    # Include single-line syntactic bridge lines between two hit lines (e.g. closing brace or continuation)
    include_set: Set[int] = set(valid_hits)
    for a, b in zip(valid_hits, valid_hits[1:]):
        if b - a == 2:
            mid = a + 1
            raw_mid = src_lines[mid - start_line]
            if NON_EXEC_LINE_RE.match(raw_mid) or raw_mid.lstrip().startswith(("&&", "||", "?", ":")):
                include_set.add(mid)

    ordered = sorted(include_set)
    ranges_str = format_line_ranges(valid_hits)
    out: List[str] = []
    prev_lno: Optional[int] = None
    shown_code_lines = 0
    for lno in ordered:
        if shown_code_lines >= max_lines:
            rem = len(ordered) - shown_code_lines
            out.append(f"  ... (+{rem} more hit lines; full ranges: {ranges_str})")
            break
        if prev_lno is not None and lno > prev_lno + 1:
            out.append("  ...")
        raw = src_lines[lno - start_line]
        out.append(f"{lno:5d} | {raw}")
        prev_lno = lno
        shown_code_lines += 1
    return ranges_str, "\n".join(out)


def annotate_function_coverage(
    func_name: str,
    pcs: Iterable[int],
    syms: Dict[str, Tuple[int, int]],
    kcov_counts: Dict[str, int],
    version: str = DEFAULT_VERSION,
    file_hint: str = "",
    max_lines: int = 160,
    max_hit_region_lines: int = 60,
    other_hit_lines: Optional[Set[int]] = None,
) -> dict:
    """Compute PC hits + basic-block-expanded hit lines, pure hit regions, and [HIT]/[MISS] source."""
    lo, hi = resolve_symbol_range(func_name, syms, version=version, file_hint=file_hint)
    total_pcs = int(kcov_counts.get(func_name, 0))
    matched_pcs = sorted({int(pc) for pc in pcs if lo and lo <= int(pc) < hi})

    src_info = extract_function_source(func_name, version=version, file_hint=file_hint)
    annotated = ""
    rel_file = file_hint
    start_line = 0
    if src_info:
        rel_file, start_line, src_lines = src_info

    hit_lines: Set[int] = set()
    body_end = (start_line + len(src_info[2])) if src_info else 0
    if matched_pcs:
        bb_map = (
            _load_func_bb_lines(lo, hi, rel_file, start_line, body_end, version=version)
            if src_info and lo and hi > lo
            else {}
        )
        fallback_pcs: List[int] = []
        for pc in matched_pcs:
            if pc in bb_map and bb_map[pc]:
                hit_lines.update(bb_map[pc])
            elif (pc - 1) in bb_map and bb_map[pc - 1]:
                hit_lines.update(bb_map[pc - 1])
            else:
                fallback_pcs.append(pc)
        if fallback_pcs:
            resolved = resolve_pcs_addr2line(fallback_pcs, version)
            for pc, (rfn, rfile, rlno) in resolved.items():
                if rel_file and rfile != rel_file:
                    continue
                if src_info and not (start_line <= rlno < body_end):
                    continue
                hit_lines.add(rlno)

    hit_ranges = format_line_ranges(hit_lines)
    hit_regions = ""
    if src_info and hit_lines:
        hit_ranges, hit_regions = format_hit_regions(
            src_info[2], start_line, hit_lines, max_lines=max_hit_region_lines
        )

    other_set: Set[int] = set(other_hit_lines) if other_hit_lines else set()
    use_portfolio_tags = other_hit_lines is not None and bool(other_set)

    full_annotated = ""
    if src_info:
        _, start_line, src_lines = src_info
        full_out = []
        in_block_comment = False
        in_body = False
        for off, raw in enumerate(src_lines):
            lno = start_line + off
            stripped = raw.strip()
            if not in_body:
                if lno in hit_lines:
                    tag = "[CUR ]" if use_portfolio_tags else "[HIT ]"
                elif lno in other_set:
                    tag = "[OTHR]"
                else:
                    tag = "      "
                if "{" in raw:
                    in_body = True
            elif in_block_comment:
                tag = "      "
                if "*/" in stripped:
                    in_block_comment = False
            elif stripped.startswith("/*"):
                tag = "      "
                if "*/" not in stripped:
                    in_block_comment = True
            elif lno in hit_lines:
                tag = "[CUR ]" if use_portfolio_tags else "[HIT ]"
            elif lno in other_set:
                tag = "[OTHR]"
            elif NON_EXEC_LINE_RE.match(raw):
                tag = "      "
            else:
                tag = "[MISS]"
            full_out.append(f"{lno:5d} {tag} {raw}")
        full_annotated = "\n".join(full_out)
        shown_out = full_out[:max_lines]
        if len(src_lines) > max_lines:
            shown_out.append(f"  ... ({len(src_lines) - max_lines} more lines; read kernel_src/{rel_file} for full body)")
        annotated = "\n".join(shown_out)

    return {
        "func": func_name,
        "file": rel_file,
        "start_line": start_line,
        "hit_pcs": len(matched_pcs),
        "total_pcs": total_pcs,
        "hit_lines": sorted(hit_lines),
        "hit_ranges": hit_ranges,
        "hit_regions": hit_regions,
        "annotated_source": annotated,
        "full_annotated_source": full_annotated,
    }


_FUNC_FILE_CACHE: Dict[str, Dict[str, List[str]]] = {}
_SYM_SORTED_CACHE: Dict[str, Tuple[List[int], List[Tuple[int, int, str]]]] = {}
_CALLEES_CACHE: Dict[str, Dict[str, List[str]]] = {}
_NOISY_CALLEES_SET = frozenset({
    "kfree", "kmalloc", "kzalloc", "kvfree", "kvmalloc", "kmem_cache_alloc", "kmem_cache_free",
    "__kmalloc", "__kmalloc_node", "__kmalloc_noprof", "printk", "_printk", "__warn_printk",
    "mutex_lock", "mutex_unlock", "spin_lock", "spin_unlock", "spin_lock_irqsave",
    "spin_unlock_irqrestore", "_raw_spin_lock", "_raw_spin_unlock", "_raw_spin_lock_bh",
    "_raw_spin_unlock_bh", "rcu_read_lock", "rcu_read_unlock", "call_rcu", "synchronize_rcu",
    "schedule", "__schedule", "cond_resched", "memcpy", "memset", "memmove", "memcmp",
    "strlen", "strcmp", "strncmp", "snprintf", "vsnprintf", "copy_from_user", "copy_to_user",
    "_copy_from_user", "_copy_to_user", "__check_object_size", "kfree_skb_reason", "consume_skb",
})


def _get_func_to_files(version: str) -> Dict[str, List[str]]:
    if version not in _FUNC_FILE_CACHE:
        p = func_index_path(version)
        fmap: Dict[str, List[str]] = {}
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                for fn, locs in raw.items():
                    files = []
                    for loc in locs or []:
                        rf = loc.get("file") or ""
                        if rf and rf not in files:
                            files.append(rf)
                    if files:
                        fmap[fn] = files
            except Exception:
                pass
        _FUNC_FILE_CACHE[version] = fmap
    return _FUNC_FILE_CACHE[version]


def _get_sorted_syms(version: str, syms: Dict[str, Tuple[int, int]]) -> Tuple[List[int], List[Tuple[int, int, str]]]:
    if version not in _SYM_SORTED_CACHE:
        arr = sorted((lo, hi, fn) for fn, (lo, hi) in syms.items() if lo > 0 and hi > lo)
        starts = [x[0] for x in arr]
        _SYM_SORTED_CACHE[version] = (starts, arr)
    return _SYM_SORTED_CACHE[version]


def summarize_file_dir_reachability(
    raw_pcs: Iterable[int],
    target_path: str,
    version: str = DEFAULT_VERSION,
    syms: Optional[Dict[str, Tuple[int, int]]] = None,
    kcov_counts: Optional[Dict[str, int]] = None,
) -> dict:
    """Fast host-side L0 reachability: map raw KCOV PCs to hit functions in target_path & its dir/subsystem."""
    if syms is None:
        syms = load_symbol_ranges(version)
    if kcov_counts is None:
        kcov_counts = load_kcov_counts(version)
    tpath = (target_path or "").strip("/")
    parent_dir = str(Path(tpath).parent) if tpath and "/" in tpath else ""
    parts = tpath.split("/") if tpath else []
    subsys_dir = "/".join(parts[:2]) if len(parts) >= 2 else parent_dir

    starts, arr = _get_sorted_syms(version, syms)
    fmap = _get_func_to_files(version)

    fn_hits: Dict[str, int] = {}
    for pc in set(int(p) for p in (raw_pcs or []) if p):
        idx = bisect.bisect_right(starts, pc) - 1
        if idx >= 0:
            lo, hi, fn = arr[idx]
            if lo <= pc < hi:
                fn_hits[fn] = fn_hits.get(fn, 0) + 1

    file_funcs: List[Tuple[str, int, int]] = []
    dir_files: Dict[str, List[Tuple[str, int]]] = {}
    subsys_files: Dict[str, List[Tuple[str, int]]] = {}

    for fn, cnt in fn_hits.items():
        files = fmap.get(fn) or []
        if not files:
            continue
        # Prefer target_path if symbol exists in multiple files, else parent_dir match
        chosen = None
        if tpath in files:
            chosen = tpath
        elif parent_dir:
            for rf in files:
                if rf.startswith(parent_dir + "/"):
                    chosen = rf
                    break
        if chosen is None and subsys_dir:
            for rf in files:
                if rf.startswith(subsys_dir + "/"):
                    chosen = rf
                    break
        if chosen is None:
            continue

        if chosen == tpath:
            file_funcs.append((fn, cnt, int(kcov_counts.get(fn, 0))))
        if parent_dir and chosen.startswith(parent_dir + "/"):
            dir_files.setdefault(chosen, []).append((fn, cnt))
        if subsys_dir and chosen.startswith(subsys_dir + "/"):
            subsys_files.setdefault(chosen, []).append((fn, cnt))

    file_funcs.sort(key=lambda x: (-x[1], x[0]))

    def _rank_files(d: Dict[str, List[Tuple[str, int]]]) -> List[dict]:
        out = []
        for rf, flist in d.items():
            flist.sort(key=lambda x: (-x[1], x[0]))
            tot = sum(c for _, c in flist)
            out.append({
                "file": rf,
                "hit_pcs": tot,
                "top_funcs": flist[:4],
            })
        out.sort(key=lambda x: (-x["hit_pcs"], x["file"]))
        return out[:8]

    return {
        "target_file": tpath,
        "parent_dir": parent_dir,
        "subsys_dir": subsys_dir,
        "total_raw_funcs": len(fn_hits),
        "file_hit_pcs": sum(x[1] for x in file_funcs),
        "file_hit_funcs": file_funcs[:10],
        "dir_hit_files": _rank_files(dir_files),
        "subsys_hit_files": _rank_files(subsys_files),
    }


def summarize_hit_callees(
    pcs: Iterable[int],
    target_func: str,
    syms: Dict[str, Tuple[int, int]],
    kcov_counts: Dict[str, int],
    version: str = DEFAULT_VERSION,
    max_items: int = 12,
) -> List[Tuple[str, int, int]]:
    """Return [(callee_name, hit_pcs, total_kcov_pcs)] for 1-hop downstream callees hit by `pcs`."""
    if version not in _CALLEES_CACHE:
        p = callees_index_path(version)
        cmap: Dict[str, List[str]] = {}
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                for fn, recs in raw.items():
                    seen = {fn}
                    lst = []
                    for item in recs or []:
                        if isinstance(item, dict):
                            for k in ("direct", "indirect", "called"):
                                for c in item.get(k) or []:
                                    cs = str(c)
                                    if cs and cs not in seen and cs not in _NOISY_CALLEES_SET and not cs.startswith(("__kasan_", "kasan_", "__ubsan_", "trace_", "lockdep_")):
                                        seen.add(cs)
                                        lst.append(cs)
                    if lst:
                        cmap[fn] = lst[:32]
            except Exception:
                pass
        _CALLEES_CACHE[version] = cmap

    cands = _CALLEES_CACHE[version].get(target_func) or []
    if not cands:
        return []
    hits = summarize_hit_functions(pcs, syms, cands)
    out = [(fn, cnt, int(kcov_counts.get(fn, 0))) for fn, cnt in hits.items() if cnt > 0]
    out.sort(key=lambda x: (-x[1], x[0]))
    return out[:max_items]


def summarize_hit_functions(
    pcs: Iterable[int],
    syms: Dict[str, Tuple[int, int]],
    focus_funcs: Iterable[str],
) -> Dict[str, int]:
    """Quickly count unique hit PCs for each function in `focus_funcs`."""
    pc_list = sorted({int(pc) for pc in pcs if pc})
    res: Dict[str, int] = {}
    for fn in focus_funcs:
        if fn not in syms:
            res[fn] = 0
            continue
        lo, hi = syms[fn]
        i = bisect.bisect_left(pc_list, lo)
        cnt = 0
        while i < len(pc_list) and pc_list[i] < hi:
            cnt += 1
            i += 1
        res[fn] = cnt
    return res
