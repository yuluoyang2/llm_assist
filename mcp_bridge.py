#!/usr/bin/env python3
"""Zero-dependency local stdio MCP server bridging OpenCode to host KQueryDaemon & RunPocDaemon.

Runs inside bwrap (isolated workspace) and communicates strictly via the bound Unix
domain sockets (`--kquery-sock`, `--run-poc-sock`) with ZERO host-path leakage.

Exposes 4 first-class tools:
  - kernel_lookup(kind, arg?, file?, grep?)
  - kernel_search(pattern, file)
  - kernel_snippet(file, start_line, end_line?)
  - run_poc(repeat?, reboot?)
"""

import argparse
import json
import socket
import sys
from typing import Any, Dict, List, Optional, Tuple


TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kernel_lookup",
        "description": (
            "Query Linux kernel symbols, function bodies, struct/enum definitions, macro constants, "
            "ops tables, callgraph (callers/callees), struct field def-use sites, error paths, "
            "execution context, kernel .config, or VM capabilities."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {
                    "type": "string",
                    "enum": [
                        "func", "struct", "const", "ops", "callers", "callees",
                        "field", "errpaths", "exec_ctx", "config", "vm_caps",
                    ],
                    "description": "Type of kernel query to perform.",
                },
                "arg": {
                    "type": "string",
                    "description": (
                        "Query target (function/struct/macro/field/CONFIG_ name; optional for vm_caps)."
                    ),
                },
                "file": {
                    "type": "string",
                    "description": (
                        "Optional relative kernel file or subdir filter (e.g. 'net/bluetooth/hci_core.c' or 'net/bluetooth')."
                    ),
                },
                "grep": {
                    "type": "boolean",
                    "description": "When kind='func', set true to fallback-search static inline helpers in headers.",
                },
            },
            "required": ["kind"],
        },
    },
    {
        "name": "kernel_search",
        "description": (
            "Bounded regex/text search inside a specific kernel subdirectory or file (max 15 hits). "
            "Prefer kernel_lookup(kind='func'|'struct'|'const') for symbol definitions."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Extended regex or literal pattern to search for (e.g. 'HCI_AUTO_OFF').",
                },
                "file": {
                    "type": "string",
                    "description": "REQUIRED relative kernel subdir or file (e.g. 'net/bluetooth' or 'include/net/bluetooth').",
                },
            },
            "required": ["pattern", "file"],
        },
    },
    {
        "name": "kernel_snippet",
        "description": (
            "Read a bounded line slice (max 60 lines) of a Linux kernel source file."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {
                    "type": "string",
                    "description": "Relative kernel source path (e.g. 'net/bluetooth/hci_core.c').",
                },
                "start_line": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "1-based starting line number.",
                },
                "end_line": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional 1-based inclusive ending line number (capped at start_line + 59).",
                },
            },
            "required": ["file", "start_line"],
        },
    },
    {
        "name": "run_poc",
        "description": (
            "Lint, compile, and run poc.c in the isolated QEMU VM with dynamic 2-tier KCOV "
            "(Tier 1 = target function, Tier 2 = functions declared in /* Watch: ... */) and "
            "structured fast-fuzz mutation. Always edit poc.c before calling run_poc."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repeat": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 10,
                    "description": "Optional repeat count (classic PoC mode only; default 1).",
                },
                "reboot": {
                    "type": "boolean",
                    "description": "Optional VM reboot before run (classic PoC mode only; default false).",
                },
            },
        },
    },
]


def _unix_rpc(sock_path: str, payload: dict, timeout: float) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
        s.sendall(json.dumps(payload).encode("utf-8"))
        s.shutdown(socket.SHUT_WR)
        chunks: List[bytes] = []
        while True:
            c = s.recv(65536)
            if not c:
                break
            chunks.append(c)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        s.close()


class MCPBridge:
    def __init__(
        self,
        kquery_sock: str = "",
        run_poc_sock: str = "",
        run_poc_timeout: float = 360.0,
        pacing_warn_threshold: int = 8,
        pacing_hard_limit: int = 20,
    ):
        self.kquery_sock = kquery_sock
        self.run_poc_sock = run_poc_sock
        self.run_poc_timeout = run_poc_timeout
        self.pacing_warn_threshold = pacing_warn_threshold
        self.pacing_hard_limit = pacing_hard_limit
        self.lookups_since_run = 0

    def _active_tools(self) -> List[Dict[str, Any]]:
        out = []
        for t in TOOLS_SCHEMA:
            name = t["name"]
            if name == "run_poc" and not self.run_poc_sock:
                continue
            if name.startswith("kernel_") and not self.kquery_sock:
                continue
            out.append(t)
        return out

    def _call_tool(self, name: str, args: Dict[str, Any]) -> Tuple[str, bool]:
        if name == "run_poc":
            if not self.run_poc_sock:
                return "ERROR: run_poc socket not configured.", True
            req = {
                "repeat": int(args.get("repeat") or 1),
                "reboot": bool(args.get("reboot") or False),
            }
            try:
                out = _unix_rpc(self.run_poc_sock, req, timeout=self.run_poc_timeout)
                if "STATUS: NO_EDIT_ERR" not in out:
                    self.lookups_since_run = 0
                return out, False
            except Exception as e:
                return f"RUN_POC_ERROR: {e}", True

        if not self.kquery_sock:
            return "ERROR: kernel query service is disabled in this session.", True

        if name not in ("kernel_lookup", "kernel_search", "kernel_snippet"):
            return f"ERROR: unknown tool '{name}'", True

        if self.pacing_hard_limit > 0 and self.lookups_since_run >= self.pacing_hard_limit:
            return (
                f"LOOKUP_BUDGET_PAUSED: You have reached the hard limit of {self.pacing_hard_limit} "
                "kernel lookups since the last la_run_poc(). Stop querying source now — edit poc.c "
                "with your best current hypothesis and call la_run_poc() to test in QEMU and unlock "
                f"the next {self.pacing_hard_limit}-lookup budget."
            ), False

        req: Optional[dict] = None
        if name == "kernel_lookup":
            kind = str(args.get("kind") or "").strip().lower()
            req = {
                "cmd": kind,
                "arg": str(args.get("arg") or "").strip(),
                "file": str(args.get("file") or "").strip(),
                "grep": bool(args.get("grep") or False),
            }
        elif name == "kernel_search":
            req = {
                "cmd": "search",
                "arg": str(args.get("pattern") or "").strip(),
                "file": str(args.get("file") or "").strip(),
                "grep": False,
            }
        elif name == "kernel_snippet":
            f = str(args.get("file") or "").strip()
            s_ln = int(args.get("start_line") or 1)
            e_ln = args.get("end_line")
            spec = f"{f}:{s_ln}-{int(e_ln)}" if e_ln is not None else f"{f}:{s_ln}"
            req = {"cmd": "snippet", "arg": spec, "file": "", "grep": False}

        self.lookups_since_run += 1
        try:
            text = _unix_rpc(self.kquery_sock, req, timeout=30.0)
        except Exception as e:
            return f"KQUERY_ERROR: {e}", True

        if self.pacing_warn_threshold > 0 and self.lookups_since_run >= self.pacing_warn_threshold:
            lim_note = (
                f" (hard pause at {self.pacing_hard_limit})"
                if self.pacing_hard_limit > 0
                else ""
            )
            text = (
                text.rstrip()
                + f"\n\n[PACING_TIP] You have used {self.lookups_since_run}"
                + (f"/{self.pacing_hard_limit}" if self.pacing_hard_limit > 0 else "")
                + f" kernel lookups since the last la_run_poc(){lim_note}. "
                "Avoid broad static scanning — edit poc.c and call la_run_poc() to test in QEMU."
            )
        return text, False

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        # JSON-RPC notifications (no id) require no response
        if req_id is None:
            return None

        if method == "initialize":
            proto = str(params.get("protocolVersion") or "2024-11-05")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "la-kernel-tools", "version": "1.0.0"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self._active_tools()},
            }

        if method == "tools/call":
            tname = str(params.get("name") or "")
            targs = params.get("arguments") or {}
            if not isinstance(targs, dict):
                targs = {}
            text, is_err = self._call_tool(tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": bool(is_err),
                },
            }

        if method in ("resources/list", "prompts/list"):
            key = "resources" if method.startswith("resources") else "prompts"
            return {"jsonrpc": "2.0", "id": req_id, "result": {key: []}}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def _read_message(stdin_buf) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Read one JSON-RPC message supporting both NDJSON (MCP stdio) and Content-Length framing."""
    while True:
        line = stdin_buf.readline()
        if not line:
            return None, False
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            try:
                clen = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                return None, True
            while True:
                hdr = stdin_buf.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin_buf.read(clen)
            if not body:
                return None, True
            return json.loads(body.decode("utf-8", errors="replace")), True
        return json.loads(stripped.decode("utf-8", errors="replace")), False


def _write_message(stdout_buf, resp: Dict[str, Any], use_content_length: bool) -> None:
    raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
    if use_content_length:
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stdout_buf.write(header + raw)
    else:
        stdout_buf.write(raw + b"\n")
    stdout_buf.flush()


def main() -> None:
    ap = argparse.ArgumentParser(description="Local stdio MCP bridge for llm_assist")
    ap.add_argument("--kquery-sock", default="")
    ap.add_argument("--run-poc-sock", default="")
    ap.add_argument("--run-poc-timeout", type=float, default=360.0)
    ap.add_argument("--pacing-warn", type=int, default=8)
    ap.add_argument("--pacing-hard", type=int, default=20)
    args = ap.parse_args()

    bridge = MCPBridge(
        kquery_sock=args.kquery_sock,
        run_poc_sock=args.run_poc_sock,
        run_poc_timeout=args.run_poc_timeout,
        pacing_warn_threshold=args.pacing_warn,
        pacing_hard_limit=args.pacing_hard,
    )
    in_buf = sys.stdin.buffer
    out_buf = sys.stdout.buffer

    while True:
        try:
            msg, framed = _read_message(in_buf)
        except Exception as e:
            sys.stderr.write(f"[mcp_bridge] parse error: {e}\n")
            sys.stderr.flush()
            continue
        if msg is None:
            break
        try:
            resp = bridge.handle_message(msg)
        except Exception as e:
            req_id = msg.get("id")
            resp = (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32603, "message": str(e)},
                }
                if req_id is not None
                else None
            )
        if resp is not None:
            _write_message(out_buf, resp, use_content_length=framed)


if __name__ == "__main__":
    main()
