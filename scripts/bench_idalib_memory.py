"""Measure an idalib worker's memory across open / work / idle, one configuration at a time.

Each configuration starts a fresh worker (``python -m ida_pro_mcp.idalib_server``)
at below-normal priority, opens a copy of the binary, runs a fixed workload
(decompile, disassemble, xrefs, callees, a strings search), waits idle, and
samples the process after every phase:

  .venv\\Scripts\\python scripts\\bench_idalib_memory.py C:\\path\\sqlite3.dll
  ... --db existing --config default="IDA_MCP_LEAN=0" --config lean=""

A configuration is a list of KEY=VALUE tokens: ``open:NAME=VALUE`` overrides an
idb_open argument (true/false/ints), anything else is set in the worker's
environment. ``--db new`` analyses the binary from scratch in every run;
``--db existing`` analyses it once, then opens a copy of that database.
"""

from __future__ import annotations

import argparse
import ctypes
import http.client
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MB = 1024 * 1024

DEFAULT_CONFIGS = {
    "default": "IDA_MCP_LEAN=0 open:build_caches=true open:init_hexrays=true",
    "lean": "",
}


def _load_discovery():
    path = REPO / "src" / "ida_pro_mcp" / "ida_mcp" / "discovery.py"
    spec = importlib.util.spec_from_file_location("bench_discovery", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if sys.platform == "win32":
    from ctypes import wintypes

    class _Counters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
            ("PrivateUsage", ctypes.c_size_t),
        ]

    class _ProcessEntry(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _kernel32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Counters), wintypes.DWORD]

    def process_tree(root: int) -> list[int]:
        """The root and its descendants: a venv python.exe is a launcher for the real one."""
        snapshot = _kernel32.CreateToolhelp32Snapshot(0x2, 0)
        parents: dict[int, int] = {}
        try:
            entry = _ProcessEntry()
            entry.dwSize = ctypes.sizeof(entry)
            ok = _kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
            while ok:
                parents[entry.th32ProcessID] = entry.th32ParentProcessID
                ok = _kernel32.Process32NextW(snapshot, ctypes.byref(entry))
        finally:
            _kernel32.CloseHandle(snapshot)
        tree = [root]
        for pid in tree:
            tree.extend(child for child, parent in parents.items() if parent == pid and child not in tree)
        return tree

    def sample(root: int) -> dict:
        total = {"private": 0.0, "ws": 0.0, "peak": 0.0}
        for pid in process_tree(root):
            for key, value in _sample_one(pid).items():
                total[key] += value
        return total

    def _sample_one(pid: int) -> dict:
        handle = _kernel32.OpenProcess(0x1000 | 0x0010, False, pid)
        if not handle:
            return {}
        try:
            counters = _Counters()
            counters.cb = ctypes.sizeof(counters)
            if not _kernel32.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return {}
            return {
                "private": counters.PrivateUsage / MB,
                "ws": counters.WorkingSetSize / MB,
                "peak": counters.PeakPagefileUsage / MB,
            }
        finally:
            _kernel32.CloseHandle(handle)

else:

    def sample(pid: int) -> dict:
        values = {}
        try:
            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                key, _, rest = line.partition(":")
                if key in ("RssAnon", "VmRSS", "VmHWM"):
                    values[key] = int(rest.split()[0]) / 1024
        except OSError:
            return {}
        return {"private": values.get("RssAnon", 0), "ws": values.get("VmRSS", 0), "peak": values.get("VmHWM", 0)}


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def rpc(port: int, method: str, params: dict | None = None, timeout: float = 600) -> dict:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("POST", "/mcp", body, {"Content-Type": "application/json", "Accept": "application/json"})
        return json.loads(conn.getresponse().read().decode("utf-8"))
    finally:
        conn.close()


def call(port: int, name: str, arguments: dict, timeout: float = 600):
    response = rpc(port, "tools/call", {"name": name, "arguments": arguments}, timeout)
    if "error" in response:
        raise RuntimeError(response["error"].get("message"))
    result = response.get("result", {})
    if result.get("isError"):
        content = result.get("content") or [{}]
        raise RuntimeError(content[0].get("text", "tool error"))
    structured = result.get("structuredContent")
    if isinstance(structured, dict) and set(structured) == {"result"}:
        return structured["result"]
    return structured


def remove(path: Path) -> None:
    for _ in range(20):
        try:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)
            return
        except OSError:
            time.sleep(0.5)
    raise OSError(f"could not remove {path}")


def parse_config(text: str) -> tuple[dict, dict]:
    env, open_args = {}, {}
    for token in text.split():
        key, _, value = token.partition("=")
        if key.startswith("open:"):
            lowered = value.lower()
            if lowered in ("true", "false"):
                open_args[key[5:]] = lowered == "true"
            else:
                open_args[key[5:]] = int(value)
        else:
            env[key] = value
    return env, open_args


def start_worker(env_extra: dict, log_path: Path) -> tuple[subprocess.Popen, int]:
    port = free_port()
    env = {**os.environ, **env_extra}
    flags = 0x00004000 | 0x08000000 if sys.platform == "win32" else 0
    log = open(log_path, "w", encoding="utf-8")
    process = subprocess.Popen(
        [sys.executable, "-m", "ida_pro_mcp.idalib_server", "--host", "127.0.0.1", "--port", str(port)],
        cwd=REPO,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=subprocess.STDOUT,
        creationflags=flags,
    )
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"worker exited with {process.returncode}; see {log_path}")
        try:
            rpc(port, "ping", timeout=2)
            return process, port
        except OSError:
            time.sleep(0.3)
    process.kill()
    raise TimeoutError("worker did not answer within 120s")


def stop_worker(process: subprocess.Popen, port: int, discovery) -> None:
    if process.poll() is None:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True)
        else:
            process.kill()
        process.wait(timeout=30)
    discovery.unregister_instance(port)


def workload(port: int, functions: int) -> dict:
    errors = 0
    funcs: list[dict] = []
    offset: int | None = 0
    while offset is not None:
        page = call(port, "list_funcs", {"queries": {"offset": offset, "count": 300}})[0]
        funcs.extend(page["data"])
        offset = page.get("next_offset")
    step = max(1, len(funcs) // functions)
    picked = [f["addr"] for f in funcs[::step][:functions]]
    chars = 0
    for addr in picked:
        for name, arguments in (
            ("decompile", {"addr": addr}),
            ("disasm", {"addr": addr, "max_instructions": 200}),
            ("xrefs_to", {"addrs": addr}),
            ("callees", {"addrs": addr}),
        ):
            try:
                chars += len(json.dumps(call(port, name, arguments)))
            except Exception:
                errors += 1
    try:
        call(port, "find_regex", {"pattern": "error|fail|invalid", "limit": 50})
    except Exception:
        errors += 1
    return {"functions": len(funcs), "picked": picked, "chars": chars, "errors": errors}


def redo(port: int, picked: list[str]) -> float:
    t0 = time.perf_counter()
    for addr in picked[:10]:
        call(port, "decompile", {"addr": addr})
        call(port, "xrefs_to", {"addrs": addr})
    return time.perf_counter() - t0


def prepare_existing(binary: Path, cache_dir: Path, discovery) -> Path:
    """Analyse the binary once with stock settings and keep the packed database."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = cache_dir / binary.name
    idb = target.with_name(target.name + ".i64")
    if idb.exists():
        return idb
    shutil.copy2(binary, target)
    process, port = start_worker({"IDA_MCP_LEAN": "0"}, cache_dir / "prepare.log")
    try:
        call(port, "idb_open", {"input_path": str(target), "idle_ttl_sec": 3600}, timeout=3600)
        call(port, "idb_save", {})
    finally:
        stop_worker(process, port, discovery)
    for ext in (".id0", ".id1", ".id2", ".nam", ".til"):
        remove(target.with_name(target.name + ext))
    if not idb.exists():
        raise RuntimeError(f"no database was written for {binary}")
    return idb


def run_config(name: str, text: str, args, source: Path, discovery) -> dict:
    env, open_args = parse_config(text)
    run_dir = Path(tempfile.mkdtemp(prefix=f"idabench-{name}-"))
    try:
        if args.db == "existing":
            shutil.copy2(source, run_dir / source.name)
            shutil.copy2(source.with_name(source.name + ".i64"), run_dir / (source.name + ".i64"))
        else:
            shutil.copy2(source, run_dir / source.name)
        target = run_dir / source.name
        t0 = time.perf_counter()
        process, port = start_worker(env, run_dir / "worker.log")
        spawn_s = time.perf_counter() - t0
        phases = {}
        try:
            phases["started"] = sample(process.pid)
            t0 = time.perf_counter()
            call(port, "idb_open", {"input_path": str(target), "idle_ttl_sec": 3600, **open_args}, timeout=3600)
            open_s = time.perf_counter() - t0
            phases["opened"] = sample(process.pid)
            t0 = time.perf_counter()
            stats = workload(port, args.functions)
            work_s = time.perf_counter() - t0
            warm_s = redo(port, stats["picked"])
            phases["worked"] = sample(process.pid)
            time.sleep(args.idle)
            phases["idle"] = sample(process.pid)
            after_idle_s = redo(port, stats["picked"])
            phases["again"] = sample(process.pid)
        finally:
            stop_worker(process, port, discovery)
        stats["picked"] = len(stats["picked"])
        return {
            "name": name,
            "config": text,
            "spawn_s": spawn_s,
            "open_s": open_s,
            "work_s": work_s,
            "warm_s": warm_s,
            "after_idle_s": after_idle_s,
            "phases": phases,
            **stats,
        }
    finally:
        remove(run_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--db", choices=("new", "existing"), default="existing")
    parser.add_argument("--config", action="append", default=[], metavar='NAME="TOKENS"')
    parser.add_argument("--only", action="append", default=[], help="run only these default configs")
    parser.add_argument("--functions", type=int, default=40)
    parser.add_argument("--idle", type=float, default=45.0, help="seconds to wait idle before the last sample")
    parser.add_argument("--cache", type=Path, default=REPO / "build" / "bench-cache")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()

    configs = dict(DEFAULT_CONFIGS)
    if args.only:
        configs = {k: v for k, v in configs.items() if k in args.only}
    for item in args.config:
        name, _, text = item.partition("=")
        configs[name] = text.strip().strip('"')

    discovery = _load_discovery()
    binary = args.binary.resolve()
    source = binary
    if args.db == "existing":
        source = prepare_existing(binary, args.cache / binary.stem, discovery).with_suffix("")

    results = []
    for name, text in configs.items():
        result = run_config(name, text, args, source, discovery)
        results.append(result)
        print(f"\n[{name}] {text or '(no overrides)'}")
        print(f"  spawn {result['spawn_s']:.1f}s  open {result['open_s']:.1f}s  work {result['work_s']:.1f}s  "
              f"functions {result['functions']}  picked {result['picked']}  errors {result['errors']}")
        print(f"  10 functions again: warm {result['warm_s'] * 1000:.0f} ms, "
              f"after idle {result['after_idle_s'] * 1000:.0f} ms")
        for phase, values in result["phases"].items():
            if values:
                print(f"  {phase:8} private {values['private']:7.0f} MB   ws {values['ws']:7.0f} MB   "
                      f"peak private {values['peak']:7.0f} MB")
        sys.stdout.flush()

    if args.json:
        args.json.write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
