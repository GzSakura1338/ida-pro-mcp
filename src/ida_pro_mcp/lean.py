"""Low-memory defaults for headless idalib workers.

All of it is on unless IDA_MCP_LEAN is 0/false/no/off. Kept free of IDA
imports so the supervisor and the tests can use it.
"""

from __future__ import annotations

import ctypes
import gc
import os
import sys

DEFAULT_IDLE_TTL_SEC = 600
DEFAULT_IDLE_TRIM_SEC = 30.0
DEFAULT_SCHEMA_WORKER_TTL_SEC = 60.0


def _flag(name: str, default: bool) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    return value not in ("0", "false", "no", "off")


def _number(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def enabled() -> bool:
    return _flag("IDA_MCP_LEAN", True)


def ida_args() -> str | None:
    """Extra IDA command-line switches for open_database, from IDA_MCP_IDA_ARGS.

    None by default: measured on real databases, ida.cfg's memory directives
    (UNDO_*, XREF_CACHE_COUNT, DATABASE_MEMORY) each cost 8-16 MB more, not less.
    """
    custom = os.environ.get("IDA_MCP_IDA_ARGS", "").strip()
    return custom or None


def warmup_default() -> bool:
    """Whether idb_open builds the strings cache and Hex-Rays up front.

    Both are built on first use anyway, so lean mode skips them.
    """
    return not enabled()


def idle_ttl_sec() -> int:
    return int(_number("IDA_MCP_IDLE_TTL", DEFAULT_IDLE_TTL_SEC))


def idle_trim_sec() -> float:
    return _number("IDA_MCP_IDLE_TRIM", DEFAULT_IDLE_TRIM_SEC if enabled() else 0.0)


def schema_worker_ttl_sec() -> float:
    return _number("IDA_MCP_SCHEMA_TTL", DEFAULT_SCHEMA_WORKER_TTL_SEC)


def trim_working_set() -> bool:
    return _flag("IDA_MCP_TRIM_WORKING_SET", enabled())


def release_process_memory(*, working_set: bool) -> None:
    """Hand freed memory back to the OS: Python garbage, the C heap, the working set."""
    gc.collect()
    if sys.platform == "win32":
        if working_set:
            kernel32 = ctypes.WinDLL("kernel32")
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            kernel32.SetProcessWorkingSetSizeEx.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.c_uint32,
            ]
            kernel32.SetProcessWorkingSetSizeEx(
                kernel32.GetCurrentProcess(), ctypes.c_size_t(-1), ctypes.c_size_t(-1), 0
            )
    elif sys.platform.startswith("linux"):
        try:
            ctypes.CDLL("libc.so.6").malloc_trim(0)
        except (OSError, AttributeError):
            pass
