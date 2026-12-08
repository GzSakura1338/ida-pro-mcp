"""Low-memory defaults (no IDA required)."""

import pytest

from ida_pro_mcp import lean


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (
        "IDA_MCP_LEAN",
        "IDA_MCP_IDA_ARGS",
        "IDA_MCP_IDLE_TTL",
        "IDA_MCP_IDLE_TRIM",
        "IDA_MCP_SCHEMA_TTL",
        "IDA_MCP_TRIM_WORKING_SET",
    ):
        monkeypatch.delenv(name, raising=False)


def test_lean_is_the_default():
    assert lean.enabled()
    assert lean.ida_args() is None
    assert lean.warmup_default() is False
    assert lean.idle_trim_sec() == lean.DEFAULT_IDLE_TRIM_SEC
    assert lean.trim_working_set()


@pytest.mark.parametrize("value", ["0", "false", "NO", "off"])
def test_lean_can_be_turned_off(monkeypatch, value):
    monkeypatch.setenv("IDA_MCP_LEAN", value)
    assert not lean.enabled()
    assert lean.warmup_default() is True
    assert lean.idle_trim_sec() == 0
    assert not lean.trim_working_set()


def test_blank_lean_value_keeps_the_default(monkeypatch):
    monkeypatch.setenv("IDA_MCP_LEAN", "  ")
    assert lean.enabled()


def test_ida_args_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("IDA_MCP_IDA_ARGS", " -dXREF_CACHE_COUNT=1 ")
    assert lean.ida_args() == "-dXREF_CACHE_COUNT=1"
    monkeypatch.setenv("IDA_MCP_IDA_ARGS", "  ")
    assert lean.ida_args() is None


def test_numbers_fall_back_on_bad_values(monkeypatch):
    monkeypatch.setenv("IDA_MCP_IDLE_TTL", "soon")
    monkeypatch.setenv("IDA_MCP_IDLE_TRIM", "")
    assert lean.idle_ttl_sec() == lean.DEFAULT_IDLE_TTL_SEC
    assert lean.idle_trim_sec() == lean.DEFAULT_IDLE_TRIM_SEC
    monkeypatch.setenv("IDA_MCP_IDLE_TTL", "120")
    monkeypatch.setenv("IDA_MCP_SCHEMA_TTL", "5")
    assert lean.idle_ttl_sec() == 120
    assert lean.schema_worker_ttl_sec() == 5


def test_release_process_memory_runs_in_this_process():
    lean.release_process_memory(working_set=True)
    lean.release_process_memory(working_set=False)
