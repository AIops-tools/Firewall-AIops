"""Execution outcomes survive governance and SDK conversion without guessing list contents."""

import asyncio
import importlib
import inspect
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

ROOT = Path(__file__).resolve().parents[1]
PKG = os.environ.get("AIOPS_TEST_PACKAGE") or next(
    p.name for p in ROOT.iterdir() if (p / "governance/audit.py").is_file()
)
HOME_ENV = f"{PKG.upper()}{'' if PKG.endswith('_aiops') else '_AIOPS'}_HOME"
shared = importlib.import_module(f"{PKG}.mcp_server._shared")
importlib.import_module(f"{PKG}.mcp_server.server")
audit = importlib.import_module(f"{PKG}.governance.audit")
budget = importlib.import_module(f"{PKG}.governance.budget")
governed_tool = importlib.import_module(f"{PKG}.governance").governed_tool
SPECIAL = PKG.startswith("symantec_") or PKG in ("apache_aiops", "bind9_aiops", "harbor_aiops")
SHAPES = ["dict"] if SPECIAL else ["dict", "list", "str"]


def error_wrapper(shape):
    if inspect.signature(shared.tool_errors).parameters:
        return shared.tool_errors(shape)
    return shared.tool_errors()


def raise_unknown():
    for name in ("ApacheWriteUncertainError", "BindWriteUncertainError"):
        if hasattr(shared, name):
            raise getattr(shared, name)("synthetic response loss")
    if hasattr(shared, "_UNDETERMINED_ERRORS"):
        cls = shared._UNDETERMINED_ERRORS[0]
        try:
            exc = cls("synthetic lost response")
        except TypeError:
            exc = cls(None, "https://example.invalid", "synthetic lost response")
        raise exc
    pytest.skip("read-only wrapper has no uncertain exception classification")


@pytest.fixture
def outcome_home(tmp_path, monkeypatch):
    monkeypatch.setenv(HOME_ENV, str(tmp_path))
    audit.reset_engine()
    budget.reset_budget()
    yield tmp_path
    for name in list(shared.mcp._tool_manager._tools):
        if name.startswith("outcome_probe_"):
            shared.mcp._tool_manager._tools.pop(name)
    audit.reset_engine()
    budget.reset_budget()


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize(
    "mode", ["error", "unknown", "unknown-result", "success", "business-error", "null-error"]
)
def test_raw_contract_protocol_and_audit(outcome_home, shape, mode):
    calls = []

    @shared.mcp.tool(name=f"outcome_probe_{shape}_{mode}")
    @governed_tool(risk_level="low")
    @error_wrapper(shape)
    def probe() -> Any:
        calls.append(1)
        if mode == "error":
            raise ValueError("synthetic execution refusal")
        if mode == "unknown":
            raise_unknown()
        if mode == "unknown-result":
            return {"outcomeUnknown": True}
        if mode == "business-error":
            return (
                [{"error": "item observation"}]
                if shape == "list"
                else {"items": [{"error": "item observation"}]}
            )
        if mode == "null-error":
            return {"error": None, "items": []}
        if shape == "dict":
            return {"items": []}
        return [] if shape == "list" else "Error: literal business text"

    result = asyncio.run(shared.mcp.call_tool(f"outcome_probe_{shape}_{mode}", {}))
    assert calls == [1]
    assert result.is_error is (mode in ("error", "unknown", "unknown-result"))
    with sqlite3.connect(outcome_home / "audit.db") as db:
        rows = db.execute("SELECT status, result FROM audit_log").fetchall()
    assert len(rows) == 1
    assert rows[0][0] == {"error": "error", "unknown": "unknown", "unknown-result": "unknown"}.get(
        mode, "ok"
    )
    assert "synthetic execution refusal" not in rows[0][1]
    assert "synthetic lost response" not in rows[0][1]

    # Calling the governed function directly retains its JSON-value contract.
    raw = probe()
    if mode in ("error", "unknown"):
        assert isinstance(raw, {"dict": dict, "list": list, "str": str}[shape])
        encoded = json.dumps(raw)
        assert "error" in encoded.lower()
    if mode == "unknown" and shape in ("dict", "list"):
        payload = raw[0] if shape == "list" else raw
        assert payload["outcomeUnknown"] is True


@pytest.mark.parametrize("shape", [s for s in SHAPES if s != "str"])
@pytest.mark.parametrize("mode", ["error", "unknown", "success"])
def test_stdio_client_and_one_durable_write_intent(outcome_home, shape, mode):
    if mode == "unknown" and PKG.startswith("symantec_"):
        pytest.skip("read-only wrapper has no uncertain exception classification")
    program = """
import importlib,sys,sqlite3,json,inspect
from pathlib import Path
from typing import Any
pkg, home, shape, mode = sys.argv[1:]
shared=importlib.import_module(pkg+'.mcp_server._shared')
importlib.import_module(pkg+'.mcp_server.server')
governed_tool=importlib.import_module(pkg+'.governance').governed_tool
wrapper=(shared.tool_errors(shape) if inspect.signature(shared.tool_errors).parameters
         else shared.tool_errors())
@shared.mcp.tool(name='execution_outcome_probe')
@governed_tool(risk_level='medium', undo=lambda p,r: {'tool':'synthetic_restore','params':{}})
@wrapper
def probe() -> Any:
    with sqlite3.connect(Path(home)/'audit.db') as db:
        assert db.execute('select status from audit_log').fetchall()==[('pending',)]
    path=Path(home)/'executions'
    path.write_text(path.read_text()+'1' if path.exists() else '1')
    if mode=='error': raise ValueError('synthetic refusal')
    if mode=='unknown':
        err=getattr(shared,'ApacheWriteUncertainError',None) or getattr(
            shared,'BindWriteUncertainError',None) or shared._UNDETERMINED_ERRORS[0]
        try: exc=err('synthetic response loss')
        except TypeError: exc=err(None,'https://example.invalid','synthetic response loss')
        raise exc
    return {'ok':True}
shared.mcp.run(transport='stdio')
"""

    async def invoke():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-c", program, PKG, str(outcome_home), shape, mode],
            env={**os.environ, HOME_ENV: str(outcome_home)},
        )
        with open(os.devnull, "w") as log:
            async with stdio_client(params, errlog=log) as (reader, writer):
                async with ClientSession(reader, writer) as client:
                    await client.initialize()
                    return await client.call_tool("execution_outcome_probe", {})

    result = asyncio.run(invoke())
    assert result.is_error is (mode != "success")
    assert (outcome_home / "executions").read_text() == "1"
    with sqlite3.connect(outcome_home / "audit.db") as db:
        assert db.execute("SELECT status FROM audit_log").fetchall() == [
            ({"error": "error", "unknown": "unknown", "success": "ok"}[mode],)
        ]
    if mode != "success":
        assert not (outcome_home / "undo.db").exists()


@pytest.mark.parametrize(
    ("shape", "mode"),
    [(shape, mode) for shape in SHAPES for mode in ("error", "unknown-result", "success")
     if shape == "dict" or mode != "unknown-result"],
)
def test_declared_return_schema_keeps_execution_flag(outcome_home, shape, mode):
    def typed_probe():
        if mode == "error":
            raise ValueError("synthetic typed refusal")
        if mode == "unknown-result":
            # Existing declared collection schemas can still return a canonical
            # diagnostic dict; native SDK validation/handling remains in use.
            return {"outcomeUnknown": True}
        return {"items": []} if shape == "dict" else ([] if shape == "list" else "ok")

    typed_probe.__annotations__["return"] = {"dict": dict, "list": list, "str": str}[shape]
    name = f"outcome_probe_typed_{shape}_{mode}"
    wrapped = governed_tool(risk_level="low")(error_wrapper(shape)(typed_probe))
    shared.mcp.tool(name=name)(wrapped)
    # An unknown dict is only a valid raw value for the declared dict schema;
    # collection tools keep their list/text diagnostic shapes in the error case.
    result = asyncio.run(shared.mcp.call_tool(name, {}))
    assert result.is_error is (mode != "success")
    with sqlite3.connect(outcome_home / "audit.db") as db:
        assert db.execute("SELECT status FROM audit_log").fetchall() == [(
            {"error": "error", "unknown-result": "unknown", "success": "ok"}[mode],)]
