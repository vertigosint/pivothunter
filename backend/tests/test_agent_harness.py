"""T2.17.a spike tests for the LangGraph harness (ADR-0005).

- `test_langsmith_tracing_is_off`: no LANGCHAIN_*/LANGSMITH_* env var, tracing disabled, and a
  full in-memory graph run (with interrupt + Command resume) attempts no outbound connection.
- `test_interrupt_and_command_resume_in_memory`: the pause/approve/veto semantics map to
  interrupt()/Command(resume=...) without Postgres (InMemorySaver).
- `test_postgres_checkpointer_own_schema` (skipped without TIA_SPIKE_POSTGRES_DSN): the saver's
  tables land only in the configured schema and survive a reconnect — the T2.17.a spike on a
  real Postgres (run once with e.g.
  TIA_SPIKE_POSTGRES_DSN=postgresql://user:pw@127.0.0.1:5433/postgres).
"""

from __future__ import annotations

import asyncio
import os
import socket
import sys
from typing import Annotated, Any, TypedDict

import pytest

if sys.platform == "win32":  # host dev only: psycopg async needs a selector loop (Linux CI is fine)
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

langgraph = pytest.importorskip("langgraph")
from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402
from langgraph.graph import END, START, StateGraph  # noqa: E402
from langgraph.types import Command, interrupt  # noqa: E402


def _mini_graph() -> Any:
    class State(TypedDict):
        step: str
        approved: bool
        log: Annotated[list[str], lambda a, b: a + b]

    def approval_node(state: State) -> dict[str, Any]:
        answer = interrupt({"question": "approve?", "step": state["step"]})
        return {"approved": bool(answer), "step": "executed" if answer else "vetoed"}

    g = StateGraph(State)
    g.add_node("approval", approval_node)
    g.add_edge(START, "approval")
    g.add_edge("approval", END)
    return g.compile(checkpointer=InMemorySaver())


def test_langsmith_tracing_is_off() -> None:
    bad = {k: v for k, v in os.environ.items() if k.startswith(("LANGCHAIN_", "LANGSMITH_"))}
    assert not bad, f"tracing env vars set: {bad}"
    from langsmith.utils import tracing_is_enabled

    assert tracing_is_enabled() is False


async def test_interrupt_and_command_resume_with_no_outbound_connection() -> None:
    """The steering mapping (pause/approve/veto -> interrupt/Command) works, and the run
    attempts no outbound socket connection (LangSmith off, proven with a guard)."""
    app = _mini_graph()
    cfg = {"configurable": {"thread_id": "t1"}}
    real_connect = socket.socket.connect
    attempts: list[tuple[Any, ...]] = []

    def guarded(self: socket.socket, address: tuple[Any, ...]) -> None:
        host = address[0] if address else ""
        if host not in ("127.0.0.1", "localhost", "::1", "0.0.0.0", ""):
            attempts.append(address)
            raise AssertionError(f"outbound connection attempted to {address}")
        return real_connect(self, address)

    socket.socket.connect = guarded  # type: ignore[assignment]
    try:
        result = await app.ainvoke({"step": "planned", "approved": False, "log": []}, cfg)
        assert (
            "__interrupt__" in result and result["__interrupt__"][0].value["question"] == "approve?"
        )
        resumed = await app.ainvoke(Command(resume=True), cfg)
        assert resumed["approved"] is True and resumed["step"] == "executed"
        veto_cfg = {"configurable": {"thread_id": "t2"}}
        r = await app.ainvoke({"step": "planned", "approved": False, "log": []}, veto_cfg)
        assert "__interrupt__" in r
        vetoed = await app.ainvoke(Command(resume=False), veto_cfg)
        assert vetoed["step"] == "vetoed" and vetoed["approved"] is False
    finally:
        socket.socket.connect = real_connect  # type: ignore[assignment]
    assert not attempts, attempts


@pytest.mark.skipif(
    not os.environ.get("TIA_SPIKE_POSTGRES_DSN"),
    reason="spike test: set TIA_SPIKE_POSTGRES_DSN to a throwaway Postgres DSN",
)
async def test_postgres_checkpointer_uses_its_own_schema_and_survives_reconnect() -> None:
    import psycopg
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

    dsn = os.environ["TIA_SPIKE_POSTGRES_DSN"]
    schema = "tia_spike_lg"
    async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin:
        await admin.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")
        await admin.execute(f"CREATE SCHEMA {schema}")
        rows = await admin.execute(
            "SELECT 1 FROM information_schema.tables WHERE table_schema='public' "
            "AND table_name LIKE 'checkpoint%'"
        )
        assert not await rows.fetchall()
    dsn_lg = dsn + ("&" if "?" in dsn else "?") + f"options=-csearch_path%3D{schema}"

    # compile a fresh app with the postgres saver
    class State(TypedDict):
        step: str
        approved: bool
        log: Annotated[list[str], lambda a, b: a + b]

    def approval_node(state: State) -> dict[str, Any]:
        answer = interrupt({"question": "approve?"})
        return {"approved": bool(answer), "step": "executed" if answer else "vetoed"}

    g = StateGraph(State)
    g.add_node("approval", approval_node)
    g.add_edge(START, "approval")
    g.add_edge("approval", END)

    async with AsyncPostgresSaver.from_conn_string(dsn_lg) as saver:
        compiled = g.compile(checkpointer=saver)
        await saver.setup()
        cfg = {"configurable": {"thread_id": "spike-ci"}}
        r = await compiled.ainvoke({"step": "planned", "approved": False, "log": []}, cfg)
        assert "__interrupt__" in r
        done = await compiled.ainvoke(Command(resume=True), cfg)
        assert done["step"] == "executed"
    async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin:
        rows = await admin.execute(
            "SELECT table_schema FROM information_schema.tables WHERE table_name LIKE 'checkpoint%'"
        )
        schemas = {row[0] for row in await rows.fetchall()}
    assert schema in schemas and "public" not in schemas, schemas
    async with AsyncPostgresSaver.from_conn_string(dsn_lg) as saver2:
        tup = await saver2.aget_tuple({"configurable": {"thread_id": "spike-ci"}})
        assert tup is not None and tup.checkpoint["channel_values"]["step"] == "executed"
    async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin:
        await admin.execute(f"DROP SCHEMA {schema} CASCADE")
