"""Background work: a few steps repeated every minute, by one process at a time."""

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable, Sequence
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

logger = logging.getLogger(__name__)

# Any number, as long as every console on this database uses the same.
LOCK = 7_301_992
Step = Callable[[], Awaitable[None]]


class Worker:
    def __init__(self, engine: AsyncEngine, steps: Sequence[Step], interval_s: float = 60) -> None:
        self._engine = engine
        self._steps = steps
        self._interval_s = interval_s
        self._task: asyncio.Task[None] | None = None
        self._wake = asyncio.Event()

    def start(self) -> None:
        self._task = asyncio.create_task(self._run(), name="worker")

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task

    def wake(self) -> None:
        """Do the next round now, for example after someone asked for a scan."""
        self._wake.set()

    async def round(self) -> bool:
        """Every step once. False when another console is already at it."""
        async with self._engine.connect() as conn:
            # Held by the connection, so it's released even when this process dies.
            if not await conn.scalar(text("select pg_try_advisory_lock(:lock)"), {"lock": LOCK}):
                return False
            await conn.commit()
            try:
                for step in self._steps:
                    try:
                        await step()
                    except Exception:
                        logger.exception("worker.step.failed", extra={"step": step.__qualname__})
            finally:
                await conn.execute(text("select pg_advisory_unlock(:lock)"), {"lock": LOCK})
                await conn.commit()
        return True

    async def _run(self) -> None:
        while True:
            self._wake.clear()
            try:
                await self.round()
            except Exception:
                logger.exception("worker.round.failed")
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), self._interval_s)


def _worker(request: Request) -> Worker:
    found: Worker = request.app.state.worker
    return found


WorkerDep = Annotated[Worker, Depends(_worker)]
