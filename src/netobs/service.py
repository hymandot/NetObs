import asyncio
import json
import logging
import os
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import monotonic
from typing import Any

from .analysis import assess
from .models import Measurement, Target, TargetInput, TargetUpdate, utc_now
from .probes import Probes
from .settings import DEFAULT_TARGETS, Settings
from .storage import ConflictError, NotFoundError, Store

LOGGER = logging.getLogger("netobs")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "time": utc_now().isoformat(),
            "level": record.levelname.lower(),
            "event": record.getMessage(),
        }
        for key in ("target_id", "measurement_id", "outcome", "error_type"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        return json.dumps(payload)


def configure_logging(verbose: bool) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    LOGGER.handlers[:] = [handler]
    LOGGER.setLevel(logging.DEBUG if verbose else logging.INFO)
    LOGGER.propagate = False


class Observatory:
    def __init__(
        self,
        settings: Settings,
        store: Store | None = None,
        probe_factory: Callable[[Settings], Probes] = Probes,
    ) -> None:
        self.settings = settings
        self.store = store or Store(settings.database)
        self.probe_factory = probe_factory

    def initialize(self) -> None:
        self.store.initialize(DEFAULT_TARGETS[: self.settings.max_targets])

    def add(self, target: TargetInput) -> Target:
        endpoint, external = self.settings.authorize(target)
        return self.store.add(
            target.model_copy(update={"url": endpoint.url}),
            external,
            self.settings.max_targets,
        )

    def update(self, target_id: int, change: TargetUpdate) -> Target:
        previous = self.store.target(target_id)
        if change.enabled:
            self.settings.authorize(TargetInput(url=previous.url, **change.model_dump()))
        return self.store.update(target_id, change)

    async def measure(
        self, probes: Probes, target: TargetInput, target_id: int | None, *, persist: bool = True
    ) -> Measurement:
        started_at = utc_now()
        endpoint, external = self.settings.authorize(target)
        if external:
            await asyncio.to_thread(
                self.store.claim_external, endpoint.url, started_at, target.interval
            )
        results = await probes.measure(target)
        history = []
        if target_id is not None:
            history = await asyncio.to_thread(
                self.store.measurements,
                target_id=target_id,
                limit=self.settings.baseline_size,
                since=started_at - timedelta(days=self.settings.retention_days),
            )
        measurement = await asyncio.to_thread(assess, results, history, started_at, target.interval)
        if target_id is not None and persist:
            measurement = await asyncio.to_thread(self.store.save, target_id, measurement)
        else:
            measurement.target_id = target_id
        LOGGER.info(
            "measurement_completed",
            extra={
                "target_id": target_id,
                "measurement_id": measurement.id,
                "outcome": measurement.outcome,
            },
        )
        return measurement

    async def monitor(self, ready: asyncio.Event | None = None, once: bool = False) -> None:
        with self.store.probe_lease():
            probes = self.probe_factory(self.settings)
            if ready is not None:
                ready.set()
            async with asyncio.TaskGroup() as group:
                pending: dict[int, asyncio.Task[None]] = {}
                completed_at: dict[int, float] = {}
                last_prune = -86400.0
                while True:
                    if monotonic() - last_prune >= 3600:
                        await asyncio.to_thread(self.store.prune, self.settings.retention_days)
                        last_prune = monotonic()
                    for target_id, task in list(pending.items()):
                        if task.done():
                            completed_at[target_id] = monotonic()
                            del pending[target_id]
                    targets = await asyncio.to_thread(self.store.targets)
                    active_ids = {target.id for target in targets if target.enabled}
                    completed_at = {
                        key: time for key, time in completed_at.items() if key in active_ids
                    }
                    for target in sorted(targets, key=lambda item: completed_at.get(item.id, 0)):
                        if len(pending) >= self.settings.concurrency:
                            break
                        if (
                            not target.enabled
                            or target.id in pending
                            or (once and target.id in completed_at)
                            or monotonic()
                            < completed_at.get(target.id, -float("inf")) + target.interval
                        ):
                            continue
                        if once:
                            completed_at[target.id] = monotonic()
                        pending[target.id] = group.create_task(self.scheduled(probes, target))
                    if once:
                        if pending:
                            await asyncio.gather(*pending.values())
                            pending.clear()
                        if active_ids <= completed_at.keys():
                            return
                        continue
                    await asyncio.sleep(0.25)

    async def scheduled(self, probes: Probes, target: Target) -> None:
        try:
            await self.measure(probes, target, target.id)
        except (ValueError, ConflictError, NotFoundError) as error:
            LOGGER.warning(
                "measurement_skipped",
                extra={
                    "target_id": target.id,
                    "error_type": type(error).__name__,
                },
            )
        except OSError as error:
            LOGGER.error(
                "measurement_error",
                extra={
                    "target_id": target.id,
                    "error_type": type(error).__name__,
                },
            )


def output_file(path: Path, content: str) -> None:
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content)
            stream.close()
            os.link(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
