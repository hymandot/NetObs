import fcntl
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .models import Measurement, Target, TargetInput, TargetUpdate, utc_now

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY,
    label TEXT NOT NULL,
    url TEXT NOT NULL,
    interval INTEGER NOT NULL,
    enabled INTEGER NOT NULL,
    external INTEGER NOT NULL,
    archived INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS active_target_url ON targets(url) WHERE archived = 0;
CREATE TABLE IF NOT EXISTS measurements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES targets(id),
    measured_at INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS measurement_time ON measurements(measured_at);
CREATE INDEX IF NOT EXISTS target_measurement ON measurements(target_id, id DESC);
CREATE INDEX IF NOT EXISTS target_measurement_time ON measurements(target_id, measured_at);
CREATE TABLE IF NOT EXISTS settings_state (
    key TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS external_starts (
    url TEXT PRIMARY KEY,
    started_at INTEGER NOT NULL
);
PRAGMA user_version = 1;
"""


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    pass


def epoch_ms(time: datetime) -> int:
    return int(time.timestamp() * 1000)


def from_ms(time: int) -> str:
    return datetime.fromtimestamp(time / 1000, UTC).isoformat()


class Store:
    def __init__(self, path: Path) -> None:
        self.path = path.resolve()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                connection.execute("PRAGMA foreign_keys = ON")
                yield connection
        finally:
            connection.close()

    def initialize(self, defaults: tuple[TargetInput, ...]) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(self.path, os.O_CREAT | os.O_RDONLY, 0o600)
        os.close(descriptor)
        os.chmod(self.path, 0o600)
        with self.connection() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] not in (0, 1):
                raise RuntimeError("unsupported database schema version")
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript(SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            if db.execute("INSERT OR IGNORE INTO settings_state VALUES ('initialized')").rowcount:
                db.executemany(
                    "INSERT INTO targets(label,url,interval,enabled,external) VALUES(?,?,?,?,0)",
                    [(item.label, item.url, item.interval, item.enabled) for item in defaults],
                )

    @contextmanager
    def probe_lease(self) -> Iterator[None]:
        lock = self.path.with_name(self.path.name + ".probe.lock")
        descriptor = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ConflictError("a probe worker already owns this database") from error
            yield
        finally:
            os.close(descriptor)

    def targets(self, include_archived: bool = False) -> list[Target]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM targets WHERE archived <= ? ORDER BY id", (include_archived,)
            )
            return [Target.model_validate(dict(row)) for row in rows]

    def target(self, target_id: int) -> Target:
        with self.connection() as db:
            row = db.execute("SELECT * FROM targets WHERE id = ?", (target_id,)).fetchone()
            if row is None:
                raise NotFoundError("target not found")
            return Target.model_validate(dict(row))

    def add(self, target: TargetInput, external: bool, limit: int) -> Target:
        try:
            with self.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                count = db.execute("SELECT count(*) FROM targets WHERE archived = 0").fetchone()[0]
                if count >= limit:
                    raise ConflictError("active target limit reached")
                row = db.execute(
                    """INSERT INTO targets(label,url,interval,enabled,external)
                       VALUES(?,?,?,?,?) RETURNING *""",
                    (target.label, target.url, target.interval, target.enabled, external),
                ).fetchone()
                return Target.model_validate(dict(row))
        except sqlite3.IntegrityError as error:
            raise ConflictError("an active target already uses this URL") from error

    def update(self, target_id: int, target: TargetUpdate) -> Target:
        with self.connection() as db:
            row = db.execute(
                """UPDATE targets SET label=?, interval=?, enabled=?
                   WHERE id=? AND archived=0 RETURNING *""",
                (target.label, target.interval, target.enabled, target_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("active target not found")
            return Target.model_validate(dict(row))

    def archive(self, target_id: int) -> None:
        with self.connection() as db:
            if not db.execute(
                "UPDATE targets SET archived=1, enabled=0 WHERE id=? AND archived=0",
                (target_id,),
            ).rowcount:
                raise NotFoundError("active target not found")

    def save(self, target_id: int, result: Measurement) -> Measurement:
        attached = result.model_copy(update={"target_id": target_id})
        with self.connection() as db:
            cursor = db.execute(
                """INSERT INTO measurements(target_id,measured_at,outcome,payload)
                   SELECT id, ?, ?, ? FROM targets WHERE id=? AND archived=0""",
                (
                    epoch_ms(result.started_at),
                    result.outcome,
                    attached.model_dump_json(),
                    target_id,
                ),
            )
            if not cursor.rowcount:
                raise NotFoundError("active target not found")
            return attached.model_copy(update={"id": cursor.lastrowid})

    def measurements(
        self,
        *,
        target_id: int | None = None,
        since: datetime | None = None,
        limit: int = 100,
        before: int | None = None,
    ) -> list[Measurement]:
        with self.connection() as db:
            rows = db.execute(
                """SELECT id,payload FROM measurements WHERE id < ?
                   AND target_id=coalesce(?,target_id) AND measured_at>=?
                   ORDER BY id DESC LIMIT ?""",
                (
                    before if before is not None else 2**63 - 1,
                    target_id,
                    epoch_ms(since) if since else 0,
                    limit,
                ),
            )
            return [
                Measurement.model_validate_json(row["payload"]).model_copy(update={"id": row["id"]})
                for row in rows
            ]

    def claim_external(self, url: str, started_at: datetime, interval: int) -> None:
        started = epoch_ms(started_at)
        with self.connection() as db:
            claim = db.execute(
                """INSERT INTO external_starts(url,started_at) VALUES(?,?)
                   ON CONFLICT(url) DO UPDATE SET started_at=excluded.started_at
                   WHERE external_starts.started_at<=?""",
                (url, started, started - interval * 1000),
            )
            if not claim.rowcount:
                raise ConflictError("external target is still within its minimum sampling interval")

    def prune(self, retention_days: int) -> int:
        cutoff = utc_now() - timedelta(days=retention_days)
        with self.connection() as db:
            db.execute("DELETE FROM external_starts WHERE started_at < ?", (epoch_ms(cutoff),))
            return db.execute(
                "DELETE FROM measurements WHERE measured_at < ?", (epoch_ms(cutoff),)
            ).rowcount

    def summary(self, since: datetime, target_id: int | None) -> dict[str, Any]:
        interval = max(30_000, (epoch_ms(utc_now()) - epoch_ms(since)) // 95)
        cutoff = epoch_ms(since)
        with self.connection() as db:
            db.execute("BEGIN")
            outcomes = db.execute(
                """SELECT outcome, count(*) AS count FROM measurements
                   WHERE measured_at>=? AND target_id=coalesce(?,target_id) GROUP BY outcome""",
                (cutoff, target_id),
            ).fetchall()
            totals = {row["outcome"]: row["count"] for row in outcomes}
            protocol_stats = db.execute(
                """SELECT probe.key AS protocol, json_extract(probe.value, '$.status') AS status,
                          count(*) AS count, avg(json_extract(probe.value, '$.latency_ms')) AS average_ms
                   FROM measurements m, json_each(m.payload, '$.probes') probe
                   WHERE m.measured_at>=? AND m.target_id=coalesce(?,m.target_id)
                   GROUP BY protocol,status ORDER BY protocol,status""",
                (cutoff, target_id),
            ).fetchall()
            series = db.execute(
                """SELECT m.measured_at/?*? AS bucket, probe.key AS protocol,
                          avg(json_extract(probe.value, '$.latency_ms')) AS average_ms
                   FROM measurements m, json_each(m.payload, '$.probes') probe
                   WHERE m.measured_at>=? AND m.target_id=coalesce(?,m.target_id)
                     AND json_extract(probe.value, '$.status')='ok'
                   GROUP BY bucket,protocol ORDER BY bucket,protocol""",
                (interval, interval, cutoff, target_id),
            ).fetchall()
            episodes = db.execute(
                """WITH readings AS (
                       SELECT m.*, CASE WHEN outcome='healthy' THEN 0 ELSE 1 END AS impaired
                       FROM measurements m
                       WHERE measured_at>=? AND target_id=coalesce(?,target_id)
                   ), grouped AS (
                       SELECT *, sum(1-impaired) OVER(window_spec) AS episode,
                              lead(measured_at) OVER(window_spec) AS next_at,
                              lead(impaired) OVER(window_spec) AS next_impaired
                       FROM readings WINDOW window_spec AS (PARTITION BY target_id ORDER BY measured_at,id)
                   )
                   SELECT target_id, t.label, min(measured_at) AS started_at,
                          max(measured_at) AS last_at, count(*) AS samples,
                          max(outcome='disrupted') AS disrupted,
                          max(CASE WHEN next_impaired=0 THEN next_at END) AS recovered_at
                   FROM grouped JOIN targets t ON t.id=grouped.target_id WHERE impaired=1
                   GROUP BY target_id,episode ORDER BY last_at DESC LIMIT 50""",
                (cutoff, target_id),
            ).fetchall()
        return {
            "since": since.isoformat(),
            "snapshot_at": utc_now().isoformat(),
            "outcomes": totals,
            "protocols": [dict(row) for row in protocol_stats],
            "series": [
                {
                    "time": from_ms(max(cutoff, row["bucket"])),
                    "protocol": row["protocol"],
                    "average_ms": row["average_ms"],
                }
                for row in series
            ],
            "episodes": [
                {
                    **dict(row),
                    "started_at": from_ms(row["started_at"]),
                    "last_at": from_ms(row["last_at"]),
                    "recovered_at": from_ms(row["recovered_at"])
                    if row["recovered_at"] is not None
                    else None,
                }
                for row in episodes
            ],
        }
