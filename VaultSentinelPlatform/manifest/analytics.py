"""Freeze only the Banshee TEMP catalog, then run SQL outside the manifest locks."""
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading

from . import sql_worker

_GATE = threading.BoundedSemaphore(1)
ERRORS = {
    "busy": "Analytical reader busy. Retry later.",
    "budget": "Query exceeded its resource budget. Narrow the query.",
    "denied": "Only approved Banshee relations and functions are available.",
    "invalid": "Use one SELECT or WITH query. Check schema, syntax and limits.",
    "size": "Result too wide. Select fewer or smaller columns.",
    "type": "Select finite numbers, text or null only.",
    "unavailable": "Analytical reader unavailable.",
}


class QueryError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(ERRORS[code])


@dataclass(frozen=True)
class SchemaQuery:
    level: str = "overview"
    relation: str | None = None

    def execute(self, db):
        if self.level not in ("overview", "structure", "semantics", "examples"):
            raise QueryError("invalid")
        if self.relation is not None and self.relation not in sql_worker.RELATIONS:
            raise QueryError("invalid")
        return {"schemaVersion": sql_worker.VERSION, **sql_worker.schema(db, self.level, self.relation)}


class Snapshot:
    """Lifetime follows the catalog generation and any running reader."""
    def __init__(self, db):
        self.directory = tempfile.TemporaryDirectory(prefix="banshee-")
        self.path = Path(self.directory.name) / "catalog.db"
        target = sqlite3.connect(self.path)
        try:
            db.backup(target, name="temp")
            names = {r[0] for r in target.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','view')")}
            if names != set(sql_worker.RELATIONS) | {"bw_redacted"}:
                raise QueryError("unavailable")
        finally:
            target.close()


def query(cache, sql, limit=50):
    if not _GATE.acquire(blocking=False):
        raise QueryError("busy")
    try:
        version, snapshot, built = cache.analytics_snapshot()
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-S", sql_worker.__file__, str(snapshot.path)],
                input=json.dumps({"sql": sql, "limit": limit}), text=True,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3, env={},
                cwd=snapshot.directory.name,
            )
        except subprocess.TimeoutExpired:
            raise QueryError("budget") from None
        if proc.returncode or not proc.stdout:
            raise QueryError("budget" if proc.returncode < 0 else "unavailable")
        data = json.loads(proc.stdout)
        if "error" in data:
            raise QueryError(data["error"])
        return {"schemaVersion": sql_worker.VERSION, "manifestVersion": version, "snapshotBuilt": built, **data}
    finally:
        _GATE.release()
