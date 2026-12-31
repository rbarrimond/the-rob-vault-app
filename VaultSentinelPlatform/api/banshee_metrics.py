"""One bounded event per MCP tools/call. Never log query text, arguments or results."""
import json
import logging
import re
import time

from VaultSentinelPlatform.manifest.sql_worker import VERSION

_LOG = logging.getLogger(__name__)
EFFORT = ("instant", "medium", "high", "other", "unknown")
TASKS = ("lookup", "pair", "aggregate", "ranking", "comparison", "calculation", "other")
EVALUATION = {
    "type": "object", "additionalProperties": False,
    "description": "Optional evaluation only. Use a new random UUID per assessment, never a player ID.",
    "properties": {
        "assessment": {"type": "string", "pattern": "^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$"},
        "effort": {"type": "string", "enum": list(EFFORT)},
        "task": {"type": "string", "enum": list(TASKS)},
        "attempt": {"type": "integer", "minimum": 1, "maximum": 20},
        "final": {"type": "boolean"},
    },
}


def record(body, response, started, known):
    try:
        req = json.loads(body)
        if isinstance(req, dict) and req.get("method") == "tools/list" and response is not None:
            tools = json.loads(response.get_body()).get("result", {}).get("tools", [])
            _LOG.info("BansheeDiscovery version=%s tools=%d", VERSION, len(tools))
            return
        if not isinstance(req, dict) or req.get("method") != "tools/call":
            return
        params = req.get("params") or {}
        name = params.get("name")
        name = name if name in known else "unknown"
        args = params.get("arguments") or {}
        meta = args.get("evaluation", {})
        if not isinstance(meta, dict):
            meta = {}
        raw = response.get_body() if response is not None else b""
        envelope = json.loads(raw) if raw.startswith(b"{") else {}
        result = envelope.get("result") or {}
        data = result.get("structuredContent") or {}
        outcome = "ok" if result and not result.get("isError") else "error"
        if outcome == "error" and result.get("content"):
            # Only a server-defined code may enter telemetry.
            msg = result["content"][0].get("text", "")
            from VaultSentinelPlatform.manifest.analytics import ERRORS
            outcome = next((key for key, value in ERRORS.items() if msg == value), "error")
        assessment = meta.get("assessment")
        attempt = meta.get("attempt")
        detail = args.get("detail", "full") if "Sockets" in name else None
        event = dict(version=VERSION, tool=name, outcome=outcome,
                     elapsedMs=round(1000*(time.monotonic()-started), 2), responseBytes=len(raw),
                     rows=len(data["rows"]) if "rows" in data else None,
                     executionMs=data.get("executionMs"), truncated=data.get("truncated", False),
                     more=data.get("nextOffset") is not None, reason=data.get("truncationReason"),
                     snapshotBuilt=data.get("snapshotBuilt"), manifest=data.get("manifestVersion"),
                     detail=detail if detail in ("summary","analysis","full") else None,
                     sqlChars=len(args.get("sql","")) if name == "queryBanshee" else None,
                     assessment=assessment if isinstance(assessment,str) and re.fullmatch(
                         EVALUATION["properties"]["assessment"]["pattern"], assessment) else None,
                     attempt=attempt if type(attempt) is int and 1 <= attempt <= 20 else None,
                     final=meta.get("final") is True,
                     task=meta.get("task") if meta.get("task") in TASKS else "unknown",
                     effort=meta.get("effort") if meta.get("effort") in EFFORT else "unknown")
        _LOG.info("BansheeCall %s", json.dumps(event, separators=(",",":")))
    except Exception:
        _LOG.warning("Banshee metric unavailable")
