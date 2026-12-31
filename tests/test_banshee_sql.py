"""SQL integration tests use the same worker boundary and MCP dispatch as production."""
from concurrent.futures import ThreadPoolExecutor
import json
import logging
from unittest.mock import Mock

import pytest
from test_banshee import manifest
from test_banshee_mcp import auth, mcp, token, request, call, setup, signed_in

from VaultSentinelPlatform.manifest import analytics, sql_worker, ManifestCache


@pytest.fixture
def cache(monkeypatch):
    cache = ManifestCache()
    cache._blob_store = Mock()
    cache._blob_store.get_manifest_index.return_value = {"version": "fixture", "sqlite_path": "test"}
    cache._blob_store.load_manifest_bytes.return_value = manifest()
    monkeypatch.setattr(ManifestCache, "_instance", cache)
    yield cache
    cache.close()


def test_schema_and_relations(cache):
    structure = cache.query_catalog(analytics.SchemaQuery("structure"))
    assert len(structure["relations"]) == 20
    assert "weapon_hash" in structure["relations"]["banshee_roll"]["columns"]
    for name in structure["relations"]:
        result = analytics.query(cache, f"SELECT * FROM {name}", 1)
        assert result["columns"]
        assert result["manifestVersion"] == "fixture"
    for example in sql_worker.EXAMPLES:
        assert analytics.query(cache, example)["schemaVersion"] == "1.1.0"
    with pytest.raises(analytics.QueryError):
        cache.query_catalog(analytics.SchemaQuery("structure", "unknown"))


def test_snapshot_reuse_refresh_and_ranking(cache):
    sql = """WITH counts AS (SELECT weapon_hash, COUNT(*) AS n FROM banshee_roll GROUP BY weapon_hash)
             SELECT weapon_hash, dense_rank() OVER (ORDER BY n DESC) FROM counts"""
    result = analytics.query(cache, sql)
    assert result["snapshotBuilt"] and result["rows"] == [[4294967295, 1]]
    assert not analytics.query(cache, sql)["snapshotBuilt"]
    cache._blob_store.get_manifest_index.return_value = {"version": "new", "sqlite_path": "new"}
    cache._blob_store.load_manifest_bytes.return_value = manifest("New weapon")
    cache._checked_at = float("-inf")
    changed = analytics.query(cache, "SELECT weapon_name FROM banshee_weapon")
    assert changed["snapshotBuilt"] and changed["manifestVersion"] == "new"
    assert changed["rows"] == [["New weapon"]]


@pytest.mark.parametrize("sql", [
    "DELETE FROM banshee_weapon", "WITH w AS (SELECT 1) DELETE FROM banshee_weapon",
    "PRAGMA user_version", "ATTACH ':memory:' AS extra", "CREATE TEMP TABLE x(y)",
    "SELECT * FROM sqlite_master", "SELECT count(*) FROM sqlite_schema",
    "SELECT * FROM pragma_table_info('banshee_weapon')", "SELECT * FROM bw_redacted",
    "SELECT json FROM DestinyInventoryItemDefinition", "SELECT 1; SELECT 2",
    "SELECT random()", "SELECT x'00'", "SELECT 1e999", "SELECT ?", "SELECT ?2000",
    "SELECT " + "2"*8192, "SELECT 1" + chr(0),
])
def test_invalid_or_unavailable(cache, sql):
    with pytest.raises(analytics.QueryError):
        analytics.query(cache, sql)


def test_bounds(cache):
    assert analytics.query(cache, "SELECT * FROM banshee_roll", 1)["truncationReason"] == "rows"
    assert not analytics.query(cache, "SELECT 1", 1)["truncated"]
    data = analytics.query(cache, "SELECT replace('xxxxxxxxxx','x','" + 'z'*3500 + "') FROM banshee_roll")
    assert data["truncationReason"] == "bytes" and len(json.dumps(data)) <= 65536
    with pytest.raises(analytics.QueryError) as error:
        analytics.query(cache, "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n) SELECT sum(x) FROM n")
    assert error.value.code == "budget"
    assert analytics.query(cache, "SELECT count(*) FROM banshee_weapon")["rows"] == [[1]]


def test_reader_does_not_hold_catalog_lock(cache, monkeypatch):
    from threading import Event
    entered, release = Event(), Event()
    original = analytics.subprocess.run
    def wait(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return original(*args, **kwargs)
    monkeypatch.setattr(analytics.subprocess, "run", wait)
    with ThreadPoolExecutor(2) as pool:
        future = pool.submit(analytics.query, cache, "SELECT 1")
        assert entered.wait(3)
        try:
            assert cache.query_catalog(mcp.CatalogQuery.parse({"name":"Test"}))["rows"]
            with pytest.raises(analytics.QueryError) as error:
                analytics.query(cache, "SELECT 2")
            assert error.value.code == "busy"
        finally:
            release.set()
        assert future.result()["rows"] == [[1]]


def test_scope_and_telemetry(cache, signed_in, caplog):
    caplog.set_level(logging.INFO)
    granted = token(scp="query.read")
    listed = json.loads(request(bearer=granted).get_body())["result"]["tools"]
    descriptions = {t["name"]: t["description"] for t in listed}
    assert "Prefer dedicated tools" in descriptions["queryBanshee"]
    assert "search followed by sockets" in descriptions["queryBanshee"]
    assert "Skip schema discovery" in descriptions["getBansheeSchema"]
    names = descriptions.keys()
    assert len(names) == 8 and {"getBansheeSchema", "queryBanshee"} <= names
    for bearer in (signed_in, token(scp="weapons.read")):
        assert call(bearer, "queryBanshee", sql="SELECT 1")["isError"]
        assert call(bearer, "getBansheeSchema")["isError"]
    assert call(granted, "getBansheeSchema", level="overview")["structuredContent"]["relations"]
    evaluation = {"assessment": "12345678-1234-1234-1234-123456789012", "task": "ranking", "attempt": 2,
                  "effort": "medium", "final": True}
    result = call(granted, "queryBanshee", sql="SELECT 'private-literal' FROM banshee_weapon", evaluation=evaluation)
    assert result["structuredContent"]["rows"] == [["private-literal"]]
    assert call(granted, "queryBanshee", sql="SELECT * FROM sqlite_master")["isError"]
    assert call(granted, "searchBansheeWeapons", name="Test", evaluation=evaluation)["structuredContent"]["rows"]
    events = [json.loads(r.message.split(" ",1)[1]) for r in caplog.records if r.message.startswith("BansheeCall ")]
    assert "private-literal" not in caplog.text and "sqlite_master" not in caplog.text
    assert events[-3]["rows"] == 1 and events[-3]["attempt"] == 2 and events[-3]["responseBytes"] > 0
    assert events[-2]["outcome"] == "denied"
    assert events[-1]["final"] and events[-1]["tool"] == "searchBansheeWeapons"
