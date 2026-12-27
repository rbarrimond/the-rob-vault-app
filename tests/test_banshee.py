"""No live services. The SQL operates on real SQLite records in memory."""
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

import azure.functions as func
import pytest

import function_app
from VaultSentinelPlatform.exceptions import DependencyUnavailableError
from VaultSentinelPlatform.manifest import ManifestCache, ManifestSQLiteQueryService
from VaultSentinelPlatform.manifest.banshee import WeaponQuery, prepare

WEAPON = 4294967295


def manifest(name="Test Cannon"):
    db = sqlite3.connect(":memory:")

    def insert(kind, key, **fields):
        signed = key - 2**32 if key >= 2**31 else key
        db.execute(f"INSERT INTO Destiny{kind}Definition VALUES (?,?)",
                   (signed, json.dumps({"hash": key, **fields})))

    for table in ("InventoryItem", "DamageType", "SandboxPerk", "SocketType",
                  "SocketCategory", "PlugSet"):
        db.execute(f"CREATE TABLE Destiny{table}Definition(id INTEGER PRIMARY KEY,json TEXT)")
    insert("DamageType", 2**31, displayProperties={"name": "Arc"})
    insert("SandboxPerk", 42, displayProperties={"name": "Effect", "description": "Details"})
    insert("SocketType", 99, plugWhitelist=[{"categoryHash": 7, "categoryIdentifier": "frames"}])
    insert("SocketCategory", 123, displayProperties={"name": "WEAPON PERKS"})
    for key, label in enumerate(["Alpha", "Beta", "Gamma", "Disabled", "Mismatch"], start=10):
        insert("InventoryItem", key, displayProperties={"name": label}, itemType=19,
               plug={"plugCategoryHash": 7, "plugCategoryIdentifier": "bad" if key==14 else "frames"},
               perks=[{"perkHash": 42}, {"perkHash": 88}])
    insert("InventoryItem", 15, redacted=True)
    for key, items in [(100, [10,11,13,14]), (101,[12]), (102,[11,15])]:
        insert("PlugSet", key, reusablePlugItems=[
            {"plugItemHash": item, "currentlyCanRoll": item!=13} for item in items])
    insert("InventoryItem", WEAPON, itemType=3, itemTypeDisplayName="Hand Cannon",
           defaultDamageTypeHash=2**31, displayProperties={"name": name}, perks=[{"perkHash": 42}],
           sockets={"socketEntries": [
               {"socketTypeHash": 99, "singleInitialItemHash": 10, "randomizedPlugSetHash": 100,
                "reusablePlugItems": [{"plugItemHash": 10}]},
               {"socketTypeHash": 99, "randomizedPlugSetHash": 101, "reusablePlugSetHash": 102},
               {"socketTypeHash": 0}],
               "intrinsicSockets": [{"socketTypeHash": 99, "plugItemHash": 11}],
               "socketCategories": [{"socketCategoryHash": 123, "socketIndexes": [0,1]}]})
    db.commit()
    payload = db.serialize()
    db.close()
    return payload


@pytest.fixture
def service():
    svc = ManifestSQLiteQueryService(manifest())
    yield svc
    svc.close()


def test_rolls_are_in_distinct_sockets(service):
    def search(**filters):
        return service.query_weapons(WeaponQuery.parse(filters))["rows"]

    result = search(perk="alpha", perk2="Gamma", name="CAN", type="Hand Cannon", damage="arc")
    assert [r["weapon_hash"] for r in result] == [WEAPON]
    assert not search(perk="Alpha", perk2="Beta")
    assert not search(perk="Disabled")
    assert not search(perk="Mismatch")
    assert not search(perk="Beta", perk2="Beta")
    assert not search(name="' OR 1=1 --")


def test_socket_sources_paging_and_effects(service):
    def read(**args):
        return service.query_weapons(WeaponQuery.parse(args, str(WEAPON)))
    details = read()
    assert len(details["weaponEffects"]) == 1
    rows = details["rows"]
    assert {r["source"] for r in rows} == {"initial","inline","random","reusable","intrinsic",None}
    assert len(read(plug="Alpha")["rows"]) == 3
    assert read(plug="Mismatch")["rows"][0]["category_check"] == "unlisted"
    assert read(slot="2")["rows"][0]["plug_hash"] is None
    assert any(r["category_check"]=="redacted" for r in rows)
    first = read(limit="2")
    assert first["nextOffset"] == 2
    assert first["rows"] + read(offset="2")["rows"] == rows
    assert details["nextOffset"] is None
    assert rows[0]["categories"][0]["name"] == "WEAPON PERKS"
    assert [e["resolved"] for e in rows[0]["effects"]] == [1,0]
    with pytest.raises(KeyError):
        service.query_weapons(WeaponQuery.parse({}, "123"))


@pytest.mark.parametrize("params,key", [
    ({"limit":"201"},None), ({"offset":"-1"},None), ({"slot":"-1"},"5"),
    ({"source":"all"},"2"), ({"perk2":"Alpha"},None), ({"sql":"SELECT 1"},None),
    ({}, "4294967296"), ({}, "-1"), ({"name":" "},None),
])
def test_reject_invalid_inputs(params,key):
    with pytest.raises(ValueError):
        WeaponQuery.parse(params,key)


def test_build_is_once_per_connection(service):
    query = WeaponQuery.parse({})
    with patch("VaultSentinelPlatform.manifest.query_service.prepare", wraps=prepare) as setup:
        with ThreadPoolExecutor(max_workers=5) as pool:
            pages = list(pool.map(service.query_weapons,[query]*10))
        assert all(p == pages[0] for p in pages)
        assert setup.call_count == 1
        service.close()
        assert service.query_weapons(query) == pages[0]
        assert setup.call_count == 2


def test_failed_build_can_retry(service):
    conn = service.connect()
    conn.execute("ALTER TABLE DestinyPlugSetDefinition RENAME TO temporarily_missing")
    with pytest.raises(DependencyUnavailableError):
        service.query_weapons(WeaponQuery.parse({}))
    assert not conn.execute("SELECT name FROM sqlite_temp_schema WHERE name LIKE 'banshee_%'").fetchall()
    conn.execute("ALTER TABLE temporarily_missing RENAME TO DestinyPlugSetDefinition")
    assert service.query_weapons(WeaponQuery.parse({}))["rows"]


def test_version_change_rebuilds_and_expired_failure_is_visible():
    cache = ManifestCache()
    store = Mock()
    cache._blob_store = store
    store.get_manifest_index.side_effect = [
        {"version": k, "sqlite_path": k} for k in ("v1","v1","v2")] + [None]
    store.load_manifest_bytes.side_effect = lambda v: manifest(name=v)
    query = WeaponQuery.parse({})
    try:
        for v in ["v1","v1","v2"]:
            cache._checked_at = float("-inf")
            result = cache.query_weapons(query)
            assert result["manifestVersion"] == result["rows"][0]["weapon_name"] == v
        assert store.load_manifest_bytes.call_count == 2
        cache._checked_at = float("-inf")
        with pytest.raises(DependencyUnavailableError):
            cache.query_weapons(query)
    finally:
        cache.close()


def test_function_gateway_and_input_validation(monkeypatch):
    def get(params=None, secret="", key=None):
        req = func.HttpRequest("GET", "https://example.test/", params=params or {}, body=b"",
                               headers={"x-banshee-gateway": secret},
                               route_params={} if key is None else {"weaponHash":key})
        return function_app.search_banshee_weapons(req) if key is None else function_app.get_banshee_sockets(req)

    with patch.object(ManifestCache, "instance") as instance:
        monkeypatch.delenv("BANSHEE_GATEWAY_SECRET", raising=False)
        assert get().status_code == 403
        monkeypatch.setenv("BANSHEE_GATEWAY_SECRET", "@Microsoft.KeyVault(SecretUri=test)")
        assert get(secret="@Microsoft.KeyVault(SecretUri=test)").status_code == 403
        monkeypatch.setenv("BANSHEE_GATEWAY_SECRET", "test")
        assert get(secret="wrong").status_code == 403
        assert get({"sql":"select 1"}, "test").status_code == 400
        assert get(secret="test",key="not-a-hash").status_code == 400
        instance.assert_not_called()
        instance.return_value.query_weapons.return_value = {"rows": [],"manifestVersion":"test"}
        assert get(secret="test").status_code == 200
        assert get(secret="test",key=str(WEAPON)).status_code == 200
        instance.return_value.query_weapons.side_effect = KeyError("Unknown weapon")
        assert get(secret="test",key="123").status_code == 404
        instance.return_value.query_weapons.side_effect = DependencyUnavailableError("Unavailable")
        assert get(secret="test").status_code == 503


def test_failed_initialization_does_not_publish_singleton(monkeypatch):
    monkeypatch.setattr(ManifestCache, "_instance", None)
    with patch.object(ManifestCache, "ensure_manifest", side_effect=DependencyUnavailableError("offline")):
        with pytest.raises(DependencyUnavailableError):
            ManifestCache.instance()
    assert ManifestCache._instance is None
