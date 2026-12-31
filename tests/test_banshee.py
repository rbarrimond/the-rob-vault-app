"""No live services. The SQL operates on real SQLite records in memory."""
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

import pytest

from VaultSentinelPlatform.exceptions import DependencyUnavailableError
from VaultSentinelPlatform.manifest import ManifestCache, ManifestSQLiteQueryService
from VaultSentinelPlatform.manifest.upgrade_costs import UpgradeCostQuery
from VaultSentinelPlatform.manifest.banshee import CatalogQuery, InvalidRoll, WeaponStatQuery, prepare

WEAPON = 4294967295


def manifest(name="Test Cannon"):
    db = sqlite3.connect(":memory:")

    def insert(kind, key, **fields):
        signed = key - 2**32 if key >= 2**31 else key
        db.execute(f"INSERT INTO Destiny{kind}Definition VALUES (?,?)",
                   (signed, json.dumps({"hash": key, **fields})))

    for table in ("InventoryItem", "DamageType", "SandboxPerk", "SocketType",
                  "SocketCategory", "PlugSet", "EquipableItemSet", "Stat", "StatGroup"):
        db.execute(f"CREATE TABLE Destiny{table}Definition(id INTEGER PRIMARY KEY,json TEXT)")
    insert("DamageType", 2**31, displayProperties={"name": "Arc"})
    insert("SandboxPerk", 42, displayProperties={"name": "Effect", "description": "Details"})
    insert("SocketType", 99, plugWhitelist=[{"categoryHash": 7, "categoryIdentifier": "frames"}])
    insert("SocketCategory", 123, displayProperties={"name": "WEAPON PERKS"})
    for key, label in enumerate(["Alpha", "Beta", "Gamma", "Disabled", "Mismatch"], start=10):
        insert("InventoryItem", key, displayProperties={"name": label}, itemType=19,
               investmentStats=[{"statTypeHash": 89, "value": 5, "isConditionallyActive": False},
                                {"statTypeHash": 89, "value": 99, "isConditionallyActive": True}],
               plug={"plugCategoryHash": 7, "plugCategoryIdentifier": "bad" if key==14 else "frames"},
               perks=[{"perkHash": 42}, {"perkHash": 88}])
    insert("InventoryItem", 15, redacted=True)
    for key, items in [(100, [10,11,13,14]), (101,[12]), (102,[11,15])]:
        insert("PlugSet", key, reusablePlugItems=[
            {"plugItemHash": item, "currentlyCanRoll": item!=13} for item in items])
    insert("StatGroup", 3000000001, scaledStats=[
        {"statHash": 89, "displayInterpolation": [{"value": 0, "weight": 0}, {"value": 50, "weight": 25},
                                                 {"value": 100, "weight": 100}]}])
    insert("InventoryItem", WEAPON, stats={"statGroupHash": 3000000001,
           "stats": {"89": {"statHash": 89, "value": 20}}},
           investmentStats=[{"statTypeHash": 89, "value": 40, "isConditionallyActive": False}], itemType=3, itemTypeDisplayName="Hand Cannon",
           defaultDamageTypeHash=2**31, displayProperties={"name": name}, perks=[{"perkHash": 42}],
           sockets={"socketEntries": [
               {"socketTypeHash": 99, "singleInitialItemHash": 10, "randomizedPlugSetHash": 100,
                "reusablePlugItems": [{"plugItemHash": 10}]},
               {"socketTypeHash": 99, "randomizedPlugSetHash": 101, "reusablePlugSetHash": 102},
               {"socketTypeHash": 0}],
               "intrinsicSockets": [{"socketTypeHash": 99, "plugItemHash": 11}],
               "socketCategories": [{"socketCategoryHash": 123, "socketIndexes": [0,1]}]})
    insert("Stat", 89, displayProperties={"name": "Weapons"})
    insert("InventoryItem", 16, itemType=19, displayProperties={"name": "Gunner"},
           plug={"plugCategoryHash": 8, "plugCategoryIdentifier": "armor_archetypes"})
    insert("SocketType", 98, plugWhitelist=[{"categoryHash": 8, "categoryIdentifier": "armor_archetypes"}])
    insert("PlugSet", 103, reusablePlugItems=[{"plugItemHash": 16, "currentlyCanRoll": True}])
    insert("InventoryItem", 17, itemType=19, displayProperties={"name": "Test Mod"},
           plug={"plugCategoryHash": 7, "plugCategoryIdentifier": "frames", "energyCost": {"energyCost": 3},
                 "insertionRules": [{"failureMessage": "Requires rank"}]},
           investmentStats=[{"statTypeHash": 89, "value": 8}], perks=[{"perkHash": 42}])
    insert("InventoryItem", 3000000000, itemType=2, classType=1, itemTypeDisplayName="Helmet",
           inventory={"tierTypeName": "Legendary"}, displayProperties={"name": "Test Helm"},
           sockets={"socketEntries": [{"socketTypeHash": 98, "randomizedPlugSetHash": 103},
                                      {"socketTypeHash": 99, "singleInitialItemHash": 17}],
                    "intrinsicSockets": [{"socketTypeHash": 99, "plugItemHash": 11}]})
    insert("EquipableItemSet", 4000000000, displayProperties={"name": "Set A"}, setItems=[3000000000],
           setPerks=[{"requiredSetCount": 2, "sandboxPerkHash": 42},
                     {"requiredSetCount": 4, "sandboxPerkHash": 88}])
    db.execute("CREATE TABLE DestinyMaterialRequirementSetDefinition(id INTEGER PRIMARY KEY,json TEXT)")
    insert("InventoryItem", 3159615086, displayProperties={"name": "Glimmer"})
    insert("MaterialRequirementSet", 4000000001, materials=[
        {"itemHash": 3159615086, "count": 500, "countIsConstant": True, "deleteOnAction": False}])
    db.execute("""UPDATE DestinyInventoryItemDefinition
                  SET json=json_set(json,'$.plug.insertionMaterialRequirementHash',4000000001)
                  WHERE id IN (10,17)""")
    insert("InventoryItem", 51, itemType=30, crafting={"outputItemHash": WEAPON},
           sockets={"socketEntries": [{"reusablePlugSetHash": 104}]})
    insert("PlugSet", 104, reusablePlugItems=[
        {"plugItemHash": 11, "craftingRequirements": {
            "requiredLevel": 4, "materialRequirementHashes": [4000000001]}},
        {"plugItemHash": 12, "craftingRequirements": {"materialRequirementHashes": [999]}}])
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
        return service.query_catalog(CatalogQuery.parse(filters))["rows"]

    result = search(perk="alpha", perk2="Gamma", name="CAN", type="Hand Cannon", damage="arc")
    assert [r["weapon_hash"] for r in result] == [WEAPON]
    assert not search(perk="Alpha", perk2="Beta")
    assert not search(perk="Disabled")
    assert not search(perk="Mismatch")
    assert not search(perk="Beta", perk2="Beta")
    assert not search(name="' OR 1=1 --")


def test_socket_sources_paging_and_effects(service):
    def read(**args):
        return service.query_catalog(CatalogQuery.parse(args, str(WEAPON)))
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
        service.query_catalog(CatalogQuery.parse({}, "123"))


@pytest.mark.parametrize("params,key", [
    ({"limit":"201"},None), ({"offset":"-1"},None), ({"slot":"-1"},"5"),
    ({"source":"all"},"2"), ({"perk2":"Alpha"},None), ({"sql":"SELECT 1"},None),
    ({}, "4294967296"), ({}, "-1"), ({"name":" "},None),
])
def test_reject_invalid_inputs(params,key):
    with pytest.raises(ValueError):
        CatalogQuery.parse(params,key)


def test_build_is_once_per_connection(service):
    query = CatalogQuery.parse({})
    with patch("VaultSentinelPlatform.manifest.query_service.prepare", wraps=prepare) as setup:
        with ThreadPoolExecutor(max_workers=5) as pool:
            pages = list(pool.map(service.query_catalog,[query]*10))
        assert all(p == pages[0] for p in pages)
        assert setup.call_count == 1
        service.close()
        assert service.query_catalog(query) == pages[0]
        assert setup.call_count == 2


def test_failed_build_can_retry(service):
    conn = service.connect()
    conn.execute("ALTER TABLE DestinyPlugSetDefinition RENAME TO temporarily_missing")
    with pytest.raises(DependencyUnavailableError):
        service.query_catalog(CatalogQuery.parse({}))
    assert not conn.execute("SELECT name FROM sqlite_temp_schema WHERE name LIKE 'banshee_%'").fetchall()
    conn.execute("ALTER TABLE temporarily_missing RENAME TO DestinyPlugSetDefinition")
    assert service.query_catalog(CatalogQuery.parse({}))["rows"]


def test_version_change_rebuilds_and_expired_failure_is_visible():
    cache = ManifestCache()
    store = Mock()
    cache._blob_store = store
    store.get_manifest_index.side_effect = [
        {"version": k, "sqlite_path": k} for k in ("v1","v1","v2")] + [None]
    store.load_manifest_bytes.side_effect = lambda v: manifest(name=v)
    query = CatalogQuery.parse({})
    try:
        for v in ["v1","v1","v2"]:
            cache._checked_at = float("-inf")
            result = cache.query_catalog(query)
            assert result["manifestVersion"] == result["rows"][0]["weapon_name"] == v
        assert store.load_manifest_bytes.call_count == 2
        cache._checked_at = float("-inf")
        with pytest.raises(DependencyUnavailableError):
            cache.query_catalog(query)
    finally:
        cache.close()


def test_failed_initialization_does_not_publish_singleton(monkeypatch):
    monkeypatch.setattr(ManifestCache, "_instance", None)
    with patch.object(ManifestCache, "ensure_manifest", side_effect=DependencyUnavailableError("offline")):
        with pytest.raises(DependencyUnavailableError):
            ManifestCache.instance()
    assert ManifestCache._instance is None

def test_armor_catalog(service):
    def armor(item=None, **filters):
        return service.query_catalog(CatalogQuery.parse(filters, item, armor=True))

    found = armor(className="hunter", tier="Legendary", slotName="helmet", name="helm",
                  archetype="gunner", setName="Set A")
    assert [r["armor_hash"] for r in found["rows"]] == [3000000000]
    assert not armor(className="Titan")["rows"]
    key = "3000000000"
    info = armor(key, plug="Test Mod")
    assert [(b["pieces"], b["perk_name"]) for b in info["setBonuses"]] == [(2, "Effect"), (4, None)]
    mod, = info["rows"]
    assert mod["energy_cost"] == 3 and mod["investmentStats"][0]["stat_name"] == "Weapons"
    assert mod["insertion_rules"][0]["failureMessage"] == "Requires rank"
    assert armor(key, category="armor_archetypes")["rows"][0]["plug_name"] == "Gunner"
    assert armor(key, source="intrinsic")["rows"][0]["effects"][0]["description"] == "Details"
    assert armor(key, limit="1")["nextOffset"] == 1
    with pytest.raises(KeyError):
        armor(str(WEAPON))
    with pytest.raises(KeyError):
        service.query_catalog(CatalogQuery.parse({}, key))


def test_roll_counts_one_plug_once_across_sources(service):
    base = service.query_catalog(WeaponStatQuery(WEAPON, ()))
    assert base["stats"][0]["display_value"] == 20
    socket = service.query_catalog(CatalogQuery.parse({"slot": "0"}, str(WEAPON)))
    assert socket["baseStats"] == base["stats"]
    assert socket["rows"][0]["investmentStats"][0]["value"] == 5
    # Plug 10 occurs as initial, inline and random. Its conditional +99 stays separate.
    one = service.query_catalog(WeaponStatQuery(WEAPON, ((0, 10),)))
    stat = one["stats"][0]
    assert (stat["modifier"], stat["raw_total"], stat["display_value"]) == (5, 45, 22)
    assert stat["excluded_count"] == 1
    assert one["selections"][0]["investmentStats"][1]["conditional"] == 1
    # Plug 11 is eligible in both slots. Each explicit slot contributes once.
    two = service.query_catalog(WeaponStatQuery(WEAPON, ((0, 11), (1, 11))))
    assert two["stats"][0]["display_value"] == 25
    assert service.query_catalog(WeaponStatQuery(WEAPON, ())) == base


@pytest.mark.parametrize("slot,plug", [(0, 13), (0, 14), (1, 15), (1, 10), (42, 10)])
def test_ineligible_roll(service, slot, plug):
    with pytest.raises(InvalidRoll):
        service.query_catalog(WeaponStatQuery(WEAPON, ((slot, plug),)))


@pytest.mark.parametrize("args", [
    {"weaponHash": 0}, {"weaponHash": True}, {"weaponHash": 2**32},
    {"weaponHash": 1, "sql": "SELECT 1"}, {"weaponHash": 1, "selections": None},
    {"weaponHash": 1, "selections": [{"slot": -1, "plugHash": 1}]},
    {"weaponHash": 1, "selections": [{"slot": 0, "plugHash": False}]},
    {"weaponHash": 1, "selections": [{"slot": 0, "plugHash": 1}] * 65},
])
def test_invalid_stat_request(args):
    with pytest.raises(ValueError):
        WeaponStatQuery.parse(args)


def test_stat_caps_rounding_and_missing_data(service):
    with pytest.raises(KeyError):
        service.query_catalog(WeaponStatQuery(3000000000, ()))
    db = service.connect()
    query = WeaponStatQuery(WEAPON, ((0, 10),))
    for value, expected in [(-60, 0), (80, 100), (7, 24)]:
        db.execute("UPDATE banshee_investment SET value=? WHERE item_hash=10 AND conditional=0", (value,))
        stat = service.query_catalog(query)["stats"][0]
        assert stat["display_value"] == expected
        assert stat["scaling"] == ("scaled" if value == 7 else "clamped")
    db.execute("DELETE FROM banshee_curve")
    stat = service.query_catalog(query)["stats"][0]
    assert stat["scaling"] == "missing_curve" and stat["display_value"] is None
    db.execute("DELETE FROM banshee_investment WHERE item_hash=?", (WEAPON,))
    stat = service.query_catalog(query)["stats"][0]
    assert stat["scaling"] == "missing_base" and stat["raw_total"] is None


def costs(service, item=WEAPON, **args):
    return service.query_catalog(UpgradeCostQuery.parse({"itemHash": item, **args}))


@pytest.mark.parametrize("item,plug", [(WEAPON, 10), (3000000000, 17)])
def test_insertion_balances_and_duplicate_sources(service, item, plug):
    rows = costs(service, item, operation="insertion")["rows"]
    assert len(rows) == 1 and rows[0]["plug_hash"] == plug
    assert rows[0]["hasRequiredMaterials"] is None
    for owned in (0, 499, 500, 501):
        row = costs(service, item, plugHash=plug,
                    inventory=[{"itemHash": 3159615086, "quantity": owned}])["rows"][0]
        assert row["hasRequiredMaterials"] is (owned >= 500)
        assert row["fixedRequirements"][0]["missing"] == max(0, 500 - owned)
        assert row["materials"][0]["deleteOnAction"] is False


def test_recipe_link_paging_and_unknown_costs(service):
    page = costs(service, operation="crafting", limit=1)
    row, = page["rows"]
    assert row["recipe_hash"] == 51 and row["crafting"]["requiredLevel"] == 4
    assert page["nextOffset"] == 1
    last = costs(service, operation="crafting", offset=1, limit=1)
    assert last["nextOffset"] is None
    missing, = last["rows"]
    assert missing["requirement_hash"] == 999 and not missing["fullyResolved"]
    assert missing["hasRequiredMaterials"] is None
    assert costs(service, 3000000000, operation="crafting")["rows"] == []
    assert costs(service, slot=8)["rows"] == []
    with pytest.raises(KeyError):
        costs(service, 10)


@pytest.mark.parametrize("extra,resolved", [
    ({"count": 0, "countIsConstant": False}, False),
    ({"count": 0, "countIsConstant": True}, True),
    ({"count": 1, "countIsConstant": True, "hasVirtualStackSize": True}, False),
    ({"count": 10, "countIsConstant": True, "omitFromRequirements": True}, True),
    ({"count": 1, "countIsConstant": True, "itemHash": 999}, False),
])
def test_variable_and_omitted_requirements(extra, resolved):
    db = sqlite3.connect(":memory:")
    db.deserialize(manifest())
    db.execute("""UPDATE DestinyMaterialRequirementSetDefinition
                  SET json=json_insert(json,'$.materials[#]',json(?))""",
               (json.dumps({"itemHash": 3159615086, **extra}),))
    prepare(db)
    row, = UpgradeCostQuery.parse({"itemHash": WEAPON, "operation": "insertion",
                                  "inventory": [{"itemHash": 3159615086, "quantity": 500}]}).execute(db)["rows"]
    assert row["fullyResolved"] == resolved
    assert row["hasRequiredMaterials"] is (True if resolved else None)
    db.close()


def test_socket_detail_projections(service):
    def read(**args):
        return service.query_catalog(CatalogQuery.parse(args, str(WEAPON)))

    assert read() == read(detail="full")
    summary = read(detail="summary")
    assert "baseStats" not in summary and "evidence" not in summary
    assert len(json.dumps(summary)) < len(json.dumps(read()))
    alpha = read(detail="summary", plug="Alpha")["rows"]
    assert len(alpha) == 1 and alpha[0]["sources"] == ["initial", "inline", "random"]
    assert read(detail="summary", slot="2")["rows"][0]["sources"] == []
    first = read(detail="summary", limit="2")
    assert first["rows"] + read(detail="summary", offset=str(first["nextOffset"]))["rows"] == summary["rows"]
    analysis = read(detail="analysis", plug="Alpha", source="initial")
    assert analysis["rows"][0]["sources"] == ["initial"]
    assert list(analysis["evidence"]) == ["10"]
    assert analysis["evidence"]["10"]["effects"][0]["description"] == "Details"
    assert "investmentStats" not in analysis
    armor = service.query_catalog(CatalogQuery.parse({"detail": "analysis"}, "3000000000", armor=True))
    assert armor["setBonuses"] and armor["evidence"]["17"]["effects"]
    with pytest.raises(ValueError):
        read(detail="unknown")
    with pytest.raises(ValueError):
        CatalogQuery.parse({"detail": "summary"})
