"""Small offline reproduction of the enhanced Aisha's Care discrepancy."""
import json
import sqlite3

import pytest

from test_banshee import manifest
from VaultSentinelPlatform.manifest.banshee import InvalidRoll, WeaponStatQuery, prepare

WEAPON = 3969379530
STANDARD, ENHANCED = 1634975868, 3456918063
UPGRADE = 2728416796
RANGE, STABILITY, HANDLING, RELOAD = 1240592695, 155624089, 943549884, 4188031367
PLUGS = [ENHANCED, 1840239774, 679225683, 1748774930, 4045335048, 3417406043, UPGRADE, 233125175]
DISPLAY = {"Range": 93, "Stability": 70, "Handling": 50, "Reload Speed": 52}


def snapshot():
    return {"mode": "equipped", "weaponHash": WEAPON, "instance": {
        "itemHash": WEAPON, "itemInstanceId": "123456789", "stats": DISPLAY.copy(),
        "sockets": [{"socketIndex": i, "plugHash": p, "enabled": True} for i, p in enumerate(PLUGS)]}}


def fixture_bytes():
    """Condense the catalog to four display stats and eight relevant sockets."""
    db = sqlite3.connect(":memory:")
    db.deserialize(manifest())

    def add(table, key, **fields):
        db.execute(f"INSERT INTO Destiny{table}Definition VALUES (?,?)",
                   (key if key < 2**31 else key - 2**32, json.dumps(dict(hash=key, **fields))))

    def mod(stat, amount, conditional=False):
        return {"statTypeHash": stat, "value": amount, "isConditionallyActive": conditional}

    def plug(key, slot, category, label, mods, perk=None):
        add("InventoryItem", key, itemType=19, displayProperties={"name": label},
            plug={"plugCategoryIdentifier": category, "plugCategoryHash": slot + 500},
            investmentStats=mods, perks=[{"perkHash": perk}] if perk else [])

    stats = dict(zip((RANGE, STABILITY, HANDLING, RELOAD), (80, 39, 33, 40)))
    for stat, name in zip(stats, DISPLAY):
        add("Stat", stat, displayProperties={"name": name})
    add("StatGroup", 200, scaledStats=[{"statHash": stat, "displayInterpolation": [
        {"value": 0, "weight": 0}, {"value": 100, "weight": 100}]} for stat in stats])
    entries = []
    for i, (category, name, mods) in enumerate([
        ("intrinsics", "Heavy Burst", [mod(STABILITY, 10), mod(RANGE, 2, True),
                                        mod(HANDLING, 2, True), mod(RELOAD, 2, True)]),
        ("barrels", "Fluted Barrel", [mod(STABILITY, 5), mod(HANDLING, 15)]),
        ("magazines", "Light Mag", [mod(RANGE, 5), mod(RELOAD, 10)]),
        ("frames", "Zen Moment", [mod(STABILITY, 5)]),
        ("frames", "Headseeker", [mod(STABILITY, 5)]),
        ("mods", "Ballistics", [mod(STABILITY, 6), mod(RANGE, 6)]),
        ("crafting.plugs.weapons.mods.enhancers", "Enhancement 3", [mod(RANGE, 10, True)]),
        ("v400.plugs.weapons.masterworks", "", []),
    ]):
        add("SocketType", 300+i, plugWhitelist=[{"categoryHash": 500+i, "categoryIdentifier": category}])
        plug(PLUGS[i], i, category, name, mods, 42 if i == 0 else None)
        entries.append({"socketTypeHash": 300+i, "singleInitialItemHash": {0: STANDARD, 7: 0}.get(i, PLUGS[i])})
    plug(STANDARD, 0, "intrinsics", "Heavy Burst", [], 42)
    # Neither the extended family nor this wrong-perk lookalike is a roll option.
    plug(600, 0, "intrinsics", "Heavy Burst", [mod(STABILITY, 10)], 88)
    add("PlugSet", 884685727, reusablePlugItems=[{"plugItemHash": p} for p in (STANDARD, ENHANCED, 600)])
    add("InventoryItem", WEAPON, itemType=3, displayProperties={"name": "Aisha's Care"},
        stats={"statGroupHash": 200, "stats": {str(k): {"statHash": k, "value": v} for k, v in stats.items()}},
        investmentStats=[mod(k, v) for k, v in stats.items()], sockets={"socketEntries": entries})
    db.commit()
    payload = db.serialize()
    db.close()
    return payload


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    conn.deserialize(fixture_bytes())
    prepare(conn)
    yield conn
    conn.close()


def test_equipped_and_theoretical_stay_isolated(db):
    args = snapshot()
    strict = WeaponStatQuery.parse({"weaponHash": WEAPON, "selections": [{"slot": 0, "plugHash": ENHANCED}]})
    for _ in range(2):
        with pytest.raises(InvalidRoll):
            strict.execute(db)
        result = WeaponStatQuery.parse(args).execute(db)
        assert result["intrinsicBonus"] == "inferred_active"
        assert {s["stat_name"]: s["display_value"] for s in result["stats"]} == DISPLAY
        assert result["displayDeltas"] == dict.fromkeys(DISPLAY, 0)
        assert {"statHash": RANGE, "name": "Range", "withoutBonus": 91,
                "withBonus": 93, "observed": 93} in result["intrinsicComparisons"]
        assert result["selections"][0]["familySetHash"] == 884685727
        assert result["selections"][6]["investmentStats"][0]["activation"] == "unresolved"
        assert result["selections"][7]["evidence"] == "statless_marker"
        assert str(args["instance"]["itemInstanceId"]) not in json.dumps(result)


@pytest.mark.parametrize("stats,status", [
    ({"Range": 91, "Handling": 48, "Reload Speed": 50}, "inferred_inactive"),
    ({"Range": 93}, "unresolved"), ({"Range": 92, "Handling": 50, "Reload Speed": 52}, "unresolved"),
])
def test_no_partial_bonus_or_observed_value_copy(db, stats, status):
    args = snapshot()
    args["instance"]["stats"] = {"Stability": 70, **stats}
    result = WeaponStatQuery.parse(args).execute(db)
    assert result["intrinsicBonus"] == status
    assert result["displayDeltas"]["Range"] == 91 - stats["Range"]
    assert next(s for s in result["stats"] if s["stat_hash"] == RANGE)["excluded_count"] == 2


def test_unrelated_conditions_and_disabled_plugs_do_not_contribute(db):
    db.execute("INSERT INTO banshee_investment VALUES (?,1,?,20,1)", (PLUGS[3], RANGE))
    args = snapshot()
    args["instance"]["sockets"][2]["enabled"] = False
    args["instance"]["stats"].update({"Range": 88, "Reload Speed": 42})
    result = WeaponStatQuery.parse(args).execute(db)
    assert result["disabledSlots"] == [2]
    assert not any(result["displayDeltas"].values())
    assert result["selections"][2]["investmentStats"][1]["activation"] == "runtime_excluded"


@pytest.mark.parametrize("invalid", ["family", "effect", "enhancement", "wrong_slot", "primary", "incomplete",
                                     "nonempty_marker", "whitelist"])
def test_reject_unsupported_substitutions(db, invalid):
    args = snapshot()
    sockets = args["instance"]["sockets"]
    if invalid == "family":
        db.execute("DELETE FROM banshee_pool WHERE set_hash=884685727")
    elif invalid == "effect":
        sockets[0]["plugHash"] = 600
    elif invalid == "enhancement":
        sockets[6]["enabled"] = False
    elif invalid == "wrong_slot":
        sockets[1]["plugHash"] = ENHANCED
    elif invalid == "primary":
        args["instance"]["stats"]["Stability"] = 69
    elif invalid == "incomplete":
        sockets.pop()
    elif invalid == "nonempty_marker":
        db.execute("INSERT INTO banshee_investment VALUES (?,0,?,10,0)", (PLUGS[-1], RANGE))
    else:
        db.execute("DELETE FROM banshee_whitelist WHERE type_hash=300")
    with pytest.raises(InvalidRoll):
        WeaponStatQuery.parse(args).execute(db)


def test_snapshot_input_boundaries():
    args = snapshot()
    invalid = [dict(args, selections=[]), dict(args, mode="theoretical"), dict(args, mode="other")]
    for change in ({"itemHash": 1}, {"itemInstanceId": 1}, {"stats": {"Range": True}},
                   {"sockets": args["instance"]["sockets"] * 2}, {"sockets": []}):
        invalid.append(dict(args, instance=dict(args["instance"], **change)))
    for request in invalid:
        with pytest.raises(ValueError):
            WeaponStatQuery.parse(request)


@pytest.mark.parametrize("level,adept,prediction", [
    (17, False, False), (19, False, False), (20, False, True), (17, True, True),
])
def test_level_hypothesis_cannot_override_evidence(db, level, adept, prediction):
    args = snapshot()
    args["instance"]["weaponLevel"] = level
    if adept:
        db.execute("UPDATE banshee_weapon SET weapon_name='Example (Adept)' WHERE weapon_hash=?", (WEAPON,))
    result = WeaponStatQuery.parse(args).execute(db)
    assert result["enhancementTier"] == 3
    assert result["levelHypothesis"] == {"weaponLevel": level, "adeptName": adept, "predictedActive": prediction}
    assert result["intrinsicBonus"] == "inferred_active"
    args["instance"]["stats"].update({"Range": 91, "Handling": 48, "Reload Speed": 50})
    result = WeaponStatQuery.parse(args).execute(db)
    assert result["levelHypothesis"]["predictedActive"] == prediction
    assert result["intrinsicBonus"] == "inferred_inactive"


def test_all_secondary_stats_capped_is_inconclusive(db):
    args = snapshot()
    for key in (RANGE, HANDLING, RELOAD):
        db.execute("UPDATE banshee_investment SET value=100 WHERE item_hash=? AND stat_hash=?", (WEAPON, key))
    args["instance"]["stats"].update({"Range": 100, "Handling": 100, "Reload Speed": 100})
    result = WeaponStatQuery.parse(args).execute(db)
    assert result["intrinsicBonus"] == "unresolved"
    assert result["levelHypothesis"] is None
    assert len(result["intrinsicComparisons"]) == 3
    assert all(r["withBonus"] == r["withoutBonus"] == 100 for r in result["intrinsicComparisons"])


def test_runtime_effect_on_primary_cannot_confirm_intrinsic(db):
    db.execute("INSERT INTO banshee_investment VALUES (?,1,?,50,1)", (PLUGS[3], STABILITY))
    args = snapshot()
    args["instance"]["stats"]["Stability"] = 100
    with pytest.raises(InvalidRoll, match="Stability calculated 70, observed 100"):
        WeaponStatQuery.parse(args).execute(db)


@pytest.fixture
def ornament(db):
    # Positive Outlook's slot 10, attached to the small enhanced weapon fixture.
    db.execute("""INSERT INTO banshee_plug (plug_hash,plug_name,category_hash,identifier,dummy)
                  VALUES (3854296178,'Default Ornament',1092466115,'weapon_tiering_tier5_skins',1)""")
    db.execute("INSERT INTO banshee_whitelist VALUES (3250092585,1092466115,'weapon_tiering_tier5_skins')")
    db.execute("""INSERT INTO banshee_socket (item_hash,block,slot,type_hash,reusable_set)
                  VALUES (?,'entry',10,3250092585,177)""", (WEAPON,))
    db.execute("INSERT INTO banshee_pool VALUES (177,0,3854296178,NULL,1)")
    db.execute("INSERT INTO banshee_socket_category VALUES (?,'entry',10,2048875504,'WEAPON COSMETICS')", (WEAPON,))
    args = snapshot()
    args["instance"]["sockets"].append({"socketIndex": 10, "plugHash": 3854296178, "enabled": True})
    return args


def test_default_ornament_is_statless_and_equipped_only(db, ornament):
    result = WeaponStatQuery.parse(ornament).execute(db)
    assert result["selections"][-1]["evidence"] == "statless_cosmetic"
    assert result["displayDeltas"] == dict.fromkeys(DISPLAY, 0)
    with pytest.raises(InvalidRoll):
        WeaponStatQuery.parse({"weaponHash": WEAPON, "selections": [
            {"slot": 10, "plugHash": 3854296178}]}).execute(db)


@pytest.mark.parametrize("change", [
    "DELETE FROM banshee_pool WHERE set_hash=177",
    "DELETE FROM banshee_socket_category",
    "DELETE FROM banshee_whitelist WHERE type_hash=3250092585",
    "INSERT INTO banshee_investment VALUES (3854296178,0,1240592695,1,1)",
    "INSERT INTO banshee_item_perk (item_hash,perk_index,perk_hash) VALUES (3854296178,0,42)",
])
def test_reject_unsupported_dummy(db, ornament, change):
    db.execute(change)
    with pytest.raises(InvalidRoll, match="incompatible with slot 10"):
        WeaponStatQuery.parse(ornament).execute(db)


@pytest.mark.parametrize("subtype,category,conditional,expected", [
    (18, "guards", 0, 40), (18, "guards", 1, None),
    (18, "mods", 0, None), (6, "guards", 0, None),
])
def test_guard_endurance_without_published_base(db, subtype, category, conditional, expected):
    stat = 3736848092
    db.execute("UPDATE banshee_weapon SET subtype=? WHERE weapon_hash=?", (subtype, WEAPON))
    db.execute("UPDATE banshee_plug SET identifier=? WHERE plug_hash=?", (category, PLUGS[2]))
    db.execute("UPDATE banshee_whitelist SET identifier=? WHERE type_hash=302", (category,))
    db.execute("INSERT INTO banshee_investment VALUES (?,2,?,40,?)", (PLUGS[2], stat, conditional))
    db.executemany("INSERT INTO banshee_curve VALUES (200,?,?,?)", [(stat, 0, 0), (stat, 100, 100)])
    result = WeaponStatQuery.parse(snapshot()).execute(db)
    row = next(s for s in result["stats"] if s["stat_hash"] == stat)
    assert row["base_raw"] is None
    assert row["display_value"] == expected
