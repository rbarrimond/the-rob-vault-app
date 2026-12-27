"""Offline integration and timing check. Run with python -m admin.check_banshee FILE."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from statistics import median
from time import perf_counter

from VaultSentinelPlatform.manifest import ManifestSQLiteQueryService
from VaultSentinelPlatform.manifest.banshee import CatalogQuery, WeaponStatQuery


def check(path: Path) -> None:
    payload = path.read_bytes()
    print("Manifest", path.name, sha256(payload).hexdigest(), "SQLite", sqlite3.sqlite_version)
    start = perf_counter()
    svc = ManifestSQLiteQueryService(payload)
    db = svc.connect()
    print("Deserialize seconds", round(perf_counter() - start, 3))
    search = CatalogQuery.parse({"type": "Hand Cannon", "damage": "Arc",
                                "perk": "Rapid Hit", "perk2": "Opening Shot"})
    start = perf_counter()
    result = svc.query_catalog(search)
    print("First query including SQL build seconds", round(perf_counter() - start, 3))
    pages = db.execute("pragma temp.page_count").fetchone()[0]
    page_size = db.execute("pragma temp.page_size").fetchone()[0]
    print("Allocated TEMP MiB", round(pages * page_size / 2**20, 2))
    print("Arc Hand Cannon first page", [(r["weapon_name"], r["weapon_hash"]) for r in result["rows"]])
    for label, query in [
        ("Pair", search),
        ("Weapon stats", WeaponStatQuery(334171687, ())),
        ("Selected roll", WeaponStatQuery(334171687, ((1, 1926090092), (2, 1968497646)))),
        ("Waking Vigil plugs", CatalogQuery.parse({"plug": "Opening Shot"}, "334171687")),
        ("Weapon option page", CatalogQuery.parse({}, "334171687")),
    ]:
        durations = []
        for _ in range(100):
            start = perf_counter()
            svc.query_catalog(query)
            durations.append((perf_counter() - start) * 1000)
        print(label, "ms p50/p95", round(median(durations), 3), round(sorted(durations)[94], 3))

    scaling = Counter()
    mismatches = []
    for (key,) in db.execute("SELECT weapon_hash FROM banshee_weapon"):
        for stat in svc.query_catalog(WeaponStatQuery(key, ()))["stats"]:
            scaling[stat["scaling"]] += 1
            if stat["scaling"] in ("scaled", "clamped") and stat["base_display"] is not None:
                if stat["base_display"] != stat["display_value"]:
                    mismatches.append((key, stat))
    print("Weapon stat coverage", dict(scaling), "mismatches", len(mismatches), mismatches[:2])
    if mismatches:
        raise ValueError("Check display interpolation against the manifest")

    # Independent expansion of raw JSON. Compare complete multisets per item,
    # preserving slots, provenance, duplicate plug positions and nullable flags.
    pools = {d["hash"]: d["reusablePlugItems"] for (raw,) in db.execute(
        "SELECT json FROM DestinyPlugSetDefinition") for d in [json.loads(raw)]}
    actual_items = {r[0] for r in db.execute("SELECT item_hash FROM banshee_equipment")}
    actual_slots = set(db.execute("SELECT item_hash,block,slot FROM banshee_socket"))
    perks = Counter(db.execute("SELECT item_hash,perk_index,perk_hash FROM banshee_item_perk"))
    counts = Counter()
    for (raw,) in db.execute("SELECT json FROM DestinyInventoryItemDefinition"):
        d = json.loads(raw)
        weapon = d["hash"]
        if d.get("itemType") in (2, 3) or isinstance(d.get("plug"), dict):
            for idx, perk in enumerate(d.get("perks") or []):
                perks[weapon, idx, perk.get("perkHash")] -= 1
        if d.get("itemType") not in (2, 3):
            continue
        actual_items.remove(weapon)
        expected = Counter()
        for block, kind in [("entry", "socketEntries"), ("intrinsic", "intrinsicSockets")]:
            for slot, entry in enumerate((d.get("sockets") or {}).get(kind, [])):
                actual_slots.remove((weapon, block, slot))
                initial = entry.get("singleInitialItemHash", entry.get("plugItemHash"))
                if initial:
                    source = "initial" if block == "entry" else "intrinsic"
                    expected[block, slot, source, None, None, initial, None] += 1
                for index, plug in enumerate(entry.get("reusablePlugItems") or []):
                    if plug.get("plugItemHash"):
                        expected[block, slot, "inline", None, index, plug["plugItemHash"], None] += 1
                for source, field in [("random", "randomizedPlugSetHash"), ("reusable", "reusablePlugSetHash")]:
                    pool = entry.get(field)
                    if pool:
                        for index, plug in enumerate(pools[pool]):
                            if plug.get("plugItemHash"):
                                expected[block, slot, source, pool, index, plug["plugItemHash"],
                                         plug.get("currentlyCanRoll")] += 1
        actual = Counter(db.execute("""SELECT block,slot,source,set_hash,position,plug_hash,can_roll
                                       FROM banshee_source WHERE item_hash=?""", (weapon,)))
        if actual != expected:
            raise ValueError(("source mismatch", weapon, len(actual), len(expected)))
        counts.update(row[2] for row in actual.elements())
    if actual_items or actual_slots or any(perks.values()):
        raise ValueError("Equipment, socket or sandbox effect mismatch")
    print("Verified raw source rows", sum(counts.values()), dict(counts))
    for table in ["weapon", "armor", "socket", "plug", "item_perk", "roll"]:
        print(table, db.execute("SELECT count(*) FROM banshee_" + table).fetchone()[0])
    print("Unresolved sandbox effects", db.execute(
        "SELECT count(*) FROM banshee_item_perk WHERE resolved=0").fetchone()[0])
    print("Whitelist", db.execute(
        "SELECT category_check,count(*) FROM banshee_option GROUP BY category_check").fetchall())
    svc.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    check(parser.parse_args().manifest)
