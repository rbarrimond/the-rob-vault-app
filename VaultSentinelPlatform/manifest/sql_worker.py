"""Disposable stdlib-only reader. No imports from the application or Azure context."""
import json
import math
from pathlib import Path
import re
import sqlite3
import sys
import time

VERSION = "1.1.0"
MAX_BYTES = 65536
RELATIONS = {
    "weapon": "Weapon definitions. Same name can have several weapon_hash releases.",
    "armor": "Armor definitions by armor_hash, class and slot.",
    "equipment": "Weapon and armor hashes in the item_hash namespace.",
    "membership": "Armor to sets via armor_hash and set_hash.",
    "bonus": "Set piece thresholds and effects via set_hash.",
    "plug": "Socketable definitions by plug_hash including names and costs.",
    "investment": "Raw stat contributions for item_hash including plugs. Respect conditional.",
    "display": "Displayed weapon stats by weapon_hash and stat_hash.",
    "curve": "Raw to displayed points via weapon.stat_group_hash = curve.group_hash and stat_hash.",
    "item_perk": "Ordered sandbox effects. Join plug_hash or equipment hash to item_hash.",
    "whitelist": "Allowed type_hash, category_hash and identifier triples.",
    "socket": "Equipment entry or intrinsic socket keyed by item_hash, block, slot.",
    "socket_category": "UI category by item_hash, block and slot.",
    "inline": "Embedded plugs by item_hash, block and slot.",
    "pool": "Reusable plug sets. Join set_hash to socket.random_set or reusable_set.",
    "source": "All plug sources by item_hash, block, slot. May repeat a plug.",
    "option": "Source plus plug details and category_check. Includes placeholders.",
    "roll": "Compatible explicitly rollable random weapon options by weapon_hash, slot and plug_hash.",
    "recipe": "Recipe slot and set_hash by output item_hash.",
    "cost": "Crafting or insertion requirement hashes by item_hash. Unknown is not free.",
}
RELATIONS = {"banshee_" + k: v for k, v in RELATIONS.items()}
FUNCTIONS = frozenset("""
abs avg ceil coalesce count dense_rank first_value floor glob group_concat ifnull instr
json_array_length json_extract json_type json_valid lag last_value lead length like lower
ltrim max min nullif rank replace round row_number rtrim substr substring sum total trim
typeof upper
""".split())
EXAMPLES = [
    """SELECT w.weapon_type, count(DISTINCT w.weapon_hash) AS definitions
FROM banshee_weapon w JOIN banshee_roll a USING(weapon_hash)
JOIN banshee_roll b USING(weapon_hash)
WHERE a.plug_name='Heal Clip' COLLATE NOCASE AND b.plug_name='Incandescent' COLLATE NOCASE
AND a.slot<>b.slot GROUP BY w.weapon_type ORDER BY definitions DESC,w.weapon_type LIMIT 5""",
    """SELECT m.set_name,b.pieces,b.perk_name,count(DISTINCT m.armor_hash) AS definitions
FROM banshee_membership m JOIN banshee_bonus b USING(set_hash)
GROUP BY m.set_hash,m.set_name,b.pieces,b.perk_hash,b.perk_name ORDER BY m.set_name,b.pieces""",
]


def schema(db, level, relation=None):
    names = [relation] if relation else list(RELATIONS)
    if level == "overview":
        return {"relations": {n: RELATIONS[n] for n in names}}
    if level == "examples":
        return {"examples": EXAMPLES}
    if level == "semantics":
        return {"rules": [
            "Catalog only. No ownership, acquisition or runtime eligibility guarantees.",
            "Use unsigned hashes, not display names, for identity. Slots are zero based within block.",
            "Roll pairs need different slots. Count distinct weapon_hash to avoid fan-out.",
            "Plug and sandbox perk hashes differ. Match item_perk.item_hash to plug.plug_hash.",
            "Use the stat and cost tools for calculations. Do not sum alternative or conditional rows.",
        ], "functions": sorted(FUNCTIONS)}
    result = {}
    for name in names:
        columns = {}
        for row in db.execute(f'PRAGMA table_info("{name}")'):
            col, declared = row[1:3]
            # SQLite CTAS/JSON columns frequently have no declared affinity.
            columns[col] = declared or "dynamic"
        result[name] = {"description": RELATIONS[name], "columns": columns}
    return {"relations": result}


def authorize(action, table, column, database, source):
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_RECURSIVE):
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and column.lower() in FUNCTIONS:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        if database in ("main", None) and table in RELATIONS:
            return sqlite3.SQLITE_OK
        if table == "bw_redacted" and source == "banshee_option":
            return sqlite3.SQLITE_OK
        if table == "json_each" and source == "banshee_cost":
            return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def run(db, sql, limit):
    if not isinstance(sql, str) or not re.match(r"\s*(SELECT|WITH)\b", sql, re.I) or len(sql.encode()) > 8192:
        return {"error": "invalid"}
    if type(limit) is not int or not 1 <= limit <= 200:
        return {"error": "invalid"}
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA cache_size=-8192")
    db.execute("SELECT value FROM json_each('[]')").fetchall()
    for category, cap in (
        (sqlite3.SQLITE_LIMIT_LENGTH, 131072), (sqlite3.SQLITE_LIMIT_SQL_LENGTH, 8192),
        (sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 60), (sqlite3.SQLITE_LIMIT_COLUMN, 64),
        (sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 8), (sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 0),
        (sqlite3.SQLITE_LIMIT_ATTACHED, 0), (sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 256),
    ):
        db.setlimit(category, cap)
    db.set_authorizer(authorize)
    start = time.monotonic()
    remaining = 20000

    def stop():
        nonlocal remaining
        remaining -= 1
        return remaining <= 0 or time.monotonic() - start > 1

    db.set_progress_handler(stop, 1000)
    try:
        cursor = db.execute(sql)
        columns = [col[0] for col in cursor.description]
        rows = []
        size = len(json.dumps(columns).encode()) + 1024
        if size > MAX_BYTES:
            return {"error": "size"}
        reason = None
        for row in cursor:
            if len(rows) >= limit:
                reason = "rows"
                break
            if any(isinstance(x, bytes) or isinstance(x, float) and not math.isfinite(x) for x in row):
                return {"error": "type"}
            size += len(json.dumps(row).encode()) + 2
            if size > MAX_BYTES:
                if not rows:
                    return {"error": "size"}
                reason = "bytes"
                break
            rows.append(row)
        return {"columns": columns, "rows": rows, "rowCount": len(rows), "truncated": bool(reason),
                "truncationReason": reason, "executionMs": round((time.monotonic()-start)*1000, 2)}
    except (sqlite3.Error, ValueError, OverflowError, MemoryError) as exc:
        code = getattr(exc, "sqlite_errorcode", None)
        if code == sqlite3.SQLITE_INTERRUPT or isinstance(exc, MemoryError):
            return {"error": "budget"}
        if code == sqlite3.SQLITE_AUTH or "not authorized" in str(exc):
            return {"error": "denied"}
        return {"error": "invalid"}


if __name__ == "__main__":
    import resource

    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    request = json.load(sys.stdin)
    connection = sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro&immutable=1", uri=True)
    print(json.dumps(run(connection, request["sql"], request["limit"])))
