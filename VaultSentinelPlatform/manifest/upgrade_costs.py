"""Compare one manifest requirement set at a time against optional inventory totals."""
from dataclasses import dataclass
import json
import sqlite3

_OPTIONS = """
SELECT c.*,p.identifier AS category,p.plug_kind,p.plug_description,
       p.insertion_rules,p.enabled_rules
FROM banshee_cost c LEFT JOIN banshee_plug p USING(plug_hash)
WHERE item_hash=:itemHash
 AND (:operation IS NULL OR operation=:operation)
 AND (:slot IS NULL OR slot=:slot) AND (:plugHash IS NULL OR plug_hash=:plugHash)
ORDER BY operation,recipe_hash,slot,plug_hash,requirement_hash,crafting
LIMIT :fetch OFFSET :offset
"""
_MATERIALS = """
SELECT m.value, json_extract(i.json,'$.displayProperties.name') AS name
FROM main.DestinyMaterialRequirementSetDefinition d JOIN json_each(d.json,'$.materials') m
LEFT JOIN main.DestinyInventoryItemDefinition i
 ON i.id=((json_extract(m.value,'$.itemHash')+2147483648)&4294967295)-2147483648
WHERE d.id=((?+2147483648)&4294967295)-2147483648
ORDER BY m.key
"""


def _compare(cursor, requirement, balances):
    materials = []
    totals = {}
    complete = True
    for value, name in cursor.execute(_MATERIALS, (requirement,)):
        material = json.loads(value)
        materials.append({**material, "name": name})
        key = material.get("itemHash")
        count = material.get("count")
        if material.get("omitFromRequirements"):
            continue
        if (not name or not material.get("countIsConstant") or material.get("hasVirtualStackSize")
                or type(count) is not int or count < 0):
            complete = False
            continue
        if count == 0:
            continue
        totals[key] = totals.get(key, 0) + count

    comparison = []
    for key, required in totals.items():
        owned = balances.get(key)
        comparison.append({"itemHash": key, "required": required, "owned": owned,
                           "missing": None if owned is None else max(0, required - owned)})
    complete = complete and bool(totals)
    sufficient = None
    if any(row["missing"] for row in comparison):
        sufficient = False
    elif complete and all(row["owned"] is not None for row in comparison):
        sufficient = True
    return {"materials": materials, "fixedRequirements": comparison,
            "fullyResolved": complete, "hasRequiredMaterials": sufficient}


@dataclass(frozen=True)
class UpgradeCostQuery:
    params: dict
    balances: dict

    @classmethod
    def parse(cls, args):
        params = {"operation": None, "slot": None, "plugHash": None, "limit": 50, "offset": 0, **args}
        balances = {}
        for row in params.pop("inventory", []):
            key = row["itemHash"]
            if key in balances:
                raise ValueError("Duplicate inventory hash")
            balances[key] = row["quantity"]
        params["fetch"] = params.pop("limit") + 1
        return cls(params, balances)

    def execute(self, conn):
        cur = conn.cursor()
        cur.row_factory = sqlite3.Row
        item = cur.execute("""
            SELECT 'weapon' AS kind,weapon_name AS name FROM banshee_weapon WHERE weapon_hash=?1
            UNION ALL SELECT 'armor',armor_name FROM banshee_armor WHERE armor_hash=?1
        """, (self.params["itemHash"],)).fetchone()
        if not item:
            raise KeyError("Unknown equipment")
        rows = [dict(row) for row in cur.execute(_OPTIONS, self.params)]
        limit = self.params["fetch"] - 1
        cache = {}
        for row in rows[:limit]:
            key = row["requirement_hash"]
            if key not in cache:
                cache[key] = _compare(cur, key, self.balances)
            row.update(cache[key])
            for field in ("crafting", "insertion_rules", "enabled_rules"):
                row[field] = json.loads(row[field]) if row[field] else None
        return {"itemHash": self.params["itemHash"], **dict(item), "rows": rows[:limit],
                "nextOffset": self.params["offset"] + limit if len(rows) > limit else None,
                "scope": "Cost references only. Shared pools can include incompatible plugs. Empty results mean unknown cost. "
                         "Balances do not establish eligibility or final in-game charges."}
