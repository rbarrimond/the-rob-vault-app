"""Fixed, parameterized queries over the connection-local Banshee relations."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from typing import Mapping

# A catalog search returns one row per definition, even for multiple slot pairs.
# Match exact plug names. Distinct sockets are required for a pair.
_SEARCH = """
SELECT w.* FROM banshee_weapon w
WHERE (:name IS NULL OR instr(lower(w.weapon_name), lower(:name))>0)
  AND (:type IS NULL OR w.weapon_type=:type COLLATE NOCASE)
  AND (:damage IS NULL OR w.damage=:damage COLLATE NOCASE)
  AND (:perk IS NULL OR w.weapon_hash IN (
      SELECT r.weapon_hash FROM banshee_roll r
      WHERE r.plug_name=:perk COLLATE NOCASE AND (:perk2 IS NULL OR EXISTS (
          SELECT 1 FROM banshee_roll other
          WHERE other.plug_name=:perk2 COLLATE NOCASE
            AND other.weapon_hash=r.weapon_hash AND other.slot<>r.slot
      ))
  ))
ORDER BY w.weapon_name COLLATE NOCASE,w.weapon_hash
LIMIT :fetch OFFSET :offset
"""

_ARMOR = """
SELECT a.* FROM banshee_armor a
WHERE (:name IS NULL OR instr(lower(a.armor_name),lower(:name))>0)
 AND (:className IS NULL OR a.class_name=:className COLLATE NOCASE)
 AND (:slotName IS NULL OR a.slot_name=:slotName COLLATE NOCASE)
 AND (:tier IS NULL OR a.tier=:tier COLLATE NOCASE)
 AND (:setName IS NULL OR a.armor_hash IN (
     SELECT armor_hash FROM banshee_membership WHERE set_name=:setName COLLATE NOCASE))
 AND (:archetype IS NULL OR a.armor_hash IN (
     SELECT s.item_hash FROM banshee_socket s JOIN banshee_pool r ON r.set_hash=s.random_set
     JOIN banshee_plug p USING(plug_hash)
     JOIN banshee_whitelist w ON w.type_hash=s.type_hash AND w.category_hash=p.category_hash
       AND w.identifier=p.identifier
     WHERE p.identifier='armor_archetypes' AND p.plug_name=:archetype COLLATE NOCASE
       AND r.can_roll=1 AND coalesce(p.dummy,0)=0))
ORDER BY a.armor_name COLLATE NOCASE,a.armor_hash LIMIT :fetch OFFSET :offset
"""

_SETS = """
SELECT m.set_hash,m.set_name,b.pieces,b.perk_hash,b.perk_name,b.description
FROM banshee_membership m LEFT JOIN banshee_bonus b USING(set_hash)
WHERE m.armor_hash=? ORDER BY m.set_hash,b.pieces,b.perk_hash
"""

_STATS = """
SELECT i.stat_hash, json_extract(d.json,'$.displayProperties.name') AS stat_name,
       i.value,i.conditional
FROM banshee_investment i LEFT JOIN main.DestinyStatDefinition d
 ON d.id=((i.stat_hash+2147483648)&4294967295)-2147483648
WHERE i.item_hash=? ORDER BY i.position
"""

_EFFECTS = """
SELECT perk_index,perk_hash,perk_name,description,visibility,resolved
FROM banshee_item_perk WHERE item_hash=? ORDER BY perk_index
"""

# Paginate before resolving the effects of each plug. An unpopulated socket
# survives the left join when no source or plug filter was supplied.
_SOCKETS = """
SELECT s.block,s.slot,s.type_hash,s.visible,s.plug_sources,s.random_set,s.reusable_set,
       o.source,o.position,o.set_hash,o.can_roll,o.plug_hash,o.plug_name,o.plug_kind,
       o.category_hash,o.identifier,o.dummy,o.category_check,
       o.plug_description,o.energy_cost,o.energy_type_hash,o.insertion_rules,o.enabled_rules,
       (SELECT json_group_array(json_object('hash',c.socket_category_hash,'name',c.socket_category))
        FROM banshee_socket_category c WHERE c.item_hash=s.item_hash
        AND c.block=s.block AND c.slot=s.slot) AS categories,
       (SELECT json_group_array(json_object('perk_index',p.perk_index,'perk_hash',p.perk_hash,
           'perk_name',p.perk_name,'description',p.description,'visibility',p.visibility,
           'resolved',p.resolved)) FROM banshee_item_perk p WHERE p.item_hash=o.plug_hash) AS effects
FROM banshee_socket s LEFT JOIN banshee_option o
 ON o.item_hash=:id AND o.item_hash=s.item_hash AND o.block=s.block AND o.slot=s.slot
WHERE s.item_hash=:id AND (:source IS NULL OR o.source=:source)
 AND (:slot IS NULL OR s.slot=:slot)
 AND (:plug IS NULL OR o.plug_name=:plug COLLATE NOCASE)
 AND (:category IS NULL OR o.identifier=:category COLLATE NOCASE)
ORDER BY s.block,s.slot,o.source,o.position,o.plug_hash LIMIT :fetch OFFSET :offset
"""


def _number(value: str, low: int, high: int, label: str) -> int:
    if not value.isascii() or not value.isdecimal() or len(value) > 10 or not low <= int(value) <= high:
        raise ValueError(f"{label} must be an integer between {low} and {high}.")
    return int(value)


@dataclass(frozen=True)
class CatalogQuery:
    """Validate search and socket requests before accessing the cache."""
    item_hash: int | None
    params: dict
    armor: bool

    @classmethod
    def parse(cls, args: Mapping[str, str], item: str | None = None, *, armor=False) -> CatalogQuery:
        key = None if item is None else _number(item, 1, 0xFFFFFFFF, "item hash")
        if key is not None:
            fields = ("slot", "source", "plug", "category")
        elif armor:
            fields = ("name", "className", "slotName", "tier", "setName", "archetype")
        else:
            fields = ("name", "type", "damage", "perk", "perk2")
        if set(args).difference(fields, {"limit", "offset"}):
            raise ValueError("Unknown query parameter.")
        params = {field: None for field in fields}
        for field in fields:
            if field in args:
                value = args[field].strip()
                if not value or len(value) > 128:
                    raise ValueError(f"{field} must contain 1 to 128 characters.")
                params[field] = value
        if params.get("perk2") and not params["perk"]:
            raise ValueError("perk2 requires perk.")
        if params.get("slot") is not None:
            params["slot"] = _number(params["slot"], 0, 65535, "slot")
        if params.get("source") not in (None, "initial", "intrinsic", "inline", "random", "reusable"):
            raise ValueError("Invalid socket source.")
        params["offset"] = _number(args.get("offset", "0"), 0, 1000000, "offset")
        params["fetch"] = _number(args.get("limit", "50"), 1, 200, "limit") + 1
        params["id"] = key
        return cls(key, params, armor)

    def execute(self, conn: sqlite3.Connection) -> dict:
        cursor = conn.cursor()
        cursor.row_factory = sqlite3.Row
        result = {}
        sql = _ARMOR if self.armor else _SEARCH
        if self.item_hash is not None:
            key = (self.item_hash,)
            kind = "armor" if self.armor else "weapon"
            lookup = ("SELECT * FROM banshee_armor WHERE armor_hash=?" if self.armor else
                      "SELECT * FROM banshee_weapon WHERE weapon_hash=?")
            item = cursor.execute(lookup, key).fetchone()
            if item is None:
                raise KeyError("Equipment definition not found.")
            result[kind] = dict(item)
            result[kind + "Effects"] = [dict(r) for r in cursor.execute(_EFFECTS, key)]
            if self.armor:
                result["setBonuses"] = [dict(r) for r in cursor.execute(_SETS, key)]
            else:
                result["baseStats"] = _calculate(cursor, self.item_hash, [])
            result["investmentStats"] = [dict(r) for r in cursor.execute(_STATS, key)]
            sql = _SOCKETS
        rows = [dict(row) for row in cursor.execute(sql, self.params)]
        limit = self.params["fetch"] - 1
        result["nextOffset"] = self.params["offset"] + limit if len(rows) > limit else None
        result["rows"] = rows[:limit]
        if self.item_hash is not None:
            for row in result["rows"]:
                for field in ("effects", "categories", "insertion_rules", "enabled_rules"):
                    row[field] = json.loads(row[field] or "[]")
                row["investmentStats"] = [dict(r) for r in cursor.execute(_STATS, (row["plug_hash"],))]
        return result


def prepare(conn: sqlite3.Connection) -> None:
    """Install once on a fresh connection, rolling back partial TEMP objects."""
    script = Path(__file__).with_suffix(".sql").read_text(encoding="utf-8")
    try:
        conn.executescript(script)
    except sqlite3.Error:
        if conn.in_transaction:
            conn.rollback()
        raise

# Only the caller's explicit entry slots contribute. Duplicate source evidence
# validates once, while the same plug selected in different slots counts twice.
_ELIGIBLE = """
SELECT 1 FROM banshee_option
WHERE item_hash=? AND block='entry' AND slot=? AND plug_hash=?
  AND category_check='listed' AND coalesce(dummy,0)=0
  AND (source!='random' OR can_roll=1) LIMIT 1
"""

# Use integer interpolation and ties-to-even rounding. The manifest's display
# baseline stays separate so consumers can audit curve availability and caps.
_CALCULATE = """
WITH inputs(item_hash,base) AS (
 SELECT :weapon,1 UNION ALL SELECT value,0 FROM json_each(:plugs)
), totals AS (
 SELECT stat_hash,
        sum(CASE WHEN base AND conditional=0 THEN value END) AS base_raw,
        sum(CASE WHEN NOT base AND conditional=0 THEN value ELSE 0 END) AS modifier,
        sum(CASE WHEN conditional IS NOT 0 THEN 1 ELSE 0 END) AS excluded_count
 FROM inputs JOIN banshee_investment USING(item_hash)
 GROUP BY stat_hash
), keys AS (
 SELECT stat_hash FROM totals UNION
 SELECT stat_hash FROM banshee_display WHERE weapon_hash=:weapon
), stats AS (
 SELECT k.stat_hash, json_extract(d.json,'$.displayProperties.name') AS stat_name,
        w.stat_group_hash AS group_hash, b.display_value AS base_display,
        t.base_raw,coalesce(t.modifier,0) AS modifier,coalesce(t.excluded_count,0) AS excluded_count,
        t.base_raw+t.modifier AS raw_total
 FROM keys k JOIN banshee_weapon w ON w.weapon_hash=:weapon
 LEFT JOIN totals t USING(stat_hash)
 LEFT JOIN banshee_display b ON b.weapon_hash=:weapon AND b.stat_hash=k.stat_hash
 LEFT JOIN main.DestinyStatDefinition d ON d.id=((k.stat_hash+2147483648)&4294967295)-2147483648
), bounds AS (
 SELECT s.*,coalesce(max(p.raw) FILTER (WHERE p.raw<=raw_total),min(p.raw)) AS lo,
        coalesce(min(p.raw) FILTER (WHERE p.raw>=raw_total),max(p.raw)) AS hi
 FROM stats s LEFT JOIN banshee_curve p USING(group_hash,stat_hash)
 GROUP BY s.stat_hash
), segments AS (
 SELECT b.*,a.display AS start_value,hi-lo AS span,
        (hi-raw_total)*a.display+(raw_total-lo)*z.display AS numerator
 FROM bounds b LEFT JOIN banshee_curve a
 ON a.group_hash=b.group_hash AND a.stat_hash=b.stat_hash AND a.raw=lo
 LEFT JOIN banshee_curve z
 ON z.group_hash=b.group_hash AND z.stat_hash=b.stat_hash AND z.raw=hi
), rounded AS (
 SELECT *, abs(numerator)/span AS whole, 2*(abs(numerator)%span) AS twice_remainder
 FROM segments
)
SELECT stat_hash,stat_name,base_raw,base_display,modifier,raw_total,excluded_count,
       CASE WHEN raw_total IS NULL THEN 'missing_base'
            WHEN lo IS NULL THEN 'missing_curve'
            WHEN raw_total<lo OR raw_total>hi THEN 'clamped'
            ELSE 'scaled' END AS scaling,
       CASE WHEN raw_total IS NULL OR lo IS NULL THEN CASE WHEN modifier=0 THEN base_display END
            WHEN span=0 THEN start_value
            ELSE (CASE WHEN numerator<0 THEN -1 ELSE 1 END) *
              (whole + (twice_remainder>span OR (twice_remainder=span AND whole%2=1)))
       END AS display_value
FROM rounded ORDER BY stat_hash
"""


def _calculate(cursor, weapon, plugs):
    return [dict(r) for r in cursor.execute(_CALCULATE, {"weapon": weapon, "plugs": json.dumps(plugs)})]


class InvalidRoll(ValueError):
    """A selected plug is not eligible for its requested socket."""


@dataclass(frozen=True)
class WeaponStatQuery:
    weapon: int
    selections: tuple[tuple[int, int], ...]

    @classmethod
    def parse(cls, args):
        if set(args) - {"weaponHash", "selections"}:
            raise ValueError
        weapon = args["weaponHash"]
        choices = args.get("selections", [])
        if type(weapon) is not int or not 1 <= weapon <= 0xFFFFFFFF:
            raise ValueError
        if not isinstance(choices, list) or len(choices) > 64:
            raise ValueError
        slots = {}
        for choice in choices:
            if not isinstance(choice, dict) or set(choice) != {"slot", "plugHash"}:
                raise ValueError
            slot, plug = choice["slot"], choice["plugHash"]
            if type(slot) is not int or not 0 <= slot <= 65535 or slot in slots:
                raise ValueError
            if type(plug) is not int or not 1 <= plug <= 0xFFFFFFFF:
                raise ValueError
            slots[slot] = plug
        return cls(weapon, tuple(sorted(slots.items())))

    def execute(self, conn):
        cursor = conn.cursor()
        cursor.row_factory = sqlite3.Row
        item = cursor.execute("SELECT * FROM banshee_weapon WHERE weapon_hash=?", (self.weapon,)).fetchone()
        if item is None:
            raise KeyError("Unknown weapon")
        chosen = []
        for slot, plug in self.selections:
            if not cursor.execute(_ELIGIBLE, (self.weapon, slot, plug)).fetchone():
                raise InvalidRoll(f"Plug {plug} is not an eligible option for slot {slot}.")
            name = cursor.execute("SELECT plug_name FROM banshee_plug WHERE plug_hash=?", (plug,)).fetchone()[0]
            chosen.append({"slot": slot, "plug_hash": plug, "plug_name": name,
                           "investmentStats": [dict(r) for r in cursor.execute(_STATS, (plug,))]})
        return {"weapon": dict(item), "selections": chosen,
                "stats": _calculate(cursor, self.weapon, [plug for _, plug in self.selections]),
                "basis": "Base plus explicit entry slots only. Conditional and unknown activation excluded."}
