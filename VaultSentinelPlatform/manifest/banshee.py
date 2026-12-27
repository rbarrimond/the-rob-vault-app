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
       (SELECT json_group_array(json_object('hash',c.socket_category_hash,'name',c.socket_category))
        FROM banshee_socket_category c WHERE c.weapon_hash=s.weapon_hash
        AND c.block=s.block AND c.slot=s.slot) AS categories,
       (SELECT json_group_array(json_object('perk_index',p.perk_index,'perk_hash',p.perk_hash,
           'perk_name',p.perk_name,'description',p.description,'visibility',p.visibility,
           'resolved',p.resolved)) FROM banshee_item_perk p WHERE p.item_hash=o.plug_hash) AS effects
FROM banshee_socket s LEFT JOIN banshee_option o
 ON o.weapon_hash=:id AND o.weapon_hash=s.weapon_hash AND o.block=s.block AND o.slot=s.slot
WHERE s.weapon_hash=:id AND (:source IS NULL OR o.source=:source)
 AND (:slot IS NULL OR s.slot=:slot)
 AND (:plug IS NULL OR o.plug_name=:plug COLLATE NOCASE)
ORDER BY s.block,s.slot,o.source,o.position,o.plug_hash LIMIT :fetch OFFSET :offset
"""


def _number(value: str, low: int, high: int, label: str) -> int:
    if not value.isascii() or not value.isdecimal() or len(value) > 10 or not low <= int(value) <= high:
        raise ValueError(f"{label} must be an integer between {low} and {high}.")
    return int(value)


@dataclass(frozen=True)
class WeaponQuery:
    """Parse the two public operations before loading the manifest."""
    weapon_hash: int | None
    params: dict

    @classmethod
    def parse(cls, args: Mapping[str, str], weapon: str | None = None) -> WeaponQuery:
        key = None if weapon is None else _number(weapon, 1, 0xFFFFFFFF, "weaponHash")
        fields = ("name", "type", "damage", "perk", "perk2") if key is None else ("slot", "source", "plug")
        if set(args).difference(fields, {"limit", "offset", "code"}):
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
        return cls(key, params)

    def execute(self, conn: sqlite3.Connection) -> dict:
        cursor = conn.cursor()
        cursor.row_factory = sqlite3.Row
        result = {}
        if self.weapon_hash is not None:
            weapon = cursor.execute("SELECT * FROM banshee_weapon WHERE weapon_hash=?",
                                    (self.weapon_hash,)).fetchone()
            if weapon is None:
                raise KeyError("Weapon definition not found.")
            result["weapon"] = dict(weapon)
            result["weaponEffects"] = [dict(r) for r in cursor.execute(_EFFECTS, (self.weapon_hash,))]
        sql = _SEARCH if self.weapon_hash is None else _SOCKETS
        rows = [dict(row) for row in cursor.execute(sql, self.params)]
        limit = self.params["fetch"] - 1
        result["nextOffset"] = self.params["offset"] + limit if len(rows) > limit else None
        result["rows"] = rows[:limit]
        if self.weapon_hash is not None:
            for row in result["rows"]:
                for field in ("effects", "categories"):
                    row[field] = json.loads(row[field])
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
