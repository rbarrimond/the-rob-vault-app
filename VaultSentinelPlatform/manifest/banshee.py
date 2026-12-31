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
_SOCKET_FIELDS = """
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
"""
_SOCKET_FROM = """
FROM banshee_socket s LEFT JOIN banshee_option o
 ON o.item_hash=:id AND o.item_hash=s.item_hash AND o.block=s.block AND o.slot=s.slot
WHERE s.item_hash=:id AND (:source IS NULL OR o.source=:source)
 AND (:slot IS NULL OR s.slot=:slot)
 AND (:plug IS NULL OR o.plug_name=:plug COLLATE NOCASE)
 AND (:category IS NULL OR o.identifier=:category COLLATE NOCASE)
"""
_SOCKETS = _SOCKET_FIELDS + _SOCKET_FROM + """
ORDER BY s.block,s.slot,o.source,o.position,o.plug_hash LIMIT :fetch OFFSET :offset
"""

# Collapse repeated sources before pagination. No rule, stat or category expansion.
_COMPACT = """
SELECT s.block,s.slot,o.plug_hash,o.plug_name,json_group_array(DISTINCT o.source) AS sources
""" + _SOCKET_FROM + """
GROUP BY s.block,s.slot,o.plug_hash,o.plug_name
ORDER BY s.block,s.slot,o.plug_hash LIMIT :fetch OFFSET :offset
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
    detail: str = "full"

    @classmethod
    def parse(cls, args: Mapping[str, str], item: str | None = None, *, armor=False) -> CatalogQuery:
        args = dict(args)
        detail = args.pop("detail", "full") if item is not None else "full"
        if detail not in ("summary", "analysis", "full"):
            raise ValueError("Unknown socket detail.")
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
        return cls(key, params, armor, detail)

    def _compact(self, cursor, kind, item):
        limit = self.params["fetch"] - 1
        rows = [dict(row) for row in cursor.execute(_COMPACT, self.params)]
        result = {
            "detail": self.detail,
            kind: dict(item),
            "rows": rows[:limit],
            "nextOffset": self.params["offset"] + limit if len(rows) > limit else None,
        }
        for row in result["rows"]:
            row["sources"] = sorted(s for s in json.loads(row["sources"]) if s is not None)
        if self.detail == "analysis":
            result[kind + "Effects"] = [dict(r) for r in cursor.execute(_EFFECTS, (self.item_hash,))]
            if self.armor:
                result["setBonuses"] = [dict(r) for r in cursor.execute(_SETS, (self.item_hash,))]
            hashes = sorted({r["plug_hash"] for r in result["rows"] if r["plug_hash"]})
            evidence = {}
            for row in cursor.execute("""
                SELECT h.value AS plug_hash,p.plug_description,e.perk_hash,e.perk_name,
                       nullif(e.description,p.plug_description) AS description,e.visibility,e.resolved
                FROM json_each(?) h LEFT JOIN banshee_plug p ON p.plug_hash=h.value
                LEFT JOIN banshee_item_perk e ON e.item_hash=h.value
                ORDER BY h.value,e.perk_index""", (json.dumps(hashes),)):
                effect = dict(row)
                key = str(effect.pop("plug_hash"))
                entry = evidence.setdefault(key, {"description": effect.pop("plug_description"), "effects": []})
                if effect["perk_hash"] is not None:
                    entry["effects"].append(effect)
            result["evidence"] = evidence
        return result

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
            if self.detail != "full":
                return self._compact(cursor, kind, item)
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
), investments AS (
 SELECT base,i.stat_hash,i.value,
        CASE WHEN i.conditional=0 THEN 1
             WHEN NOT base AND i.item_hash=:intrinsic AND i.conditional=1 AND i.value=2
              AND EXISTS (SELECT 1 FROM banshee_display d
                          WHERE d.weapon_hash=:weapon AND d.stat_hash=i.stat_hash)
             THEN 1 ELSE 0 END AS active,
        i.item_hash AS source_hash
 FROM inputs JOIN banshee_investment i USING(item_hash)
), totals AS (
 SELECT stat_hash,
        sum(CASE WHEN base AND active THEN value END) AS base_raw,
        sum(CASE WHEN NOT base AND active THEN value ELSE 0 END) AS modifier,
        max(base) AS has_base,
        max(CASE WHEN stat_hash=3736848092 AND NOT base AND active THEN EXISTS (
            SELECT 1 FROM banshee_plug WHERE plug_hash=source_hash AND identifier='guards'
        ) ELSE 0 END) AS has_guard,
        sum(1-active) AS excluded_count
 FROM investments
 GROUP BY stat_hash
), keys AS (
 SELECT stat_hash FROM totals UNION
 SELECT stat_hash FROM banshee_display WHERE weapon_hash=:weapon
), stats AS (
 SELECT k.stat_hash, json_extract(d.json,'$.displayProperties.name') AS stat_name,
        w.stat_group_hash AS group_hash, b.display_value AS base_display,
        t.base_raw,coalesce(t.modifier,0) AS modifier,coalesce(t.excluded_count,0) AS excluded_count,
        -- Some swords publish Guard Endurance only on the installed guard.
        CASE WHEN w.subtype=18 AND t.has_guard AND NOT t.has_base AND b.stat_hash IS NULL
             THEN t.modifier ELSE t.base_raw+t.modifier END AS raw_total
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


def _calculate(cursor, weapon, plugs, intrinsic=None):
    params = {"weapon": weapon, "plugs": json.dumps(plugs), "intrinsic": intrinsic}
    return [dict(r) for r in cursor.execute(_CALCULATE, params)]


class InvalidRoll(ValueError):
    """A selected plug is not eligible for its requested socket."""


@dataclass(frozen=True)
class WeaponStatQuery:
    weapon: int
    selections: tuple[tuple[int, int], ...]
    snapshot: EquippedSnapshot | None = None

    @classmethod
    def parse(cls, args):
        mode = args.get("mode", "theoretical")
        if mode == "equipped":
            if set(args) != {"mode", "weaponHash", "instance"}:
                raise ValueError
            snapshot = EquippedSnapshot.parse(args["instance"], args["weaponHash"])
            return cls(args["weaponHash"], snapshot.enabled, snapshot)
        if mode != "theoretical" or set(args) - {"weaponHash", "selections", "mode"}:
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
        if self.snapshot:
            return _equipped(cursor, dict(item), self.snapshot)
        chosen = []
        for slot, plug in self.selections:
            if not cursor.execute(_ELIGIBLE, (self.weapon, slot, plug)).fetchone():
                raise InvalidRoll(f"Plug {plug} is not an eligible option for slot {slot}.")
            chosen.append(_selection(cursor, slot, plug))
        return {"weapon": dict(item), "selections": chosen, "mode": "theoretical",
                "stats": _calculate(cursor, self.weapon, [plug for _, plug in self.selections]),
                "basis": "Base plus explicit entry slots only. Conditional and unknown activation excluded."}


def _selection(cursor, slot, plug):
    name = cursor.execute("SELECT plug_name FROM banshee_plug WHERE plug_hash=?", (plug,)).fetchone()[0]
    return {"slot": slot, "plug_hash": plug, "plug_name": name,
            "investmentStats": [dict(r) for r in cursor.execute(_STATS, (plug,))]}


@dataclass(frozen=True)
class EquippedSnapshot:
    """Bounded caller evidence. Do not retain instance IDs or arbitrary item data."""
    enabled: tuple[tuple[int, int], ...]
    disabled: tuple[int, ...]
    observed: dict[str, int]
    weapon_level: int | None

    @classmethod
    def parse(cls, data, weapon):
        if not isinstance(data, dict) or set(data) - {"weaponLevel"} != {
                "itemHash", "itemInstanceId", "sockets", "stats"}:
            raise ValueError
        level = data.get("weaponLevel")
        if "weaponLevel" in data and (type(level) is not int or not 1 <= level <= 0xFFFFFFFF):
            raise ValueError
        if (type(weapon) is not int or not 1 <= weapon <= 0xFFFFFFFF
                or type(data["itemHash"]) is not int or data["itemHash"] != weapon):
            raise ValueError
        iid = data["itemInstanceId"]
        if (not isinstance(iid, str) or not 1 <= len(iid) <= 20 or not iid.isascii()
                or not iid.isdecimal() or not 0 < int(iid) < 2**64):
            raise ValueError
        stats, sockets = data["stats"], data["sockets"]
        if not isinstance(stats, dict) or not 1 <= len(stats) <= 64:
            raise ValueError
        if any(not isinstance(k, str) or not 1 <= len(k) <= 128 or type(v) is not int
               or not -100000 <= v <= 100000 for k, v in stats.items()):
            raise ValueError
        if not isinstance(sockets, list) or not 1 <= len(sockets) <= 64:
            raise ValueError
        slots = {}
        for row in sockets:
            if (not isinstance(row, dict) or "plugHash" not in row
                    or set(row) - {"socketIndex", "plugHash", "enabled", "plug"}):
                raise ValueError
            slot, plug, enabled = row.get("socketIndex"), row.get("plugHash"), row.get("enabled")
            if type(slot) is not int or not 0 <= slot <= 65535 or slot in slots or type(enabled) is not bool:
                raise ValueError
            if plug is not None and (type(plug) is not int or not 0 <= plug <= 0xFFFFFFFF):
                raise ValueError
            if enabled and not plug:
                raise ValueError
            slots[slot] = plug if enabled else None
        active = tuple(sorted((k, v) for k, v in slots.items() if v))
        if not active:
            raise ValueError
        return cls(active, tuple(sorted(k for k, v in slots.items() if not v)), stats.copy(), level)


# Require a shared plug pool AND identical non-empty perk sets. A matching
# display name or category alone is insufficient for an unlisted frame.
_VARIANT = """
SELECT min(a.set_hash) AS family
FROM banshee_plug original JOIN banshee_plug variant
 ON original.identifier='intrinsics' AND variant.identifier=original.identifier
 AND variant.category_hash=original.category_hash AND variant.plug_name=original.plug_name
JOIN banshee_pool a ON a.plug_hash=original.plug_hash
JOIN banshee_pool b ON b.set_hash=a.set_hash AND b.plug_hash=variant.plug_hash
WHERE original.plug_hash=:initial AND variant.plug_hash=:plug
 AND EXISTS (SELECT 1 FROM banshee_item_perk WHERE item_hash=:initial AND resolved=1)
 AND NOT EXISTS (SELECT perk_hash FROM banshee_item_perk WHERE item_hash=:initial
                 EXCEPT SELECT perk_hash FROM banshee_item_perk WHERE item_hash=:plug)
 AND NOT EXISTS (SELECT perk_hash FROM banshee_item_perk WHERE item_hash=:plug
                 EXCEPT SELECT perk_hash FROM banshee_item_perk WHERE item_hash=:initial)
"""

_COMPATIBLE = """
SELECT s.initial_hash,p.identifier,p.plug_name,p.dummy FROM banshee_socket s
JOIN banshee_plug p ON p.plug_hash=?
JOIN banshee_whitelist w ON w.type_hash=s.type_hash
 AND w.category_hash=p.category_hash AND w.identifier=p.identifier
WHERE s.item_hash=? AND s.block='entry' AND s.slot=?
"""

# Weapon Cosmetics (2048875504) can include dummy defaults like Default Ornament.
# Require explicit socket evidence even when the category whitelist matches.
_COSMETIC_DEFAULT = """
SELECT 1 FROM banshee_option o
JOIN banshee_socket_category c USING(item_hash,block,slot)
WHERE o.item_hash=? AND o.block='entry' AND o.slot=? AND o.plug_hash=?
 AND c.socket_category_hash=2048875504 AND o.dummy=1
 AND o.source IN ('initial','inline','reusable')
 AND NOT EXISTS (SELECT 1 FROM banshee_item_perk WHERE item_hash=o.plug_hash)
LIMIT 1
"""

# Enhancement sockets themselves also carry conditional investments. Their
# presence signals enhancement, never a reason to add those investments.
_ENHANCEMENTS = {2728416796: 3, 2728416797: 2, 2728416798: 1}
_MARKERS = {"v400.plugs.weapons.masterworks", "crafting.plugs.frame_identifiers"}


def _equipped(cursor, weapon, snapshot):
    key = weapon["weapon_hash"]
    slots = {r[0] for r in cursor.execute(
        "SELECT slot FROM banshee_socket WHERE item_hash=? AND block='entry'", (key,))}
    if slots != set(snapshot.disabled).union(slot for slot, _ in snapshot.enabled):
        raise InvalidRoll("Supply the complete socket list for this weapon, including disabled slots.")

    chosen = []
    tier = None
    frame = None
    for slot, plug in snapshot.enabled:
        info = cursor.execute(_COMPATIBLE, (plug, key, slot)).fetchone()
        if not info:
            raise InvalidRoll(f"Plug {plug} is incompatible with slot {slot}.")
        row = _selection(cursor, slot, plug)
        category = info["identifier"]
        row.update(category=category, evidence="catalog")
        if info["dummy"]:
            if row["investmentStats"] or not cursor.execute(_COSMETIC_DEFAULT, (key, slot, plug)).fetchone():
                raise InvalidRoll(f"Plug {plug} is incompatible with slot {slot}.")
            row["evidence"] = "statless_cosmetic"
        elif cursor.execute(_ELIGIBLE, (key, slot, plug)).fetchone():
            if category == "crafting.plugs.weapons.mods.enhancers" and plug in _ENHANCEMENTS:
                tier = _ENHANCEMENTS[plug]
        elif category in _MARKERS and not info["plug_name"] and not row["investmentStats"]:
            row["evidence"] = "statless_marker"
        elif slot == 0 and category == "intrinsics" and plug != info["initial_hash"]:
            family = cursor.execute(_VARIANT, {"initial": info["initial_hash"], "plug": plug}).fetchone()[0]
            if family is None:
                raise InvalidRoll("Equipped intrinsic does not match the weapon's frame family.")
            row.update(evidence="instance_variant", familySetHash=family, originalHash=info["initial_hash"])
        else:
            raise InvalidRoll(f"Plug {plug} is not an eligible option for slot {slot}.")
        if slot == 0 and category == "intrinsics":
            frame = row
        chosen.append(row)

    if frame and frame["evidence"] == "instance_variant" and not tier:
        raise InvalidRoll("Unlisted intrinsic requires an enabled catalog enhancement plug.")

    prediction = _level_prediction(weapon, tier, snapshot.weapon_level)
    plugs = [row["plug_hash"] for row in chosen]
    baseline = _calculate(cursor, key, plugs)
    stats, activation, evidence = baseline, "unresolved", []
    if frame and tier:
        stats, activation, evidence = _resolve_frame(
            cursor, key, frame, plugs, baseline, snapshot.observed)
    displayed = {s["stat_hash"] for s in stats if s["base_display"] is not None}
    for row in chosen:
        for mod in row["investmentStats"]:
            if mod["conditional"] == 0:
                continue
            if row is frame and mod["conditional"] == 1 and mod["value"] == 2:
                mod["activation"] = activation if mod["stat_hash"] in displayed else "not_applicable"
            elif mod["conditional"] == 1 and row["category"] == "frames":
                mod["activation"] = "runtime_excluded"
            else:
                mod["activation"] = "unresolved"

    compared = {}
    for stat in stats:
        name = stat["stat_name"]
        if name in snapshot.observed and stat["display_value"] is not None:
            compared[name] = stat["display_value"] - snapshot.observed[name]
    if not compared:
        raise InvalidRoll("No comparable displayed stats in this snapshot.")
    return {"mode": "equipped", "weapon": weapon, "selections": chosen, "stats": stats,
            "basis": "Caller-supplied snapshot. Intrinsic bonus inferred only from consistent display evidence.",
            "disabledSlots": list(snapshot.disabled), "intrinsicBonus": activation,
            "intrinsicComparisons": evidence, "enhancementTier": tier, "levelHypothesis": prediction,
            "displayDeltas": compared, "uncompared": sorted(snapshot.observed.keys() - compared.keys())}


def _level_prediction(weapon, tier, level):
    """Hypothesis from Enhancement 3 samples. Never use it to select the displayed stats."""
    if tier != 3 or level is None:
        return None
    adept = (weapon["weapon_name"] or "").endswith(" (Adept)")
    return {"weaponLevel": level, "adeptName": adept, "predictedActive": adept or level >= 20}


def _resolve_frame(cursor, key, frame, plugs, baseline, observed):
    """Compare two whole configurations. Never copy observed values into stats."""
    mods = frame["investmentStats"]
    primary = [m for m in mods if m["conditional"] == 0 and m["value"] == 10]
    if frame["evidence"] == "instance_variant":
        if len(primary) != 1:
            raise InvalidRoll("The intrinsic lacks a unique primary +10 modifier.")
        stat = next(s for s in baseline if s["stat_hash"] == primary[0]["stat_hash"])
        name, expected = stat["stat_name"], stat["display_value"]
        if expected is None or observed.get(name) != expected:
            raise InvalidRoll(f"Unconfirmed intrinsic. {name} calculated {expected}, "
                              f"observed {observed.get(name)}. Check conditional effects.")
    if len(primary) != 1 or not any(m["conditional"] == 1 and m["value"] == 2 for m in mods):
        return baseline, "unresolved", []
    candidate = _calculate(cursor, key, plugs, frame["plug_hash"])
    # A cap or a flat interpolation segment can hide a raw increase. Only
    # visible differences can distinguish the two hypotheses.
    evidence = [{"statHash": a["stat_hash"], "name": a["stat_name"],
                 "withoutBonus": a["display_value"], "withBonus": b["display_value"],
                 "observed": observed.get(a["stat_name"])}
                for a, b in zip(baseline, candidate, strict=True) if a["modifier"] != b["modifier"]]
    changed = [e for e in evidence if e["withoutBonus"] != e["withBonus"]]
    if changed and all(e["observed"] is not None and e["withoutBonus"] is not None
                       and e["withBonus"] is not None for e in changed):
        if all(e["observed"] == e["withBonus"] for e in changed):
            return candidate, "inferred_active", evidence
        if all(e["observed"] == e["withoutBonus"] for e in changed):
            return baseline, "inferred_inactive", evidence
    return baseline, "unresolved", evidence
