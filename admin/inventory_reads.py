"""Client example for Destiny2MCP. Supply call(tool_name, arguments) returning decoded JSON.

This module runs outside the Function App. It neither handles credentials nor
persists responses. Read only the instances needed for a comparison.
"""
from collections.abc import Callable, Iterable

Call = Callable[[str, dict], dict | list]


def _check_instances(items: Iterable[dict]):
    """Stack rows may repeat. A particular gear instance can occupy only one location."""
    seen = set()
    for item in items:
        key = item.get("itemInstanceId")
        if key is None:
            continue
        if not isinstance(key, str) or not key:
            raise ValueError("Expected an exact string instance ID.")
        if key in seen:
            raise ValueError("Inventory changed during the search. Restart the comparison.")
        seen.add(key)


def inventory(call: Call, query: str, splits=("primary", "special", "heavy", "hunter", "titan", "exotic", "locked")):
    """Partition a capped search by complementary filters and reject inconsistent results."""
    result = call("search_inventory", {"query": query, "limit": 200})
    items = result["items"]
    total = result["total"]
    if len(items) != result["count"] or len(items) > total:
        raise ValueError("Inconsistent inventory counts. Restart the comparison.")
    if len(items) < total:
        if not splits:
            raise ValueError("Incomplete inventory. Narrow the search and retry.")
        term, *rest = splits
        rows = inventory(call, f"{query} is:{term}", rest) + inventory(call, f"{query} -is:{term}", rest)
        # A replacement can leave the count unchanged while losing a previously seen instance.
        returned = {row.get("itemInstanceId") for row in rows}
        if len(rows) != total or any(i.get("itemInstanceId") and i["itemInstanceId"] not in returned for i in items):
            raise ValueError("Inventory changed during the search. Restart the comparison.")
        items = rows
    _check_instances(items)
    return items


def characters(call: Call):
    """Keep equipped and carried gear separate even for characters of the same class."""
    profiles = call("get_profile", {})["characters"]
    result = {}
    for profile in profiles:
        cid = profile["characterId"]
        character = call("get_character", {"character_id": cid})
        if cid in result or character["power"] != profile["power"] or character["class"] != profile["class"]:
            raise ValueError("Character profile changed. Restart the comparison.")
        result[cid] = {**character, "carried": []}
    for item in inventory(call, "is:oncharacter -is:equipped"):
        if item.get("characterId") not in result:
            raise ValueError("Unknown character. Restart the comparison.")
        result[item["characterId"]]["carried"].append(item)
    _check_instances(item for row in result.values() for group in ("equipped", "carried") for item in row[group])
    return result


def details(call: Call, items: list[dict]):
    """Return successful instance details keyed by ID. Missing entries remain unknown."""
    ids = list(dict.fromkeys(i["itemInstanceId"] for i in items if i.get("itemInstanceId")))
    result = {}
    for start in range(0, len(ids), 15):
        batch = ids[start:start + 15]
        for row in call("get_item_details", {"item_instance_ids": batch}):
            key = row["itemInstanceId"]
            if key in batch and "error" not in row:
                result[key] = row
    return result
