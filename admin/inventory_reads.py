"""Client example for Destiny2MCP. Supply call(tool_name, arguments) returning decoded JSON.

This module runs outside the Function App. It neither handles credentials nor
persists responses. Read only the instances needed for a comparison.
"""
from collections.abc import Callable

Call = Callable[[str, dict], dict | list]


def inventory(call: Call, query: str, splits=("primary", "special", "heavy", "hunter", "titan", "exotic", "locked")):
    """Partition a capped search by complementary filters. Never return a partial list."""
    result = call("search_inventory", {"query": query, "limit": 200})
    items = result["items"]
    if len(items) == result["count"] == result["total"]:
        return items
    if len(items) != result["count"] or not splits:
        raise ValueError("Incomplete inventory. Narrow the search and retry.")
    term, *rest = splits
    rows = inventory(call, f"{query} is:{term}", rest)
    rows += inventory(call, f"{query} -is:{term}", rest)
    ids = [row["itemInstanceId"] for row in rows if row.get("itemInstanceId")]
    if len(rows) != result["total"] or len(ids) != len(set(ids)):
        raise ValueError("Inventory changed during the search. Restart the comparison.")
    return rows


def characters(call: Call):
    """Keep equipped and carried gear separate even for characters of the same class."""
    profiles = call("get_profile", {})["characters"]
    result = {}
    for profile in profiles:
        cid = profile["characterId"]
        character = call("get_character", {"character_id": cid})
        if character["power"] != profile["power"]:
            raise ValueError("Character power changed. Restart the comparison.")
        result[cid] = {**character, "carried": []}
    for item in inventory(call, "is:oncharacter -is:equipped"):
        result[item["characterId"]]["carried"].append(item)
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
