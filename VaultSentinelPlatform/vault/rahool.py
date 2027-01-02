"""Search prepared inventory and vendor snapshots shared between workers."""
import os
import threading
import time
import hashlib
import json
import re
from datetime import datetime, timezone

import requests
from azure.core.exceptions import AzureError

from VaultSentinelPlatform.bungie.session_manager import BungieSessionManager
from VaultSentinelPlatform.exceptions import DependencyUnavailableError
from VaultSentinelPlatform.manifest.cache import ManifestCache

from . import operations, polling

_lock = threading.Lock()
_snapshot = None
_COMPONENTS = "102,103,200,201,204,205,206,300,304,305,310"
_ITEM_COMPONENTS = "301,302,308,309"
_PLUG_CATEGORIES = {"armorArchetype": "armor_archetypes",
                    "tuning": "core.gear_systems.armor_tiering.plugs.tuning.mods"}
_INTERNAL_ITEM_FIELDS = {"commonData", "instanceData"}
_DEFINITION_TABLES = {
    "items": "DestinyInventoryItemDefinition",
    "vendors": "DestinyVendorDefinition",
    "stats": "DestinyStatDefinition",
    "loadoutNames": "DestinyLoadoutNameDefinition",
}


def _request(member, path, components):
    manager = BungieSessionManager.instance()
    session = manager.valid_session()
    if str(session["membership_id"]) != member or not session["access_token"]:
        raise ValueError("Linked membership unavailable")
    url = f"{manager.api_base}/Destiny2/{session['membership_type']}/Profile/{member}/{path}"
    response = requests.get(url, params={"components": components},
                            headers={"X-API-Key": manager.api_key,
                                     "Authorization": "Bearer " + session["access_token"]},
                            timeout=manager.timeout)
    response.raise_for_status()
    body = response.json()
    if body["ErrorCode"] != 1:
        raise ValueError("Profile unavailable")
    return body["Response"]


def download(member):
    return _request(member, "", _COMPONENTS)


def _fetch(member, resource, previous):
    if resource == "profile":
        profile = download(member)
        rows = _inventory_rows(profile)
        activities = profile.get("characterActivities", {}).get("data") or {}
        metadata = {"playing": any(row.get("currentActivityHash") for row in activities.values()),
                    "characterIds": list(profile["characterInventories"]["data"]),
                    "sourceMintedAt": profile.get("responseMintedTimestamp")}
        profile_data = _profile_data(profile)
        hashes = _inventory_hashes(rows)
        hashes["items"].update(str(row["itemHash"]) for row in profile_data["currencies"] or [])
        hashes["loadoutNames"] = {str(slot["nameHash"])
                                  for slots in (profile_data["loadouts"] or {}).values()
                                  for slot in slots if slot.get("nameHash")}
    else:
        checked = time.time()
        result = _request(member, f"Character/{resource}/Vendors/", "400,402")
        rows = _vendor_rows(result)
        metadata = {"expires": polling.vendor_expiry(result, checked)}
        hashes = _vendor_hashes(rows)

    with ManifestCache.instance().definition_snapshot() as (manifest_version, service):
        saved = previous["definitions"] if previous and previous["manifestVersion"] == manifest_version else {}
        definitions = {
            kind: _resolve(service, kind, values, saved.get(kind, {}))
            for kind, values in hashes.items()
        }

    data = {"manifestVersion": manifest_version, "rows": rows, "definitions": definitions}
    if resource == "profile":
        data["profile"] = profile_data
    if previous and all(previous.get(key) == value for key, value in data.items()):
        version = previous["snapshot"]
    else:
        payload = json.dumps([member, resource, data], sort_keys=True, separators=(",", ":"))
        version = hashlib.sha256(payload.encode()).hexdigest()
    return {**data, **metadata, "snapshot": version}


def _resolve(service, kind, hashes, saved):
    missing = sorted(hashes.difference(saved), key=int)
    found = service.resolve_many(missing, _DEFINITION_TABLES[kind]) if missing else {}
    resolved = {key: saved[key] for key in hashes if key in saved}
    for key in missing:
        definition = found.get(key) or {}
        display = definition.get("displayProperties") or {}
        if kind == "items":
            value = {k: v for k, v in {
                "itemName": display.get("name"),
                "itemType": definition.get("itemTypeDisplayName"),
                "tier": (definition.get("inventory") or {}).get("tierTypeName"),
                "plugCategory": (definition.get("plug") or {}).get("plugCategoryIdentifier"),
            }.items() if v}
        elif kind == "loadoutNames":
            value = definition.get("name")
        else:
            value = display.get("name")
        # Remember missing definitions until the manifest changes too.
        resolved[key] = value
    return resolved


def _touch(member):
    if os.getenv("AZURE_STORAGE_CONNECTION_STRING"):
        polling.touch(member)


def _read(member, resource, refresh, previous=None):
    if os.getenv("AZURE_STORAGE_CONNECTION_STRING"):
        result, checked = polling.shared(
            member, resource, lambda saved: _fetch(member, resource, saved), force=refresh)
        return result, time.monotonic() - max(0, time.time() - checked)
    return _fetch(member, resource, previous), time.monotonic()


def poll():
    member = os.environ["RAHOOL_MEMBERSHIP_ID"]
    data = polling.tick(member, _fetch)
    if data and operations.enabled():
        operations.project(data, operations.receipts(member))


def _component(profile, key):
    """A missing, disabled or redacted component is unknown, not empty."""
    part = profile.get(key)
    if not isinstance(part, dict) or part.get("disabled") or part.get("data") is None:
        return None
    return part["data"]


def _profile_data(profile):
    currency_data = _component(profile, "profileCurrencies")
    currencies = None if currency_data is None else [
        dict(itemHash=item["itemHash"], instanceId=None, location="currency",
             characterId=None, bucketHash=item.get("bucketHash"),
             quantity=item["quantity"], state=item.get("state", 0), power=None,
             stats={}, sockets=[], reusablePlugs={})
        for item in currency_data["items"]
    ]
    character_data = _component(profile, "characters")
    characters = None if character_data is None else [
        dict(characterId=character, **{
            key: value for key, value in state.items()
            if key in ("classType", "classHash", "raceType", "raceHash",
                       "genderType", "genderHash", "light", "stats",
                       "dateLastPlayed", "minutesPlayedTotal", "emblemHash")
        })
        for character, state in sorted(character_data.items())
    ]
    loadout_data = _component(profile, "characterLoadouts")
    loadouts = None if loadout_data is None else {
        character: state["loadouts"] for character, state in sorted(loadout_data.items())
    }
    return dict(currencies=currencies, characters=characters, loadouts=loadouts)


def profile(characterId=None, currencyHash=None, includeLoadouts=False,
            refresh=False, snapshot=None):
    """Read profile components from the exact inventory snapshot; never re-fetch per component."""
    data, _, saved, version, freshness, _ = _inventory_view(refresh)
    if snapshot and version != snapshot:
        return {"restart": True, "snapshot": version}
    cached = data["profile"]
    currencies = cached["currencies"]
    characters = cached["characters"]
    result = dict(snapshot=version, manifestVersion=data["manifestVersion"],
                  **freshness,
                  currencies=None if currencies is None else [
                      _inventory_row(row, data["definitions"], False) for row in currencies
                      if currencyHash is None or row["itemHash"] == currencyHash
                  ],
                  characters=None if characters is None else [
                      dict(row, className={0: "Titan", 1: "Hunter", 2: "Warlock"}.get(row.get("classType")))
                      for row in characters if characterId is None or row["characterId"] == characterId
                  ])
    if includeLoadouts:
        loadouts = None if cached["loadouts"] is None else {
            character: state["loadouts"] for character, state in saved.items()
        }
        names = data["definitions"]["loadoutNames"]
        def slot_name(slot):
            name_hash = slot.get("nameHash")
            if not name_hash or str(name_hash) in names:
                return names.get(str(name_hash))
            definition = ManifestCache.instance().resolve_exact(name_hash, "DestinyLoadoutNameDefinition")
            return (definition or {}).get("name")

        result["loadouts"] = None if loadouts is None else {
            character: [
                dict(slot, loadoutIndex=index, name=slot_name(slot),
                     empty=not any(str(item.get("itemInstanceId") or "0") != "0"
                                   for item in slot.get("items", [])))
                for index, slot in enumerate(slots)
            ] for character, slots in loadouts.items()
            if characterId is None or character == characterId
        }
    return result


def _inventory_rows(profile):
    parts = profile["itemComponents"]
    instances, stats, sockets, options = [
        parts[key]["data"] for key in ("instances", "stats", "sockets", "reusablePlugs")]
    rows = []
    seen = set()
    groups = [("profile", None, profile["profileInventory"]["data"])]
    for key, location in (("characterInventories", "carried"), ("characterEquipment", "equipped")):
        for character, inventory in profile[key]["data"].items():
            groups.append((location, character, inventory))
    for location, character, inventory in groups:
        for item in inventory["items"]:
            iid = item.get("itemInstanceId")
            if iid:
                if iid in seen:
                    raise ValueError("Duplicate instance")
                seen.add(iid)
            place = location
            if item["bucketHash"] == 215593132:
                place = "postmaster"
            elif location == "profile" and item["bucketHash"] == 138197802:
                place = "vault"
            instance = instances.get(iid) or {}
            row = dict(itemHash=item["itemHash"], instanceId=iid, location=place,
                       characterId=character, bucketHash=item["bucketHash"],
                       quantity=item.get("quantity", 1), state=item.get("state", 0),
                       power=(instance.get("primaryStat") or {}).get("value"),
                       gearTier=instance.get("gearTier"),
                       commonData=item, instanceData=instance or None,
                       stats=stats.get(iid, {}).get("stats", {}),
                       sockets=sockets.get(iid, {}).get("sockets", []),
                       reusablePlugs=options.get(iid, {}).get("plugs", {}))
            rows.append(row)
    return rows


def _inventory_hashes(rows):
    items = {str(row["itemHash"]) for row in rows}
    stats = set()
    for row in rows:
        stats.update(row["stats"])
        items.update(str(socket["plugHash"]) for socket in row["sockets"] if socket.get("plugHash"))
        for options in row["reusablePlugs"].values():
            items.update(str(plug["plugItemHash"]) for plug in options if plug.get("plugItemHash"))
    return {"items": items, "stats": stats}


def _inventory_row(row, definitions, details):
    definition = definitions["items"].get(str(row["itemHash"]), {})
    result = {"gearTier": None, **{k: v for k, v in row.items() if k not in _INTERNAL_ITEM_FIELDS},
              **{k: v for k, v in definition.items() if k != "plugCategory"}}
    if not details:
        return {k: v for k, v in result.items() if k not in ("stats", "sockets", "reusablePlugs")}

    def plug_name(plug, key):
        name = definitions["items"].get(str(plug.get(key)), {}).get("itemName")
        return dict(plug, plugName=name) if name else plug

    result["statNames"] = {key: definitions["stats"][key] for key in row["stats"]
                           if definitions["stats"].get(key)}
    result["sockets"] = [plug_name(socket, "plugHash") for socket in row["sockets"]]
    result["reusablePlugs"] = {
        key: [plug_name(plug, "plugItemHash") for plug in plugs]
        for key, plugs in row["reusablePlugs"].items()
    }
    return result


def _supplemental_item(instance_id, minimum_checked, refresh):
    if not instance_id or not re.fullmatch(r"[0-9]{1,20}", instance_id):
        return None, None
    member = os.environ["RAHOOL_MEMBERSHIP_ID"]

    def fetch(_):
        return _request(member, f"Item/{instance_id}/", _ITEM_COMPONENTS)

    if os.getenv("AZURE_STORAGE_CONNECTION_STRING"):
        return polling.shared(member, f"item-details/{instance_id}", fetch,
                              force=refresh, minimum_checked=minimum_checked)
    return fetch(None), time.time()


def _visible_inventory_row(row, observed, definitions, detail, legacy, refresh, detail_since):
    result = _inventory_row(row, definitions, legacy or detail in ("analysis", "full"))
    common = (observed or {}).get("commonData") or {}
    instance = (observed or {}).get("instanceData") or {}
    energy = instance.get("energy")
    result.update(
        equipped=row["location"] == "equipped",
        locked=bool(row["state"] & 1) if row.get("state") is not None else None,
        damageType=instance.get("damageType"),
        damageTypeHash=instance.get("damageTypeHash"),
        energy=None if energy is None else {
            key: energy.get(key) for key in ("energyUsed", "energyCapacity")
        },
    )
    if detail not in ("analysis", "full"):
        return result

    result.update(
        energy=energy, canEquip=instance.get("canEquip"), cannotEquipReason=instance.get("cannotEquipReason"),
        transferStatus=common.get("transferStatus"), lockable=common.get("lockable"),
        dismantlePermission=common.get("dismantlePermission"),
        overrideStyleItemHash=common.get("overrideStyleItemHash"),
    )
    categories = {}
    for socket in result["sockets"]:
        plug = definitions["items"].get(str(socket.get("plugHash")), {})
        if plug.get("plugCategory"):
            categories[plug["plugCategory"]] = socket
    result.update({name: categories.get(category) for name, category in _PLUG_CATEGORIES.items()})
    supplemental = None
    checked_at = None
    status = "notApplicable"
    if row.get("instanceId"):
        status = "deferred"
        if refresh or not detail_since or time.time() >= detail_since + 30:
            try:
                supplemental, checked_at = _supplemental_item(row["instanceId"], detail_since, refresh)
                status = "checked" if supplemental is not None else "unavailable"
            except (AzureError, requests.RequestException, DependencyUnavailableError, ValueError, KeyError):
                status = "unavailable"
    result.update(
        activePerks=(_component(supplemental or {}, "perks") or {}).get("perks"),
        objectives=(_component(supplemental or {}, "objectives") or {}).get("objectives"),
        plugObjectives=(_component(supplemental or {}, "plugObjectives") or {}).get("objectivesPerPlug"),
        itemDetailsStatus=status,
        itemDetailsCheckedAt=datetime.fromtimestamp(checked_at, timezone.utc).isoformat() if checked_at else None,
    )
    if detail == "full":
        result["raw"] = {
            "item": (observed or {}).get("commonData"),
            "instance": (observed or {}).get("instanceData"),
            "stats": (observed or {}).get("stats"),
            "sockets": (observed or {}).get("sockets"),
            "reusablePlugs": (observed or {}).get("reusablePlugs"),
            "supplemental": supplemental,
        }
    return result


def _inventory_view(refresh):
    global _snapshot
    member = os.environ["RAHOOL_MEMBERSHIP_ID"]
    _touch(member)
    writes_enabled = operations.enabled()
    receipts = operations.receipts(member) if writes_enabled else []
    latest_acceptance = max((row.get("acceptedAt", 0) for row in receipts
                             if not row.get("reconciledAt")), default=0)
    with _lock:
        current = _snapshot if _snapshot and _snapshot[0] == member else None
        if refresh or not current or time.monotonic() - current[1] >= 30:
            prepared = None
            if not refresh and latest_acceptance and time.time() < latest_acceptance + 30:
                prepared = polling.read_prepared(member, "profile", with_checked=True)
            if prepared:
                data, checked_at = prepared
                checked = time.monotonic() - max(0, time.time() - checked_at)
            else:
                data, checked = _read(member, "profile", refresh, current[2] if current else None)
            current = _snapshot = (member, checked, data)
    _, checked, data = current
    rows = data["rows"]
    loadouts = operations.prepared_loadouts(data)
    pending = 0
    version = data["snapshot"]
    if receipts:
        rows, loadouts, pending = operations.project(data, receipts)
        if pending:
            payload = json.dumps([version, rows, loadouts], sort_keys=True, separators=(",", ":"))
            version = hashlib.sha256(payload.encode()).hexdigest()
    age = max(0, time.monotonic() - checked)
    suggested_check = time.time() + max(0, 30 - age)
    if pending:
        suggested_check = max(suggested_check, latest_acceptance + 30)
    next_check = datetime.fromtimestamp(suggested_check, timezone.utc)
    freshness = dict(ageSeconds=round(age, 2), sourceMintedAt=data.get("sourceMintedAt"),
                     pendingWriteCount=pending, nextCheckAt=next_check.isoformat())
    detail_since = max((row.get("acceptedAt", 0) for row in receipts), default=0)
    return data, rows, loadouts, version, freshness, detail_since


def search(itemHash=None, instanceId=None, location=None, characterId=None,
           offset=0, limit=50, refresh=False, snapshot=None, details=False, detail=None):
    data, rows, _, version, freshness, detail_since = _inventory_view(refresh)
    if snapshot and version != snapshot:
        return {"restart": True, "snapshot": version}
    filters = dict(itemHash=itemHash, instanceId=instanceId, location=location, characterId=characterId)
    currencies = data["profile"]["currencies"]
    # Keep established inventory totals unchanged. A specific hash or explicit
    # currency location can additionally address the profile currency component.
    if location == "currency" or (location is None and itemHash is not None):
        rows = [*rows, *(currencies or [])]
    hits = [row for row in rows
            if all(v is None or row[k] == v for k, v in filters.items())]
    legacy = detail is None and details
    selected = detail or "summary"
    end = offset + min(limit, 5 if legacy or selected != "summary" else 100)
    observed = {row["instanceId"]: row for row in data["rows"] if row["instanceId"]}
    page = [
        _visible_inventory_row(row, observed.get(row["instanceId"], row), data["definitions"],
                               selected, legacy, refresh, detail_since)
        for row in hits[offset:end]
    ]
    return dict(snapshot=version, manifestVersion=data["manifestVersion"], **freshness,
                total=len(hits), rows=page, nextOffset=end if end < len(hits) else None,
                currencyCoverage=currencies is not None)


def loadouts(characterId=None, refresh=False):
    _, _, saved, version, freshness, _ = _inventory_view(refresh)
    if characterId is not None:
        saved = {key: value for key, value in saved.items() if key == characterId}
    return dict(snapshot=version, characters=saved, **freshness)


_vendor_cache = {}


def _vendor_rows(result):
    directory = result["vendors"]["data"]
    sales = result["sales"]["data"]
    keys = sorted(directory.keys() | sales.keys(), key=int)
    entries = []
    for vendor in keys:
        info = directory.get(vendor, {})
        offers = sales.get(vendor, {}).get("saleItems", {})
        summary = dict(vendorHash=int(vendor), enabled=info.get("enabled"),
                       nextRefresh=info.get("nextRefreshDate"),
                       offerCount=len(offers) if vendor in sales else None)
        entries.append([summary, [offers[i] for i in sorted(offers, key=int)]])
    return entries


def _vendor_hashes(rows):
    vendors = {str(info["vendorHash"]) for info, _ in rows}
    items = set()
    for _, offers in rows:
        for offer in offers:
            items.add(str(offer["itemHash"]))
            items.update(str(cost["itemHash"]) for cost in offer.get("costs", []))
    return {"vendors": vendors, "items": items}


def _vendor_snapshot(member, character, refresh):
    key = (member, character)
    with _lock:
        cached = _vendor_cache.get(key)
        if cached and not refresh and time.time() < cached[1]["expires"]:
            return cached
        data, checked = _read(member, character, refresh, cached[1] if cached else None)
        if len(_vendor_cache) >= 3 and key not in _vendor_cache:
            del _vendor_cache[min(_vendor_cache, key=lambda k: _vendor_cache[k][0])]
        cached = _vendor_cache[key] = (checked, data)
        return cached


def vendors(characterId, vendorName=None, vendorHash=None, itemHash=None,
            offset=0, limit=50, refresh=False, snapshot=None):
    checked, data = _vendor_snapshot(os.environ["RAHOOL_MEMBERSHIP_ID"], characterId, refresh)
    version = data["snapshot"]
    if snapshot and snapshot != version:
        return {"restart": True, "snapshot": version}
    hits = []
    for info, offers in data["rows"]:
        info = dict(info, vendorName=data["definitions"]["vendors"].get(str(info["vendorHash"])))
        if vendorHash and vendorHash != info["vendorHash"]:
            continue
        if vendorName and vendorName.casefold() not in (info["vendorName"] or "").casefold():
            continue
        if not (vendorName or vendorHash or itemHash):
            hits.append(info)
            continue
        for offer in offers:
            if itemHash is None or itemHash == offer["itemHash"]:
                hits.append({**info, **offer})
    page = hits[offset:offset + limit]
    names = data["definitions"]["items"]
    for row in page:
        if "itemHash" in row:
            row["itemName"] = names.get(str(row["itemHash"]), {}).get("itemName")
            row["costs"] = [dict(cost, itemName=names.get(str(cost["itemHash"]), {}).get("itemName"))
                            for cost in row.get("costs", [])]
    end = offset + len(page)
    return dict(characterId=characterId, snapshot=version, manifestVersion=data["manifestVersion"],
                ageSeconds=round(time.monotonic()-checked, 2),
                total=len(hits), rows=page, nextOffset=end if end < len(hits) else None)
