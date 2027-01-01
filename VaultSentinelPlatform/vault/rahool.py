"""Single-account, worker-local profile mirror. Shared adaptive polling with local indexes."""
import os
import threading
import time
import hashlib
import json

import requests

from . import polling

from VaultSentinelPlatform.bungie.session_manager import BungieSessionManager

_lock = threading.Lock()
_snapshot = None
_COMPONENTS = "102,200,201,204,205,300,304,305,310"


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


def _fetch(member, resource):
    if resource == "profile":
        result = download(member)
        index(result, {})  # Validate before publishing a shared snapshot.
    else:
        result = _request(member, f"Character/{resource}/Vendors/", "400,402")
        if not all(isinstance(result[key]["data"], dict) for key in ("vendors", "sales")):
            raise ValueError("Incomplete vendor data")
    return result


def _touch(member):
    if os.getenv("AZURE_STORAGE_CONNECTION_STRING"):
        polling.touch(member)


def _read(member, resource, refresh):
    if os.getenv("AZURE_STORAGE_CONNECTION_STRING"):
        result, checked = polling.shared(member, resource, lambda: _fetch(member, resource), force=refresh)
        return result, time.monotonic() - max(0, time.time() - checked)
    return _fetch(member, resource), time.monotonic()


def poll():
    member = os.environ["RAHOOL_MEMBERSHIP_ID"]
    polling.tick(member, _fetch)


def index(profile, previous):
    parts = profile["itemComponents"]
    instances, stats, sockets, options = [
        parts[key]["data"] for key in ("instances", "stats", "sockets", "reusablePlugs")]
    rows = {}
    groups = [("profile", None, profile["profileInventory"]["data"])]
    for key, location in (("characterInventories", "carried"), ("characterEquipment", "equipped")):
        for character, inventory in profile[key]["data"].items():
            groups.append((location, character, inventory))
    for location, character, inventory in groups:
        for position, item in enumerate(inventory["items"]):
            iid = item.get("itemInstanceId")
            key = iid or (location, character, position)
            if key in rows:
                raise ValueError("Duplicate instance")
            place = location
            if item["bucketHash"] == 215593132:
                place = "postmaster"
            elif location == "profile" and item["bucketHash"] == 138197802:
                place = "vault"
            row = dict(itemHash=item["itemHash"], instanceId=iid, location=place,
                       characterId=character, bucketHash=item["bucketHash"],
                       quantity=item.get("quantity", 1), state=item.get("state", 0),
                       power=instances.get(iid, {}).get("primaryStat", {}).get("value"),
                       stats=stats.get(iid, {}).get("stats", {}),
                       sockets=sockets.get(iid, {}).get("sockets", []),
                       reusablePlugs=options.get(iid, {}).get("plugs", {}))
            rows[key] = previous[key] if previous.get(key) == row else row
    return rows


def search(itemHash=None, instanceId=None, location=None, characterId=None,
           offset=0, limit=50, refresh=False, snapshot=None, details=False):
    global _snapshot
    member = os.environ["RAHOOL_MEMBERSHIP_ID"]
    _touch(member)
    with _lock:
        current = _snapshot
        if (refresh or not current or current[0] != member or time.monotonic() - current[1] >= 30):
            old = current[3] if current and current[0] == member else {}
            profile, checked = _read(member, "profile", refresh)
            rows = index(profile, old)
            if current and current[0] == member and rows == old and list(rows) == list(old):
                version = current[2]
            else:
                payload = json.dumps(list(rows.values()), sort_keys=True, separators=(",", ":"))
                version = hashlib.sha256(payload.encode()).hexdigest()
            current = _snapshot = (member, checked, version, rows)
    _, checked, version, rows = current
    if snapshot and version != snapshot:
        return {"restart": True, "snapshot": version}
    filters = dict(itemHash=itemHash, instanceId=instanceId, location=location, characterId=characterId)
    hits = [row for row in rows.values()
            if all(v is None or row[k] == v for k, v in filters.items())]
    end = offset + min(limit, 5 if details else 100)
    page = hits[offset:end]
    if not details:
        page = [{k: v for k, v in row.items() if k not in ("stats", "sockets", "reusablePlugs")}
                for row in page]
    return dict(snapshot=version, ageSeconds=round(time.monotonic()-checked, 2),
                total=len(hits), rows=page, nextOffset=end if end < len(hits) else None)


_vendor_cache = {}


def _names(hashes, table):
    from VaultSentinelPlatform.manifest.cache import ManifestCache
    definitions = ManifestCache.instance().resolve_many(list(set(hashes)), table)
    return {str(value["hash"]): value.get("displayProperties", {}).get("name", "")
            for value in definitions.values()}


def _vendor_snapshot(member, character, refresh):
    key = (member, character)
    with _lock:
        cached = _vendor_cache.get(key)
        if cached and not refresh and time.time() < cached[3]:
            return cached
        result, checked = _read(member, character, refresh)
        directory = result["vendors"]["data"]
        sales = result["sales"]["data"]
        keys = sorted(directory.keys() | sales.keys(), key=int)
        names = _names(keys, "DestinyVendorDefinition")
        entries = []
        for vendor in keys:
            info = directory.get(vendor, {})
            offers = sales.get(vendor, {}).get("saleItems", {})
            summary = dict(vendorHash=int(vendor), vendorName=names.get(vendor),
                           enabled=info.get("enabled"), nextRefresh=info.get("nextRefreshDate"),
                           offerCount=len(offers) if vendor in sales else None)
            entries.append((summary, [offers[i] for i in sorted(offers, key=int)]))
        version = hashlib.sha256(json.dumps([member, character, entries], sort_keys=True).encode()).hexdigest()
        if len(_vendor_cache) >= 3 and key not in _vendor_cache:
            del _vendor_cache[min(_vendor_cache, key=lambda k: _vendor_cache[k][0])]
        fetched = time.time() - (time.monotonic() - checked)
        cached = _vendor_cache[key] = (checked, version, entries, polling.vendor_expiry(result, fetched))
        return cached


def vendors(characterId, vendorName=None, vendorHash=None, itemHash=None,
            offset=0, limit=50, refresh=False, snapshot=None):
    checked, version, entries, _ = _vendor_snapshot(os.environ["RAHOOL_MEMBERSHIP_ID"], characterId, refresh)
    if snapshot and snapshot != version:
        return {"restart": True, "snapshot": version}
    hits = []
    for info, offers in entries:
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
    items = [entry for row in page if "itemHash" in row for entry in [row, *row.get("costs", [])]]
    if items:
        names = _names([item["itemHash"] for item in items], "DestinyInventoryItemDefinition")
        for row in page:
            row["itemName"] = names.get(str(row["itemHash"]))
            row["costs"] = [dict(cost, itemName=names.get(str(cost["itemHash"])))
                            for cost in row.get("costs", [])]
    end = offset + len(page)
    return dict(characterId=characterId, snapshot=version, ageSeconds=round(time.monotonic()-checked, 2),
                total=len(hits), rows=page, nextOffset=end if end < len(hits) else None)
