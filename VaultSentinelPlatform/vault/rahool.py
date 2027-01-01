"""Single-account, worker-local profile mirror. Refresh on demand."""
import os
import threading
import time
import hashlib
import json

import requests

from VaultSentinelPlatform.bungie.session_manager import BungieSessionManager

_lock = threading.Lock()
_snapshot = None
_COMPONENTS = "102,200,201,205,300,304,305,310"


def download(member):
    manager = BungieSessionManager.instance()
    session = manager.valid_session()
    if str(session["membership_id"]) != member or not session["access_token"]:
        raise ValueError("Linked membership unavailable")
    url = f"{manager.api_base}/Destiny2/{session['membership_type']}/Profile/{member}/"
    response = requests.get(url, params={"components": _COMPONENTS},
                            headers={"X-API-Key": manager.api_key,
                                     "Authorization": "Bearer " + session["access_token"]},
                            timeout=manager.timeout)
    response.raise_for_status()
    body = response.json()
    if body["ErrorCode"] != 1:
        raise ValueError("Profile unavailable")
    return body["Response"]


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
    with _lock:
        current = _snapshot
        if (refresh or not current or current[0] != member or time.monotonic() - current[1] >= 30):
            old = current[3] if current and current[0] == member else {}
            rows = index(download(member), old)
            if current and current[0] == member and rows == old and list(rows) == list(old):
                version = current[2]
            else:
                payload = json.dumps(list(rows.values()), sort_keys=True, separators=(",", ":"))
                version = hashlib.sha256(payload.encode()).hexdigest()
            current = _snapshot = (member, time.monotonic(), version, rows)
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
