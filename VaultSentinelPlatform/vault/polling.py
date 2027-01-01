"""Shared Rahool snapshots. Only foreground reads extend the polling window."""
from datetime import datetime
import gzip
import json
import os
import time
from functools import lru_cache

from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError, HttpResponseError
from azure.storage.blob import ContainerClient



def interval(idle, playing):
    if idle >= 1800:
        return None
    if idle < 120:
        return 30
    return 60 if playing else 300


@lru_cache(maxsize=1)
def container():
    client = ContainerClient.from_connection_string(
        os.environ["AZURE_STORAGE_CONNECTION_STRING"], "rahool-mirror")
    try:
        client.create_container()
    except ResourceExistsError:
        pass
    return client


def prefix(member):
    return f"{os.environ['RAHOOL_OWNER_OID']}/{member}/"


def touch(member):
    container().upload_blob(prefix(member) + "activity", b"1", overwrite=True)


def vendor_expiry(result, checked):
    dates = []
    for info in result["vendors"]["data"].values():
        try:
            date = datetime.fromisoformat(info["nextRefreshDate"])
            if date.tzinfo and date.timestamp() > checked:
                dates.append(date.timestamp())
        except (KeyError, TypeError, ValueError):
            continue
    # Fall back to the next daily reset at 17:00 UTC.
    reset = (int(checked - 61200) // 86400 + 1) * 86400 + 61200
    return min(dates, default=reset)


def _lease(blob, background):
    for attempt in range(41):
        try:
            return blob.acquire_lease(lease_duration=60)
        except HttpResponseError as exc:
            if exc.status_code != 409:
                raise
            if background:
                return None
            if attempt == 40:
                raise
            time.sleep(0.25)


def shared(member, resource, fetch, *, force=False, period=30, background=False):
    blob = container().get_blob_client(prefix(member) + "data/" + resource)
    try:
        props = blob.get_blob_properties()
    except ResourceNotFoundError:
        try:
            blob.upload_blob(b"", overwrite=False)
        except ResourceExistsError:
            pass
        props = blob.get_blob_properties()

    def fresh(properties):
        if force or not properties.size:
            return False
        if resource != "profile":
            return time.time() < float(properties.metadata.get("expires", 0))
        return time.time() - float(properties.metadata["checked"]) < period

    if fresh(props):
        if background:
            return props.metadata
        stream = blob.download_blob()
        return json.loads(gzip.decompress(stream.readall())), float(stream.properties.metadata["checked"])
    lease = _lease(blob, background)
    if lease is None:
        return {}
    try:
        props = blob.get_blob_properties()
        if fresh(props):
            if background:
                return props.metadata
            return json.loads(gzip.decompress(blob.download_blob().readall())), float(props.metadata["checked"])
        checked = time.time()
        result = fetch()
        activities = result.get("characterActivities", {}).get("data", {})
        playing = any(a.get("currentActivityHash") for a in activities.values())
        metadata = {"checked": str(checked), "playing": "1" if playing else "0"}
        if resource != "profile":
            metadata["expires"] = str(vendor_expiry(result, checked))
        body = gzip.compress(json.dumps(result, separators=(",", ":")).encode(), compresslevel=1)
        blob.upload_blob(body, metadata=metadata, overwrite=True, lease=lease)
        return metadata if background else (result, checked)
    finally:
        lease.release()


def tick(member, fetch):
    client = container()
    path = prefix(member)
    try:
        activity = client.get_blob_client(path + "activity").get_blob_properties()
    except ResourceNotFoundError:
        return
    idle = time.time() - activity.last_modified.timestamp()
    if idle >= 1800:
        return
    try:
        props = client.get_blob_client(path + "data/profile").get_blob_properties()
        playing = props.metadata.get("playing") == "1"
    except ResourceNotFoundError:
        playing = False
    # Allow for timer jitter around each 30-second boundary.
    shared(member, "profile", lambda: fetch(member, "profile"),
           period=interval(idle, playing) - 2, background=True)
