"""Shared Rahool snapshots. Only foreground reads extend the polling window."""
from datetime import datetime
import gzip
import json
import logging
import os
import time
from functools import lru_cache

from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError, HttpResponseError
from azure.storage.blob import ContainerClient


# Schema 4 stores gear tier and raw per-item data for visibility levels.
_PROFILE_SNAPSHOT_SCHEMA = "4"
_ITEM_SNAPSHOT_SCHEMA = "1"
_VENDOR_SNAPSHOT_SCHEMA = "2"
_LOG = logging.getLogger(__name__)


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


def profile_minted_at(data):
    try:
        date = datetime.fromisoformat(data.get("sourceMintedAt"))
        return date.timestamp() if date.tzinfo else 0
    except (TypeError, ValueError):
        return 0


def _snapshot_event(resource, background, outcome, **fields):
    _LOG.info("RahoolSnapshot %s", json.dumps(
        dict(resource=resource, background=background, outcome=outcome, **fields), separators=(",", ":")))


def shared(member, resource, fetch, *, force=False, period=30, background=False, minimum_checked=0):
    is_profile = resource == "profile"
    is_item = resource.startswith("item-details/")
    is_vendor = not (is_profile or is_item)
    schema = (_PROFILE_SNAPSHOT_SCHEMA if is_profile else
              _ITEM_SNAPSHOT_SCHEMA if is_item else _VENDOR_SNAPSHOT_SCHEMA)
    blob = container().get_blob_client(prefix(member) + "data/" + resource)
    try:
        props = blob.get_blob_properties()
    except ResourceNotFoundError:
        try:
            blob.upload_blob(b"", overwrite=False)
        except ResourceExistsError:
            pass
        props = blob.get_blob_properties()

    initial_etag = props.etag

    def prepared(properties):
        return properties.size > 0 and properties.metadata.get("schema") == schema

    def fresh(properties):
        if (force and properties.etag == initial_etag) or not prepared(properties):
            return False
        if is_vendor:
            return time.time() < float(properties.metadata["expires"])
        checked = float(properties.metadata["checked"])
        return checked >= minimum_checked and time.time() - checked < period

    def read(lease=None):
        stream = blob.download_blob(lease=lease)
        return json.loads(gzip.decompress(stream.readall())), float(stream.properties.metadata["checked"])

    resource_type = "profile" if is_profile else "item" if is_item else "vendor"
    if fresh(props):
        _snapshot_event(resource_type, background, "cacheHit")
        return None if background else read()
    lease = _lease(blob, background)
    if lease is None:
        _snapshot_event(resource_type, background, "leaseBusy")
        return None
    try:
        props = blob.get_blob_properties()
        if fresh(props):
            _snapshot_event(resource_type, background, "cacheHit")
            return None if background else read(lease)
        previous = read(lease)[0] if prepared(props) else None
        checked = time.time()
        started = time.monotonic()
        try:
            result = fetch(previous)
        except Exception:
            _snapshot_event(resource_type, background, "fetchFailed",
                            elapsedMs=round(1000 * (time.monotonic() - started), 2))
            raise
        outcome = "fetched"
        candidate_minted = profile_minted_at(result) if is_profile else None
        if is_profile and previous and candidate_minted < profile_minted_at(previous):
            outcome = "olderProfile"
            result = previous
        _snapshot_event(resource_type, background, outcome, sourceMintedAt=candidate_minted,
                        elapsedMs=round(1000 * (time.monotonic() - started), 2))
        metadata = {"schema": schema, "checked": str(checked),
                    "playing": "1" if result.get("playing") else "0"}
        if is_vendor:
            metadata["expires"] = str(result["expires"])
        if result == previous:
            blob.set_blob_metadata(metadata, lease=lease)
        else:
            body = gzip.compress(json.dumps(result, separators=(",", ":")).encode(), compresslevel=1)
            blob.upload_blob(body, metadata=metadata, overwrite=True, lease=lease)
        return result if background else (result, checked)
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
    return shared(member, "profile", lambda previous: fetch(member, "profile", previous),
           period=interval(idle, playing) - 2, background=True)


def read_prepared(member, resource, *, with_checked=False):
    """Read the existing snapshot without creating a blob or fetching from Bungie."""
    blob = container().get_blob_client(prefix(member) + "data/" + resource)
    try:
        stream = blob.download_blob()
    except ResourceNotFoundError:
        return None
    if stream.properties.metadata.get("schema") != (_PROFILE_SNAPSHOT_SCHEMA if resource == "profile" else _VENDOR_SNAPSHOT_SCHEMA):
        return None
    data = json.loads(gzip.decompress(stream.readall()))
    return (data, float(stream.properties.metadata["checked"])) if with_checked else data
