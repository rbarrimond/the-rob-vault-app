import gzip
import json
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from VaultSentinelPlatform.vault import polling


def test_cadence():
    assert polling.interval(119, False) == 30
    assert polling.interval(120, True) == 60
    assert polling.interval(120, False) == 300
    assert polling.interval(1799, False) == 300
    assert polling.interval(1800, True) is None


def test_reset():
    def expiry(*dates):
        result = {"vendors": {"data": {i: {"nextRefreshDate": d} for i, d in enumerate(dates)}}}
        return polling.vendor_expiry(result, 60)
    assert expiry(None, "bad", "1970-01-01T00:00:00Z") == 61200
    assert expiry("1970-01-03T00:00:00Z", "1970-01-02T00:00:00Z") == 86400


def test_timer_only_reads_profile(monkeypatch):
    monkeypatch.setenv("RAHOOL_OWNER_OID", "test")
    client = Mock()
    monkeypatch.setattr(polling, "container", lambda: client)
    props = client.get_blob_client.return_value.get_blob_properties.return_value
    props.last_modified = datetime.fromtimestamp(0, timezone.utc)
    props.metadata = {"playing": "1"}
    shared = Mock()
    monkeypatch.setattr(polling, "shared", shared)
    monkeypatch.setattr(polling.time, "time", lambda: 1800)
    polling.tick("1", Mock())
    shared.assert_not_called()
    monkeypatch.setattr(polling.time, "time", lambda: 120)
    polling.tick("1", Mock())
    assert shared.call_args.args[:2] == ("1", "profile")
    assert shared.call_args.kwargs == {"period": 58, "background": True}
    client.upload_blob.assert_not_called()



@pytest.mark.parametrize("old_metadata", [{"checked": "99"}, {"schema": "2", "checked": "99"},
                                        {"schema": "3", "checked": "99"}])
def test_shared_snapshot_migrates_old_blobs_and_reuses_enrichment(monkeypatch, old_metadata):
    monkeypatch.setenv("RAHOOL_OWNER_OID", "test")
    monkeypatch.setattr(polling.time, "time", lambda: 100)
    client = Mock()
    monkeypatch.setattr(polling, "container", lambda: client)
    blob = client.get_blob_client.return_value
    props = blob.get_blob_properties.return_value
    props.size = 42
    props.metadata = old_metadata
    payload = {"manifestVersion": "catalog", "snapshot": "version", "rows": [],
               "definitions": {"items": {"1": {"itemName": "Gear"}}}, "playing": False}
    fetch = Mock(return_value=payload)

    # Rebuild stale enrichment even when the blob was checked just a second ago.
    assert polling.shared("1", "profile", fetch) == (payload, 100)
    fetch.assert_called_once_with(None)
    data = blob.upload_blob.call_args.args[0]
    assert json.loads(gzip.decompress(data)) == payload
    props.metadata = blob.upload_blob.call_args.kwargs["metadata"]
    assert props.metadata["schema"] == "4"
    stream = blob.download_blob.return_value
    stream.readall.return_value = data
    stream.properties = props

    fetch.reset_mock()
    assert polling.shared("1", "profile", fetch) == (payload, 100)
    fetch.assert_not_called()

    # An unchanged forced refresh can keep the same compressed body.
    assert polling.shared("1", "profile", fetch, force=True) == (payload, 100)
    fetch.assert_called_once_with(payload)
    blob.upload_blob.assert_called_once()
    blob.set_blob_metadata.assert_called_once()


def test_forced_refresh_reuses_snapshot_updated_while_waiting(monkeypatch):
    monkeypatch.setenv("RAHOOL_OWNER_OID", "test")
    monkeypatch.setattr(polling.time, "time", lambda: 100)
    client = Mock()
    monkeypatch.setattr(polling, "container", lambda: client)
    blob = client.get_blob_client.return_value
    old_props = Mock(etag="old")
    new_props = Mock(etag="new", size=42, metadata={"schema": polling._PROFILE_SNAPSHOT_SCHEMA, "checked": "99"})
    blob.get_blob_properties.side_effect = [old_props, new_props]
    stream = blob.download_blob.return_value
    stream.properties = new_props
    payload = {"snapshot": "new"}
    stream.readall.return_value = gzip.compress(json.dumps(payload).encode())
    fetch = Mock()

    assert polling.shared("1", "profile", fetch, force=True) == (payload, 99)
    fetch.assert_not_called()
    blob.acquire_lease.return_value.release.assert_called_once()


def test_shared_item_detail_reuses_recent_read_and_expires_after_a_write(monkeypatch):
    monkeypatch.setenv("RAHOOL_OWNER_OID", "test")
    monkeypatch.setattr(polling.time, "time", lambda: 100)
    client = Mock()
    monkeypatch.setattr(polling, "container", lambda: client)
    blob = client.get_blob_client.return_value
    props = Mock(size=42, metadata={"schema": polling._ITEM_SNAPSHOT_SCHEMA, "checked": "95"})
    blob.get_blob_properties.return_value = props
    stream = blob.download_blob.return_value
    stream.properties = props
    payload = {"perks": {"data": {"perks": []}}}
    stream.readall.return_value = gzip.compress(json.dumps(payload).encode())
    fetch = Mock(return_value=payload)

    assert polling.shared("1", "item-details/99", fetch) == (payload, 95)
    fetch.assert_not_called()
    assert polling.shared("1", "item-details/99", fetch, minimum_checked=99) == (payload, 100)
    fetch.assert_called_once_with(payload)
    assert blob.set_blob_metadata.call_args.args[0]["checked"] == "100"


def test_older_bungie_profile_cannot_replace_newer_sockets(monkeypatch, caplog):
    import logging

    monkeypatch.setenv("RAHOOL_OWNER_OID", "test")
    monkeypatch.setattr(polling.time, "time", lambda: 100)
    client = Mock()
    monkeypatch.setattr(polling, "container", lambda: client)
    blob = client.get_blob_client.return_value
    props = Mock(size=42, metadata={"schema": polling._PROFILE_SNAPSHOT_SCHEMA, "checked": "90"})
    blob.get_blob_properties.return_value = props
    stream = blob.download_blob.return_value
    stream.properties = props
    newest = {"sourceMintedAt": "2027-01-02T04:20:23Z", "rows": [{"sockets": [{"plugHash": 12}]}]}
    older = {"sourceMintedAt": "2027-01-02T04:20:22Z", "rows": [{"sockets": [{"plugHash": 10}]}]}
    stream.readall.return_value = gzip.compress(json.dumps(newest).encode())
    fetch = Mock(return_value=older)

    with caplog.at_level(logging.INFO, logger=polling.__name__):
        assert polling.shared("1", "profile", fetch, force=True) == (newest, 100)
    fetch.assert_called_once_with(newest)
    blob.upload_blob.assert_not_called()
    assert blob.set_blob_metadata.call_args.args[0]["checked"] == "100"
    assert 'olderProfile' in caplog.text


def test_timer_reconciles_with_published_profile(monkeypatch):
    from VaultSentinelPlatform.vault import rahool, operations

    data = {"sourceMintedAt": "2027-01-02T04:20:23Z"}
    receipts = [{"status": "unknown"}]
    monkeypatch.setenv("RAHOOL_MEMBERSHIP_ID", "1")
    monkeypatch.setattr(polling, "tick", Mock(return_value=data))
    monkeypatch.setattr(operations, "enabled", lambda: True)
    monkeypatch.setattr(operations, "receipts", Mock(return_value=receipts))
    monkeypatch.setattr(operations, "project", Mock())

    rahool.poll()
    polling.tick.assert_called_once_with("1", rahool._fetch)
    operations.project.assert_called_once_with(data, receipts)
