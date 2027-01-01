from datetime import datetime, timezone
from unittest.mock import Mock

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
