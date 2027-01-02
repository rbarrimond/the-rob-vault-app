from copy import deepcopy
from unittest.mock import Mock

import pytest
from azure.core.exceptions import ResourceNotFoundError

from VaultSentinelPlatform.vault import operations, rahool


_OPERATION = "12345678-1234-1234-1234-123456789abc"


class ReceiptStore:
    def __init__(self):
        self.rows = {}

    def get_entity(self, partition, row):
        if (partition, row) not in self.rows:
            raise ResourceNotFoundError()
        return deepcopy(self.rows[partition, row])

    def query_entities(self, query, *, parameters):
        return [deepcopy(row) for (partition, _), row in self.rows.items()
                if partition == parameters["partition"]]

    def create_entity(self, row):
        key = row["PartitionKey"], row["RowKey"]
        assert key not in self.rows
        self.rows[key] = deepcopy(row)

    def update_entity(self, row, **options):
        self.rows[row["PartitionKey"], row["RowKey"]] = deepcopy(row)


@pytest.fixture
def setup_move(monkeypatch):
    monkeypatch.setenv("RAHOOL_OWNER_OID", "owner")
    monkeypatch.setenv("RAHOOL_MEMBERSHIP_ID", "99")
    monkeypatch.setattr(operations, "enabled", lambda: True)
    store = ReceiptStore()
    monkeypatch.setattr(operations, "table", lambda: store)
    monkeypatch.setattr(operations, "_lease", Mock())
    monkeypatch.setattr(operations.time, "sleep", Mock())
    manager = Mock(api_base="https://bungie.invalid", api_key="key", timeout=8)
    manager.valid_session.return_value = {"membership_id": "99", "membership_type": 3,
                                          "access_token": "token"}
    monkeypatch.setattr(operations, "session_manager", lambda member: manager)
    item = dict(instanceId="100", itemHash=42, characterId="1", location="carried", bucketHash=8,
                state=8, stats={}, sockets=[{"plugHash": 10}], reusablePlugs={})
    displaced = dict(instanceId="200", itemHash=43, characterId="2", location="equipped", bucketHash=8)
    data = dict(rows=[item, displaced], characterIds=["1", "2"], snapshot="before",
                manifestVersion="manifest", definitions={"items": {}, "stats": {}},
                profile={"currencies": None, "characters": None, "loadouts": {
                    "1": [{"nameHash": 1, "colorHash": 2, "iconHash": 3,
                           "items": [{"itemInstanceId": "100"}]}]}})
    monkeypatch.setattr(operations.polling, "read_prepared", lambda *_, with_checked=False: (data, operations.time.time()) if with_checked else data)
    monkeypatch.setattr(rahool, "_snapshot", None)
    monkeypatch.setattr(rahool, "_touch", Mock())
    monkeypatch.setattr(rahool, "_read", Mock(side_effect=AssertionError("Unexpected profile refresh")))
    get = Mock(side_effect=AssertionError("Unexpected Bungie GET"))
    monkeypatch.setattr(operations.requests, "get", get)
    response = Mock(ok=True, status_code=200, is_redirect=False)
    response.json.return_value = {"ErrorCode": 1}
    post = Mock(return_value=response)
    monkeypatch.setattr(operations.requests, "post", post)
    return store, post, get


def test_move_uses_three_posts_and_publishes_to_another_worker(setup_move):
    _, post, get = setup_move
    result = operations.move_and_equip(_OPERATION, "100", "1", "2")
    assert result["status"] == "accepted"
    assert [call.args[0].split("/")[-2] for call in post.call_args_list] == [
        "TransferItem", "TransferItem", "EquipItem"]
    assert [call.kwargs["json"]["characterId"] for call in post.call_args_list] == ["1", "2", "2"]
    assert [call.kwargs["json"].get("transferToVault") for call in post.call_args_list] == [True, False, None]
    get.assert_not_called()
    assert operations.move_and_equip(_OPERATION, "100", "1", "2") == result
    assert post.call_count == 3

    view = rahool.search(characterId="2")
    assert view["pendingWriteCount"] == 1
    assert view["nextCheckAt"]
    assert view["snapshot"] != "before"
    assert {row["instanceId"]: row["location"] for row in view["rows"]} == {
        "100": "equipped", "200": "carried"}


@pytest.mark.parametrize("failed_status, expected", [(400, "rejected"), (504, "unknown")])
def test_second_leg_failure_preserves_confirmed_vault_location(setup_move, failed_status, expected):
    _, post, get = setup_move
    error = Mock(ok=False, status_code=failed_status, is_redirect=False)
    error.json.return_value = {"ErrorCode": 99, "ErrorStatus": "Failure"}
    post.side_effect = [post.return_value, error]
    result = operations.move_and_equip(_OPERATION, "100", "1", "2")
    assert result["status"] == expected
    assert result["lastConfirmed"]["location"] == "vault"
    assert rahool.search(instanceId="100")["rows"][0]["location"] == "vault"
    assert post.call_count == 2
    get.assert_not_called()


def test_confirmed_effect_survives_lagging_bungie_reads(setup_move):
    from datetime import datetime, timezone

    operations.move_and_equip(_OPERATION, "100", "1", "2")
    receipts = operations.receipts("99")
    accepted_at = receipts[0]["acceptedAt"]
    data = operations.polling.read_prepared("99", "profile")

    def observed(at, rows):
        return {**data, "sourceMintedAt": datetime.fromtimestamp(at, timezone.utc).isoformat(),
                "rows": rows}

    old_rows = data["rows"]
    rows, pending = operations.apply_effects(observed(accepted_at + 60, old_rows), receipts)
    assert pending == 1
    assert rows[0]["location"] == "equipped"

    _, pending = operations.apply_effects(observed(accepted_at + 61, rows), receipts)
    assert pending == 0

    rows, pending = operations.apply_effects(observed(accepted_at + 121, old_rows), receipts)
    assert pending == 0
    assert rows == old_rows


@pytest.mark.parametrize("action,arguments,endpoint", [
    ("transfer", {"instanceId": "100", "itemHash": 42, "toVault": True}, "TransferItem"),
    ("equip", {"instanceId": "100"}, "EquipItem"),
    ("lock", {"instanceId": "100", "locked": True}, "SetLockState"),
    ("socket", {"instanceId": "100", "plugs": [{"socketIndex": 0, "plug": 12}]}, "InsertSocketPlugFree"),
    ("equipLoadout", {"loadoutIndex": 0}, "EquipLoadout"),
    ("snapshotLoadout", {"loadoutIndex": 0}, "SnapshotLoadout"),
    ("renameLoadout", {"loadoutIndex": 0, "nameHash": 99}, "UpdateLoadoutIdentifiers"),
    ("clearLoadout", {"loadoutIndex": 0}, "ClearLoadout"),
])
def test_each_standalone_write_publishes_without_a_get(setup_move, action, arguments, endpoint):
    _, post, get = setup_move
    result = operations.execute(action, _OPERATION, characterId="1", **arguments)
    assert result["status"] == "accepted"
    assert post.call_count == 1
    assert post.call_args.args[0].endswith(f"/{endpoint}/")
    assert result["confirmedEffects"]
    assert rahool.search()["pendingWriteCount"] == 1
    get.assert_not_called()


def test_socket_and_lock_effects_compose_on_one_item(setup_move):
    operations.execute("socket", _OPERATION, characterId="1", instanceId="100",
                       plugs=[{"socketIndex": 0, "plug": 12}])
    operations.execute("lock", _OPERATION.replace("abc", "abd"), characterId="1",
                       instanceId="100", locked=True)
    data = operations.polling.read_prepared("99", "profile")
    rows, pending = operations.apply_effects(data, operations.receipts("99"))
    assert pending == 2
    assert rows[0]["state"] == 9
    assert rows[0]["sockets"][0]["plugHash"] == 12


def test_bulk_equip_only_projects_successful_items(setup_move):
    _, post, get = setup_move
    data = operations.polling.read_prepared("99", "profile")
    data["rows"].append({**data["rows"][0], "instanceId": "101", "bucketHash": 9})
    post.return_value.json.return_value = {"ErrorCode": 1, "Response": {
        "equipResults": [{"itemInstanceId": "100", "equipStatus": 1}]}}
    result = operations.execute("equipItems", _OPERATION, characterId="1", instanceIds=["100", "101"])
    assert result["status"] == "partial"
    assert result["steps"][0]["unconfirmedItemIds"] == ["101"]
    assert {row["instanceId"]: row["location"] for row in rahool.search(characterId="1")["rows"]} == {
        "100": "equipped", "101": "carried"}
    get.assert_not_called()


def test_rename_uses_prepared_identifiers_and_publishes_slot(setup_move):
    _, post, _ = setup_move
    operations.execute("renameLoadout", _OPERATION, characterId="1", loadoutIndex=0, nameHash=99)
    assert post.call_args.kwargs["json"] == {
        "membershipType": 3, "characterId": "1", "loadoutIndex": 0,
        "nameHash": 99, "colorHash": 2, "iconHash": 3,
    }
    assert rahool.loadouts("1")["characters"]["1"]["loadouts"][0]["nameHash"] == 99


def test_pull_and_subclass_use_same_receipt_path(setup_move, monkeypatch):
    from VaultSentinelPlatform.vault import inventory_actions

    _, post, get = setup_move
    data = operations.polling.read_prepared("99", "profile")
    data["rows"][0]["location"] = "postmaster"
    manifest = Mock()
    manifest.resolve_exact.return_value = {"inventory": {"bucketTypeHash": 8}}
    manifest.resolve_many.return_value = {"42": {"itemType": 16, "displayProperties": {"name": "Gunslinger"}}}
    monkeypatch.setattr(inventory_actions.ManifestCache, "instance", lambda: manifest)
    operations.execute("pull", _OPERATION, characterId="1", instanceId="100", itemHash=42)
    result = operations.execute("subclass", _OPERATION.replace("abc", "abd"),
                                characterId="1", subclassName="Gunslinger")
    assert result["status"] == "accepted"
    assert [call.args[0].split("/")[-2] for call in post.call_args_list] == ["PullFromPostmaster", "EquipItem"]
    assert rahool.search(instanceId="100")["rows"][0]["location"] == "equipped"
    get.assert_not_called()


def test_explicit_detail_respects_post_write_deferral(setup_move, monkeypatch):
    lookup = Mock()
    monkeypatch.setattr(rahool, "_supplemental_item", lookup)
    operations.execute("lock", _OPERATION, characterId="1", instanceId="100", locked=True)
    result = rahool.search(instanceId="100", detail="full")
    row = result["rows"][0]
    assert row["locked"] is True and result["pendingWriteCount"] == 1
    assert row["itemDetailsStatus"] == "deferred"
    assert row["raw"]["supplemental"] is None
    lookup.assert_not_called()


def test_transfer_item_not_found_is_terminal_even_with_http_500(setup_move):
    _, post, _ = setup_move
    error = Mock(ok=False, status_code=500, is_redirect=False)
    error.json.return_value = {"ErrorCode": 1623, "ErrorStatus": "DestinyItemNotFound"}
    post.side_effect = [error, post.return_value]
    arguments = dict(characterId="1", instanceId="100", itemHash=42, toVault=True)

    result = operations.execute("transfer", _OPERATION, **arguments)
    assert result["status"] == "rejected"
    assert result["steps"][0]["errorCode"] == 1623
    assert operations.execute("transfer", _OPERATION, **arguments) == result
    assert operations.execute("transfer", "22345678-1234-1234-1234-123456789abc",
                              **arguments)["status"] == "accepted"
    assert post.call_count == 2


def test_unknown_transfer_blocks_lock_only_for_its_item(setup_move):
    store, post, _ = setup_move
    store.create_entity({"PartitionKey": "owner-99", "RowKey": _OPERATION,
                         "status": "unknown", "sequence": 1, "steps": "[]",
                         "resources": '["100", "character:1", "character:2"]'})
    lock_operation = "22345678-1234-1234-1234-123456789abc"

    with pytest.raises(operations.MoveUnavailable, match="unresolved outcome"):
        operations.execute("lock", lock_operation, characterId="1", instanceId="100", locked=True)
    post.assert_not_called()
    assert operations.execute("lock", lock_operation, characterId="2",
                              instanceId="200", locked=True)["status"] == "accepted"


@pytest.mark.parametrize("legacy", [False, True])
def test_fresh_raw_socket_observation_releases_partial_batch(setup_move, legacy):
    from datetime import datetime, timezone
    import json

    from azure.data.tables import TableEntity

    store, post, _ = setup_move
    data = operations.polling.read_prepared("99", "profile")
    sockets = data["rows"][0]["sockets"]
    sockets.append({"plugHash": 11})
    arguments = dict(characterId="1", instanceId="100",
                     plugs=[{"socketIndex": 0, "plug": 12}, {"socketIndex": 1, "plug": 13}])
    post.side_effect = operations.requests.Timeout()
    result = operations.execute("socket", _OPERATION, **arguments)
    assert result["status"] == "unknown"
    assert result["unattemptedStepCount"] == 1
    post.assert_called_once()

    key = ("owner-99", _OPERATION)
    receipt = TableEntity(store.rows[key])
    receipt.metadata["etag"] = "socket-etag"
    completed = json.loads(receipt["endpointTimes"])["Items/InsertSocketPlugFree"]
    if legacy:
        del receipt["unresolvedSocket"]
        del receipt["unattemptedStepCount"]
    store.rows[key] = receipt
    for elapsed, plug in [(-1, 12), (1, 10), (1, 12)]:
        data["sourceMintedAt"] = datetime.fromtimestamp(completed + elapsed, timezone.utc).isoformat()
        sockets[0]["plugHash"] = plug
        result = operations.execute("socket", _OPERATION, **arguments)
        assert result["status"] == ("partial" if (elapsed, plug) == (1, 12) else "unknown")

    assert result["steps"] == [{"action": "socket:0", "status": "observed", "responseStatus": "unknown"}]
    assert result["unattemptedStepCount"] == 1
    assert result["confirmedEffects"][0]["value"] == 12
    assert store.rows[key]["status"] == "partial"
    post.assert_called_once()

    post.side_effect = None
    result = operations.execute("socket", "22345678-1234-1234-1234-123456789abc",
                                **{**arguments, "plugs": arguments["plugs"][1:]})
    assert result["status"] == "accepted"
    assert post.call_count == 2


@pytest.mark.parametrize("failure, reason, phase, http_status", [
    ("connect", "connectTimeout", "noHeaders", None),
    ("read", "readTimeout", "noHeaders", None),
    ("body", "readTimeout", "headers", 200),
    ("json", "invalidJson", "body", 429),
    ("envelope", "invalidEnvelope", "body", 200),
])
def test_socket_response_failure_keeps_precise_diagnostics(setup_move, caplog, failure, reason,
                                                          phase, http_status):
    import json
    import logging

    from urllib3.exceptions import ReadTimeoutError

    store, post, _ = setup_move
    response = post.return_value
    response.headers = {"Retry-After": "3"}
    if failure == "connect":
        post.side_effect = operations.requests.exceptions.ConnectTimeout()
    elif failure == "read":
        post.side_effect = operations.requests.exceptions.ReadTimeout()
    elif failure == "body":
        response.json.side_effect = operations.requests.ConnectionError(ReadTimeoutError(None, None, "body stalled"))
    elif failure == "json":
        response.status_code = 429
        response.json.side_effect = operations.requests.exceptions.JSONDecodeError("bad JSON", "", 0)
    else:
        response.json.return_value = {"ErrorCode": True}

    arguments = dict(characterId="1", instanceId="100", plugs=[{"socketIndex": 0, "plug": 12}])
    with caplog.at_level(logging.INFO, logger=operations.__name__):
        result = operations.execute("socket", _OPERATION, **arguments)
    assert result["status"] == "unknown"
    attempts = json.loads(store.rows["owner-99", _OPERATION]["socketDiagnostics"])
    attempt, = attempts
    assert (attempt["reason"], attempt["responsePhase"], attempt.get("httpStatus")) == (
        reason, phase, http_status)
    assert any('"' + reason + '"' in record.message for record in caplog.records)
    if http_status is not None:
        assert attempt["retryAfterSeconds"] == 3
        response.close.assert_called_once()
    post.assert_called_once()


def test_socket_batch_acceptance_does_not_wait_for_inventory(setup_move):
    _, post, get = setup_move
    data = operations.polling.read_prepared("99", "profile")
    data["rows"][0]["sockets"].append({"plugHash": 11})
    data["sourceMintedAt"] = "2020-01-01T00:00:00Z"
    outcome = operations.execute("socket", _OPERATION, characterId="1", instanceId="100",
                                 plugs=[{"socketIndex": 0, "plug": 12}, {"socketIndex": 1, "plug": 13}])
    assert outcome["status"] == "accepted"
    assert [step["status"] for step in outcome["steps"]] == ["accepted", "accepted"]
    assert post.call_count == 2
    assert operations.execute("socket", _OPERATION, characterId="1", instanceId="100",
                              plugs=[{"socketIndex": 0, "plug": 12}, {"socketIndex": 1, "plug": 13}]) == outcome
    assert post.call_count == 2
    get.assert_not_called()


def test_socket_ack_lost_before_journal_update_does_not_redispatch(setup_move, monkeypatch):
    from azure.core.exceptions import AzureError

    store, post, _ = setup_move
    monkeypatch.setattr(store, "update_entity", Mock(side_effect=AzureError("write interrupted")))
    arguments = dict(characterId="1", instanceId="100", plugs=[{"socketIndex": 0, "plug": 12}])
    result = operations.execute("socket", _OPERATION, **arguments)
    assert result["status"] == "accepted" and result["published"] is False
    assert operations.execute("socket", _OPERATION, **arguments)["status"] == "inFlight"
    post.assert_called_once()


def test_existing_timer_releases_socket_guard_without_a_connector_read(setup_move, monkeypatch):
    import json
    from datetime import datetime, timezone

    from azure.data.tables import TableEntity

    store, post, _ = setup_move
    data = operations.polling.read_prepared("99", "profile")
    arguments = dict(characterId="1", instanceId="100", plugs=[{"socketIndex": 0, "plug": 12}])
    post.side_effect = operations.requests.exceptions.ReadTimeout()
    assert operations.execute("socket", _OPERATION, **arguments)["status"] == "unknown"

    key = ("owner-99", _OPERATION)
    receipt = TableEntity(store.rows[key])
    receipt.metadata["etag"] = "socket-etag"
    store.rows[key] = receipt
    completed = json.loads(receipt["endpointTimes"])["Items/InsertSocketPlugFree"]
    data["sourceMintedAt"] = datetime.fromtimestamp(completed + 1, timezone.utc).isoformat()
    data["rows"][0]["sockets"][0]["plugHash"] = 12

    timer_fetch = Mock(return_value=data)
    monkeypatch.setattr(operations.polling, "tick", timer_fetch)
    rahool.poll()
    timer_fetch.assert_called_once()
    assert store.rows[key]["status"] == "reconciled"
    assert operations.execute("socket", _OPERATION, **arguments)["status"] == "reconciled"
    post.assert_called_once()


def test_valid_bungie_throttle_response_is_rejected_without_redelivery(setup_move):
    import json

    store, post, _ = setup_move
    response = post.return_value
    response.status_code = 429
    response.headers = {"Retry-After": "3"}
    response.json.return_value = {"ErrorCode": 36, "ErrorStatus": "ThrottleLimitExceeded", "ThrottleSeconds": 3}
    arguments = dict(characterId="1", instanceId="100", plugs=[{"socketIndex": 0, "plug": 12}])
    result = operations.execute("socket", _OPERATION, **arguments)
    assert result["status"] == "rejected"
    assert result["steps"][0]["throttleSeconds"] == 3
    diagnostics, = json.loads(store.rows["owner-99", _OPERATION]["socketDiagnostics"])
    assert (diagnostics["httpStatus"], diagnostics["retryAfterSeconds"]) == (429, 3)
    assert operations.execute("socket", _OPERATION, **arguments) == result
    post.assert_called_once()


def test_redirect_success_envelope_does_not_acknowledge_socket(setup_move):
    _, post, _ = setup_move
    post.return_value.status_code = 302
    post.return_value.is_redirect = True
    result = operations.execute("socket", _OPERATION, characterId="1", instanceId="100",
                                plugs=[{"socketIndex": 0, "plug": 12}])
    assert result["status"] == "unknown"


def test_cancelled_waiter_does_not_replay_inflight_socket_step(setup_move):
    import asyncio
    from threading import Event

    store, post, _ = setup_move
    dispatched, reply = Event(), Event()
    arguments = dict(characterId="1", instanceId="100", plugs=[{"socketIndex": 0, "plug": 12}])

    def bungie(*args, **kwargs):
        dispatched.set()
        assert reply.wait(2)
        return post.return_value

    post.side_effect = bungie

    async def cancel_waiter():
        task = asyncio.create_task(asyncio.to_thread(operations.execute, "socket", _OPERATION, **arguments))
        try:
            assert await asyncio.to_thread(dispatched.wait, 2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert store.rows["owner-99", _OPERATION]["status"] == "inFlight"
        finally:
            reply.set()

    asyncio.run(cancel_waiter())  # The executor drains before the event loop exits.
    assert operations.execute("socket", _OPERATION, **arguments)["status"] == "accepted"
    post.assert_called_once()
