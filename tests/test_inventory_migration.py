"""Compare synthetic, same-window inventory observations without network or credentials."""
import gzip
import json
from pathlib import Path
from unittest.mock import Mock, call

import azure.functions as func
import pytest
import yaml

import function_app as app
from admin.inventory_reads import characters, details, inventory

A, B = "9007199254740992", "9007199254740993"
OPERATIONS = {
    "/vault": ("getVaultInventory", "search_inventory"),
    "/vault/decoded": ("decodeVaultInventory", "get_item_details"),
    "/characters": ("getCharacterEquipment", "get_character"),
    "/characters/decoded": ("decodeCharacterEquipment", "get_item_details"),
}


def test_deprecation_scope_and_successors():
    spec = yaml.safe_load(Path("static/openapi.yaml").read_text())
    deprecated = {(path, verb): op for path, methods in spec["paths"].items()
                  for verb, op in methods.items() if op.get("deprecated") is True}
    assert set(deprecated) == {(path, "get") for path in OPERATIONS}
    for path, (operation, successor) in OPERATIONS.items():
        op = deprecated[path, "get"]
        assert op["operationId"] == operation
        assert successor in op["description"]
        assert "inventory-migration.md" in op["description"]
        assert op.get("security", spec["security"]) == [{"function_key": []}]


def request(path, **params):
    return func.HttpRequest(method="GET", url="https://example.test/api/" + path,
                            headers={}, params=params, body=b"")


@pytest.fixture
def assistant(monkeypatch):
    fake = Mock()
    monkeypatch.setattr(app, "assistant", fake)
    return fake


@pytest.fixture
def mcp(monkeypatch):
    # The migrated client may only use the supplied read tools.
    def blocked(*args, **kwargs):
        pytest.fail("Unexpected network or legacy REST call")

    monkeypatch.setattr("socket.socket.connect", blocked)
    for name in ("vault", "vault_decoded", "characters", "characters_decoded"):
        monkeypatch.setattr(app, name, blocked)

    def invoke(name, args):
        if name == "search_inventory":
            assert args["limit"] == 200
            rows = {
                "is:invault": [{"name": "Twin", "itemHash": 7, "itemInstanceId": i, "location": "Vault"}
                               for i in (B, A)] + [{"itemHash": 8, "quantity": 4, "location": "Vault"}],
                "is:oncharacter -is:equipped": [
                    {"characterId": "c1", "itemHash": 9, "itemInstanceId": "33", "location": "Hunter"}],
            }[args["query"]]
            return {"items": rows, "count": len(rows), "total": len(rows)}
        if name == "get_profile":
            return {"characters": [{"characterId": c, "class": "Hunter", "power": 100} for c in ("c1", "c2")]}
        if name == "get_character":
            equipped = [{"itemInstanceId": "44", "itemHash": 9}] if args["character_id"] == "c1" else []
            return {"equipped": equipped, "power": 100, "class": "Hunter"}
        assert name == "get_item_details"
        return [{"itemInstanceId": i, "stats": {"Range": 45},
                 "sockets": [{"socketIndex": 0, "plugHash": 23}]}
                if i != B else {"itemInstanceId": i, "error": "unavailable"}
                for i in reversed(args["item_instance_ids"])]
    return invoke


def test_vault_matches_raw_stacks_and_ids(mcp):
    raw = [{"itemInstanceId": A, "itemHash": 7, "quantity": 1},
           {"itemInstanceId": B, "itemHash": 7, "quantity": 1},
           {"itemHash": 8, "quantity": 4}]
    rows = inventory(mcp, "is:invault")
    assert all(row["location"] == "Vault" for row in rows)

    def projected(items):
        return sorted((r["itemHash"], r.get("itemInstanceId"), r.get("quantity", 1)) for r in items)

    assert projected(rows) == projected(raw)


def check_decoded(rows, mcp, legacy):
    current = details(mcp, rows)
    for item in legacy:
        detail = current[item["itemInstanceId"]]
        assert detail["stats"] == item["stats"]
        assert {s["socketIndex"]: s["plugHash"] for s in detail["sockets"]} == {
            s["socketIndex"]: s["equipped"]["hash"] for s in item["perks"]["sockets"]}
    return current


def decoded_item(key):
    return {"itemInstanceId": key, "stats": {"Range": 45},
            "perks": {"sockets": [{"socketIndex": 0, "equipped": {"hash": 23}}]}}


def test_decoded_vault_joins_by_string_id_and_preserves_unknowns(mcp):
    found = check_decoded(inventory(mcp, "is:invault"), mcp, [decoded_item(A)])
    assert set(found) == {A}


def test_characters_match_raw_per_character_and_separate_equipment(mcp):
    legacy = {"c1": {"light": 100, "items": [{"itemInstanceId": "33"}]}, "c2": {"light": 100, "items": []}}
    current = characters(mcp)
    assert current.keys() == legacy.keys()
    for cid, row in current.items():
        assert row["power"] == legacy[cid]["light"]
        assert [i["itemInstanceId"] for i in row["carried"]] == [i["itemInstanceId"] for i in legacy[cid]["items"]]
    assert current["c1"]["equipped"][0]["itemInstanceId"] == "44"


def test_decoded_character_matches_installed_plugs(mcp):
    legacy = [{"charId": "c1", "items": [decoded_item("33")]}]
    current = characters(mcp)
    for char in legacy:
        check_decoded(current[char["charId"]]["carried"], mcp, char["items"])


def test_partition_and_batch_limits():
    rows = [{"itemInstanceId": str(i)} for i in range(201)]

    def invoke(name, args):
        if name == "get_item_details":
            assert 1 <= len(args["item_instance_ids"]) <= 15
            return [{"itemInstanceId": i} for i in args["item_instance_ids"]]
        subset = {"is:invault": rows, "is:invault is:primary": rows[:100],
                  "is:invault -is:primary": rows[100:]}[args["query"]]
        return {"count": min(len(subset), 200), "total": len(subset), "items": subset[:200]}

    assert len(details(invoke, inventory(invoke, "is:invault"))) == 201
    with pytest.raises(ValueError, match="Incomplete"):
        inventory(invoke, "is:invault", splits=())


@pytest.mark.parametrize("name,method,payload", [
    ("vault", "get_vault", [{"itemHash": 1}, {"itemHash": 2}]),
    ("characters", "get_characters", {"c1": {"items": [1, 2]}, "c2": {"items": [3, 4]}}),
    ("vault_decoded", "decode_vault", [decoded_item(A)]),
    ("characters_decoded", "decode_characters", [{"charId": "c1", "items": [decoded_item(A)]}]),
])
def test_legacy_get_compatibility(assistant, name, method, payload):
    handler = getattr(app, name)
    backend = getattr(assistant, method)
    path = name.replace("_", "/")
    assert handler(request(path, limit="bad")).status_code == 400
    backend.assert_not_called()
    backend.return_value = payload, 200
    response = handler(request(path, offset="1", limit="1", includePerks="true", compress="true"))
    assert response.status_code == 200
    body = json.loads(gzip.decompress(response.get_body()))
    if name == "vault":
        assert body == [{"itemHash": 2}]
    elif name == "characters":
        assert body == {"c1": {"items": [2]}, "c2": {"items": [4]}}
    else:
        backend.assert_called_once_with(limit=1, offset=1, include_perks=True, force_refresh=False)
        assert body == payload
    backend.return_value = ([] if name.endswith("_decoded") else None), 404
    assert handler(request(path)).status_code == 404


@pytest.mark.skipif(not hasattr(app, "refresh_inventory"), reason="Timer disabled at import")
def test_retained_snapshot_refresh(assistant, monkeypatch):
    monkeypatch.delenv("VAULT_REFRESH_INTERVAL_MINUTES", raising=False)
    for method in ("get_vault", "get_characters", "decode_vault", "decode_characters"):
        getattr(assistant, method).return_value = [], 200
    app.refresh_inventory(None)
    assert assistant.mock_calls == [
        call.get_vault(), call.decode_vault(include_perks=True, force_refresh=True),
        call.get_characters(), call.decode_characters(include_perks=True, force_refresh=True)]


def test_dim_round_trip_uses_session_membership(assistant):
    assistant.save_dim_backup.return_value = {"blob": "sample"}, 200
    assistant.get_session.return_value = {"membership_id": "member"}
    assistant.list_dim_backups.return_value = {"backups": ["sample"]}, 200
    req = func.HttpRequest(method="POST", url="https://example.test/api/dim/backup", headers={},
                           params={}, body=b'{"membership_id":"member","dim_backup":"{}"}')
    assert app.dim_backup(req).status_code == 200
    assistant.save_dim_backup.assert_called_once_with("member", "{}")
    assert json.loads(app.dim_list(request("dim/list")).get_body()) == {"backups": ["sample"]}
    assistant.list_dim_backups.assert_called_once_with("member")


@pytest.fixture
def persistence(monkeypatch):
    from VaultSentinelPlatform.vault import assistant as vault

    monkeypatch.setattr(vault.ManifestCache, "instance", Mock())
    service = vault.VaultAssistant(api_key="fixture", storage_conn_str="UseDevelopmentStorage=true",
                                   table_name="sessions", blob_container="vault",
                                   api_base="https://example.test", timeout=5)
    monkeypatch.setattr(service, "get_session", Mock(return_value={
        "membership_id": "member", "membership_type": "3", "access_token": "fixture"}))
    monkeypatch.setattr(service, "get_bungie_profile_last_modified", Mock(return_value=(None, 200)))
    monkeypatch.setattr(service, "_fetch_item_components_map", Mock(return_value={}))
    monkeypatch.setattr(vault, "load_blob", Mock(return_value=b'[{"itemHash":7},{"itemHash":7}]'))
    save = Mock()
    monkeypatch.setattr(vault, "save_blob", save)
    database = Mock()
    monkeypatch.setattr(vault, "VaultSentinelDBAgent", database)
    return service, database.instance.return_value, save


def test_forced_decode_still_syncs_full_snapshot(monkeypatch, persistence):
    from VaultSentinelPlatform.vault import assistant as vault

    service, database, save = persistence
    full = [decoded_item(A), decoded_item(B)]
    model = Mock(items=[Mock(model_dump=Mock(return_value=item)) for item in full])
    monkeypatch.setattr(vault.VaultModel, "from_components", Mock(return_value=model))
    assert service.decode_vault(include_perks=True, force_refresh=True, limit=1) == (full[:1], 200)
    database.persist_vault.assert_called_once_with(model, "member", "3")
    assert json.loads(save.call_args.args[-1]) == full


def test_changed_partition_is_rejected():
    row = {"itemInstanceId": A}
    search = Mock(side_effect=[{"total": 2, "count": 1, "items": [row]},
                               {"total": 1, "count": 1, "items": [row]},
                               {"total": 1, "count": 1, "items": [row]}])
    with pytest.raises(ValueError, match="changed"):
        inventory(search, "is:invault")


def test_forced_character_decode_syncs_all_items_despite_paging(monkeypatch, persistence):
    from VaultSentinelPlatform.vault import assistant as vault

    service, database, save = persistence
    raw = {"c1": {"characterId": "c1", "items": [{"itemHash": 7}, {"itemHash": 7}]}}
    monkeypatch.setattr(vault, "load_blob", Mock(return_value=json.dumps(raw).encode()))
    full = [decoded_item(A), decoded_item(B)]
    model = Mock(items=[Mock(model_dump=Mock(return_value=item)) for item in full])
    model.model_dump.return_value = {"charId": "c1"}
    monkeypatch.setattr(vault.CharacterModel, "from_components", Mock(return_value=model))
    page, status = service.decode_characters(include_perks=True, force_refresh=True, limit=1, offset=1)
    assert status == 200
    assert page == [{"charId": "c1", "items": full[1:]}]
    database.persist_characters.assert_called_once_with([model], "member", "3")
    assert json.loads(save.call_args.args[-1]) == [{"charId": "c1", "items": full}]


def test_complete_page_rejects_duplicate_instances_but_preserves_stacks():
    stack = {"itemHash": 8, "quantity": 2}
    search = Mock(return_value={"count": 2, "total": 2, "items": [stack, stack]})
    assert inventory(search, "is:invault") == [stack, stack]
    search.return_value["items"] = [{"itemInstanceId": A}] * 2
    with pytest.raises(ValueError, match="changed"):
        inventory(search, "is:invault")


def test_equal_count_substitution_during_split_is_rejected():
    def page(key, total):
        return {"count": 1, "total": total, "items": [{"itemInstanceId": key}]}

    search = Mock(side_effect=[page(A, 2), page(B, 1), page("33", 1)])
    with pytest.raises(ValueError, match="changed"):
        inventory(search, "is:invault")


@pytest.mark.parametrize("change", ["owner", "equipped", "power", "class"])
def test_character_snapshot_drift_fails_closed(mcp, change):
    def changed(name, args):
        result = mcp(name, args)
        if name == "search_inventory" and change == "owner":
            result["items"][0]["characterId"] = "unknown"
        if name == "search_inventory" and change == "equipped":
            result["items"][0]["itemInstanceId"] = "44"
        if name == "get_character" and change in ("power", "class"):
            result[change] = 99 if change == "power" else "Warlock"
        return result

    with pytest.raises(ValueError, match="Restart"):
        characters(changed)
