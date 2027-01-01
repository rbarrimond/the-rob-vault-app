"""Exercise the Function, real token validation and SDK transport with offline keys."""
import asyncio
from contextlib import contextmanager
import json
from pathlib import Path
import time
from unittest.mock import Mock

import azure.functions as func
from azure.core import MatchConditions
from azure.core.exceptions import ResourceExistsError, ResourceModifiedError, ResourceNotFoundError
from azure.data.tables import TableEntity
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

import function_app
from VaultSentinelPlatform.api import banshee_auth as auth
from VaultSentinelPlatform.api import banshee_mcp as mcp
from VaultSentinelPlatform.exceptions import DependencyUnavailableError

HOST = "test.azurewebsites.net"
URL = f"https://{HOST}/api/banshee/mcp"
TENANT, AUDIENCE, USER, CLIENT = [str(i) * 8 + "-1111-4111-8111-111111111111" for i in range(1, 5)]
SCOPE = f"api://{TENANT}/banshee-test/manifest.read"
ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(autouse=True)
def setup(monkeypatch):
    for k, v in {
        "WEBSITE_HOSTNAME": HOST, "BANSHEE_TENANT_ID": TENANT, "BANSHEE_AUDIENCE": AUDIENCE,
        "BANSHEE_SCOPE": SCOPE, "BANSHEE_USERS": USER, "BANSHEE_CLIENTS": CLIENT,
        "BANSHEE_LIMIT_TABLE": "BansheeLimits",
    }.items():
        monkeypatch.setenv(k, v)
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True)
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda self: {"keys": [dict(jwk, kid="test")]})
    auth._keys.cache_clear()
    monkeypatch.setattr(auth, "_table", Mock(side_effect=AssertionError("Unexpected storage access")))


def token(key=KEY, **overrides):
    now = int(time.time())
    claims = dict(iss=ISSUER, aud=AUDIENCE, iat=now, nbf=now, exp=now+600, tid=TENANT,
                  ver="2.0", oid=USER, azp=CLIENT, scp="extra manifest.read")
    return jwt.encode({**claims, **overrides}, key, algorithm="RS256", headers={"kid": "test"})


def request(method="tools/list", params=None, bearer=None, verb="POST", headers=None, body=None):
    message = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if not method.startswith("notifications/"):
        message["id"] = 1
    h = {"Host": HOST, "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if bearer:
        h["Authorization"] = "Bearer " + bearer
    req = func.HttpRequest(verb, URL, headers={**h, **(headers or {})},
                           body=body if body is not None else json.dumps(message).encode())
    return asyncio.run(function_app.banshee_mcp(req))


def test_discovery_and_challenge():
    assert json.loads(function_app.banshee_resource_metadata(None).get_body()) == {
        "resource": URL, "authorization_servers": [ISSUER], "scopes_supported": [SCOPE, SCOPE.replace("manifest.read", "weapons.read"), SCOPE.replace("manifest.read", "query.read"), SCOPE.replace("manifest.read", "inventory.read")],
        "bearer_methods_supported": ["header"],
    }
    res = request(headers={"x-functions-key": "unused", "x-banshee-gateway": "unused"})
    assert res.status_code == 401
    assert f'https://{HOST}/.well-known/oauth-protected-resource/api/banshee/mcp' in res.headers["WWW-Authenticate"]
    assert SCOPE in res.headers["WWW-Authenticate"]


def test_legacy_configuration_fails_closed(monkeypatch):
    monkeypatch.setenv("BANSHEE_SCOPE", SCOPE.replace("manifest.read", "weapons.read"))
    assert request().status_code == 404
    assert function_app.banshee_metadata(None).status_code == 404


@pytest.mark.parametrize("setting", [
    "BANSHEE_USERS", "BANSHEE_CLIENTS", "BANSHEE_AUDIENCE", "BANSHEE_TENANT_ID",
    "BANSHEE_SCOPE", "BANSHEE_LIMIT_TABLE", "WEBSITE_HOSTNAME",
])
def test_disabled_or_missing_configuration(monkeypatch, setting):
    monkeypatch.setenv(setting, "")
    assert request().status_code == 404
    assert function_app.banshee_metadata(None).status_code == 404


@pytest.mark.parametrize("claims,status", [
    ({"iss": "https://invalid.test/"}, 401), ({"aud": "health"}, 401), ({"tid": USER}, 401),
    ({"aud": [AUDIENCE, "health"]}, 401), ({"ver": "1.0"}, 401), ({"exp": 1}, 401),
    ({"nbf": 4102444800}, 401), ({"scp": "weapons.read.all"}, 403), ({"scp": ""}, 403), ({"scp": "manifest.read.all"}, 403), ({"azp": USER}, 403),
    ({"oid": CLIENT}, 403), ({"oid": None}, 403), ({"scp": None}, 403), ({"idtyp": "app"}, 403),
])
def test_deny_ineligible_tokens(claims, status):
    assert request(bearer=token(**claims)).status_code == status
    auth._table.assert_not_called()


def test_invalid_signature_and_transport():
    assert request(bearer=token(rsa.generate_private_key(public_exponent=65537, key_size=2048))).status_code == 401
    assert request(bearer="invalid").status_code == 401
    assert request(headers={"Host": "elsewhere.test"}).status_code == 421
    assert request(headers={"Origin": "https://elsewhere.test"}).status_code == 403
    assert request(bearer=token(), verb="GET").status_code == 405
    assert request(bearer=token(), body=b"X"*65537).status_code == 413
    assert request(bearer=token()).status_code == 503


@pytest.fixture
def signed_in(monkeypatch):
    take = Mock(return_value=True)
    monkeypatch.setattr(auth, "_take", take)
    return token()


def test_protocol(signed_in):
    r = request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "offline", "version": "1"}}, signed_in)
    assert r.status_code == 200
    result = json.loads(r.get_body())["result"]
    assert result["serverInfo"]["name"] == "VaultSentinelMCP"
    assert "tools" in result["capabilities"]
    assert request("notifications/initialized", bearer=signed_in).status_code == 202
    tools = json.loads(request(bearer=signed_in).get_body())["result"]["tools"]
    assert {t["name"] for t in tools} == {"calculateBansheeWeaponStats", "searchBansheeWeapons", "getBansheeSockets",
                                           "searchBansheeArmor", "getBansheeArmorSockets", "getBansheeUpgradeCosts"}
    assert all(t["annotations"]["readOnlyHint"] and not t["inputSchema"]["additionalProperties"] for t in tools)
    assert auth._take.call_count == 3


def call(bearer, tool_name, **arguments):
    res = request("tools/call", {"name": tool_name, "arguments": arguments}, bearer)
    assert res.status_code == 200
    return json.loads(res.get_body())["result"]


def test_tool_dispatch(signed_in, monkeypatch):
    read = Mock(return_value={"rows": [], "manifestVersion": "test", "nextOffset": None})
    monkeypatch.setattr(mcp, "_read", read)
    assert call(signed_in, "searchBansheeWeapons", perk="Alpha", limit=1)["structuredContent"] == read.return_value
    assert read.call_args.args[0].params["fetch"] == 2
    assert call(signed_in, "getBansheeSockets", weaponHash=4294967295, slot=0)["isError"] is False
    assert read.call_args.args[0].item_hash == 4294967295
    for name, args in [("query", {}), ("searchBansheeArmor", {"sql": "no"}),
                       ("getBansheeArmorSockets", {"armorHash": 0}), ("getBansheeSockets", {}), ("getBansheeSockets", {"weaponHash": -1}),
                       ("searchBansheeWeapons", {"sql": "invalid"}), ("searchBansheeWeapons", {"code": "invalid"}),
                       ("searchBansheeWeapons", {"limit": 201}), ("searchBansheeWeapons", {"perk2": "Beta"})]:
        assert call(signed_in, name, **args)["isError"]
    assert read.call_count == 2
    for error in [KeyError("sensitive"), DependencyUnavailableError("sensitive"), RuntimeError("sensitive")]:
        read.side_effect = error
        result = call(signed_in, "getBansheeSockets", weaponHash=42)
        assert result["isError"] and "sensitive" not in str(result)


def test_shared_throttle(monkeypatch):
    table = Mock()
    monkeypatch.setattr(auth, "_table", lambda: table)
    monkeypatch.setattr(auth, "time", Mock(time=lambda: 125))
    row = TableEntity(PartitionKey="banshee", RowKey=USER, Minute=2, Calls=59)
    row._metadata["etag"] = "version"
    table.get_entity.side_effect = [ResourceNotFoundError(), row]
    table.create_entity.side_effect = ResourceExistsError()
    assert auth._take(USER)
    table.update_entity.assert_called_once_with(row, etag="version", match_condition=MatchConditions.IfNotModified)
    table.get_entity.side_effect = None
    table.get_entity.return_value = row
    res = request("tools/call", bearer=token())
    assert res.status_code == 429 and res.headers["Retry-After"] == "55"
    stale = TableEntity(PartitionKey="banshee", RowKey=USER, Minute=1, Calls=60)
    stale._metadata["etag"] = "old"
    table.get_entity.side_effect = [stale, row]
    table.update_entity.side_effect = ResourceModifiedError()
    assert not auth._take(USER)


def test_legacy_paths_and_keys():
    assert json.loads(Path("host.json").read_text())["extensions"]["http"]["routePrefix"] == ""
    routes = {t.route: str(t.auth_level) for f in function_app.app.get_functions()
              if hasattr(t := f.get_trigger(), "route")}
    public = {"api/health", "api/auth", "api/assistant/init", "api/banshee/mcp",
              ".well-known/oauth-protected-resource", ".well-known/oauth-protected-resource/api/banshee/mcp"}
    assert {r for r in routes if routes[r] == "ANONYMOUS"} == public
    assert {r for r in routes if routes[r] == "FUNCTION"} == {
        "api/" + item for item in ("session", "session/token", "token/refresh", "vault", "characters",
                                  "vault/decoded", "characters/decoded", "manifest/item", "dim/backup",
                                  "dim/list", "query", "static/{filename}", "save")}


def test_sdk_client_round_trip(monkeypatch, signed_in):
    """Run the official MCP client over an in-process Function HTTP adapter."""
    import httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client
    from test_banshee import manifest
    from VaultSentinelPlatform.manifest.cache import ManifestCache

    cache = ManifestCache()
    cache._blob_store = Mock()
    cache._blob_store.get_manifest_index.return_value = {"version": "fixture", "sqlite_path": "test"}
    cache._blob_store.load_manifest_bytes.return_value = manifest()
    monkeypatch.setattr(ManifestCache, "_instance", cache)

    async def http(request):
        assert str(request.url) == URL
        req = func.HttpRequest(request.method, URL, headers=dict(request.headers), body=await request.aread())
        response = await function_app.banshee_mcp(req)
        return httpx.Response(response.status_code, headers=dict(response.headers), content=response.get_body())

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(http),
                                     headers={"Authorization": "Bearer " + signed_in}) as client:
            async with streamable_http_client(URL, http_client=client) as (rx, tx, _):
                async with ClientSession(rx, tx) as session:
                    await session.initialize()
                    assert len((await session.list_tools()).tools) == 6
                    costs = await session.call_tool("getBansheeUpgradeCosts", {"itemHash": 3000000000})
                    assert costs.structuredContent["rows"][0]["materials"][0]["name"] == "Glimmer"
                    assert costs.structuredContent["manifestVersion"] == "fixture"
                    armor = await session.call_tool("searchBansheeArmor", {"className": "Hunter"})
                    key = armor.structuredContent["rows"][0]["armor_hash"]
                    mods = await session.call_tool("getBansheeArmorSockets", {"armorHash": key, "plug": "Test Mod"})
                    assert mods.structuredContent["rows"][0]["energy_cost"] == 3
                    found = await session.call_tool("searchBansheeWeapons", {"type": "Hand Cannon", "limit": 1})
                    assert not found.isError
                    key = found.structuredContent["rows"][0]["weapon_hash"]
                    roll = await session.call_tool("calculateBansheeWeaponStats", {
                        "weaponHash": key, "selections": [{"slot": 0, "plugHash": 10}]})
                    assert not roll.isError and roll.structuredContent["stats"][0]["raw_total"] == 45
                    assert roll.structuredContent["manifestVersion"] == found.structuredContent["manifestVersion"]
                    info = await session.call_tool("getBansheeSockets", {"weaponHash": key, "limit": 2})
                    assert not info.isError and info.structuredContent["rows"]
                    assert info.structuredContent["manifestVersion"] == found.structuredContent["manifestVersion"]
    try:
        asyncio.run(asyncio.wait_for(run(), timeout=20))
    finally:
        cache.close()

def test_scope_isolation(signed_in, monkeypatch):
    read = Mock(return_value={"rows": [], "manifestVersion": "test", "nextOffset": None})
    monkeypatch.setattr(mcp, "_read", read)
    limited = token(scp="other weapons.read")
    both = token(scp="weapons.read manifest.read")

    def names(bearer):
        return {t["name"] for t in json.loads(request(bearer=bearer).get_body())["result"]["tools"]}

    assert len(names(both)) == 6
    assert names(limited) == {"calculateBansheeWeaponStats", "searchBansheeWeapons", "getBansheeSockets"}
    assert call(limited, "getBansheeUpgradeCosts", itemHash=1)["isError"]
    assert call(limited, "searchBansheeArmor", name="Helm")["isError"]
    assert call(limited, "getBansheeArmorSockets", armorHash=1)["isError"]
    read.assert_not_called()
    assert not call(limited, "calculateBansheeWeaponStats", weaponHash=1)["isError"]
    assert call(limited, "calculateBansheeWeaponStats", weaponHash=1, selections=[
        {"slot": 0, "plugHash": 10}, {"slot": 0, "plugHash": 11}])["isError"]
    assert not call(limited, "searchBansheeWeapons", name="Test")["isError"]
    assert not call(limited, "getBansheeSockets", weaponHash=1)["isError"]
    assert not call(both, "searchBansheeArmor")["isError"]
    assert len(names(signed_in)) == 6
    assert len(names(limited)) == 3


def test_equipped_roll_with_either_weapon_scope(monkeypatch, signed_in):
    from test_equipped_rolls import DISPLAY, fixture_bytes, snapshot
    from VaultSentinelPlatform.manifest.cache import ManifestCache

    cache = ManifestCache()
    cache._blob_store = Mock()
    cache._blob_store.get_manifest_index.return_value = {"version": "fixture", "sqlite_path": "test"}
    cache._blob_store.load_manifest_bytes.return_value = fixture_bytes()
    monkeypatch.setattr(ManifestCache, "_instance", cache)
    tool = "calculateBansheeWeaponStats"
    try:
        for bearer in (signed_in, token(scp="weapons.read")):
            result = call(bearer, tool, **snapshot())
            assert not result["isError"]
            data = result["structuredContent"]
            assert data["manifestVersion"] == "fixture"
            assert data["intrinsicBonus"] == "inferred_active"
            assert data["displayDeltas"] == dict.fromkeys(DISPLAY, 0)
            assert call(bearer, tool, **snapshot(), selections=[])["isError"]
            args = snapshot()
            args["instance"]["sockets"].pop()
            error = call(bearer, tool, **args)
            assert error["isError"] and args["instance"]["itemInstanceId"] not in json.dumps(error)
    finally:
        cache.close()


def test_upgrade_input_validation(signed_in, monkeypatch):
    read = Mock()
    monkeypatch.setattr(mcp, "_read", read)
    balance = {"itemHash": 1, "quantity": 2}
    for args in ({"inventory": [balance, balance]}, {"operation": "delete"}, {"slot": -1},
                 {"inventory": [{"itemHash": 1, "quantity": -1}]}, {"limit": 201}):
        assert call(signed_in, "getBansheeUpgradeCosts", itemHash=1, **args)["isError"]
    read.assert_not_called()


def test_protocol_and_tool_budgets_are_independent(monkeypatch):
    rows = {}

    def get(partition, key):
        if key not in rows:
            raise ResourceNotFoundError()
        return rows[key]

    def create(data):
        row = TableEntity(data)
        row._metadata["etag"] = "version"
        rows[row["RowKey"]] = row

    table = Mock()
    table.get_entity.side_effect = get
    table.create_entity.side_effect = create
    monkeypatch.setattr(auth, "_table", lambda: table)
    monkeypatch.setattr(auth, "time", Mock(time=lambda: 125))
    for _ in range(60):
        for method in ("initialize", "notifications/initialized", "tools/list", "tools/call"):
            protocol = auth._is_protocol(json.dumps({"method": method}).encode())
            assert auth._take(USER, protocol)
    assert not auth._take(USER)
    assert not auth._take(USER, True)
    auth.time.time = lambda: 180
    assert auth._take(USER)
    assert auth._take(USER, True)


@pytest.mark.parametrize("body", [b"[]", b"bad", b'{"method":[]}', b'{"method":"tools/call"}', b"{}"])
def test_unknown_or_tool_request_uses_tool_budget(body):
    assert not auth._is_protocol(body)


def test_socket_detail_contract(monkeypatch, signed_in):
    read = Mock(return_value={"rows": [], "manifestVersion": "fixture", "nextOffset": None})
    monkeypatch.setattr(mcp, "_read", read)
    for tool, key in [("getBansheeSockets", "weaponHash"), ("getBansheeArmorSockets", "armorHash")]:
        for mode in ("summary", "analysis", "full"):
            assert not call(signed_in, tool, **{key: 1, "detail": mode})["isError"]
            assert read.call_args.args[0].detail == mode
        assert call(signed_in, tool, **{key: 1, "detail": "invalid"})["isError"]


@pytest.fixture
def rahool_catalog(monkeypatch):
    from VaultSentinelPlatform.vault import rahool

    def resolve(hashes, table):
        names = {"10": "Master Rahool", "20": "Gear", "30": "Glimmer",
                 "42": "Owned Gear", "50": "Plug", "60": "Range", "70": "Strand"}
        if table == "DestinyLoadoutNameDefinition":
            return {
                key: {"name": names[key], "hash": int(key), "index": 7, "redacted": False}
                for key in hashes if key == "70"
            }
        return {key: {"displayProperties": {"name": names[key]}} for key in hashes if key in names}

    service = Mock()
    service.resolve_many.side_effect = resolve
    catalog = Mock()

    @contextmanager
    def definitions():
        yield catalog.version, service

    catalog.version = "test-manifest"
    catalog.definition_snapshot = definitions
    monkeypatch.setattr(rahool.ManifestCache, "instance", lambda: catalog)
    monkeypatch.delenv("AZURE_STORAGE_CONNECTION_STRING", raising=False)
    return catalog, service


def test_rahool_owner_and_refresh(signed_in, monkeypatch, rahool_catalog):
    from VaultSentinelPlatform.vault import rahool
    monkeypatch.setenv("RAHOOL_MEMBERSHIP_ID", "123")
    monkeypatch.setenv("RAHOOL_OWNER_OID", USER)
    monkeypatch.setattr(rahool, "_snapshot", None)
    name = "searchRahoolInventory"
    profile = {"profileInventory": {"data": {"items": [
        {"itemHash": 42, "bucketHash": 138197802, "itemInstanceId": "1234"},
        {"itemHash": 42, "bucketHash": 138197802, "itemInstanceId": "5678"}]}},
        "characterEquipment": {"data": {}}, "characterInventories": {"data": {}},
        "itemComponents": {k: {"data": {}} for k in ("instances", "stats", "sockets", "reusablePlugs")}}
    profile["itemComponents"]["instances"]["data"] = {"1234": {
        "gearTier": 5, "damageType": 7, "quality": 42, "canEquip": True,
        "energy": {"energyUsed": 10, "energyCapacity": 11, "energyUnused": 1},
    }}
    profile["itemComponents"]["stats"]["data"]["1234"] = {"stats": {"60": {"value": 42}}}
    profile["itemComponents"]["sockets"]["data"]["1234"] = {"sockets": [{"plugHash": 50}]}
    profile["itemComponents"]["reusablePlugs"]["data"]["1234"] = {
        "plugs": {"0": [{"plugItemHash": 50, "canInsert": True}]}}
    fetch = Mock(return_value=profile)
    monkeypatch.setattr(rahool, "download", fetch)
    item = Mock(return_value={"perks": {"data": {"perks": [{"perkHash": 55}]}},
                              "objectives": {"data": {"objectives": [{"progress": 2}]}},
                              "plugObjectives": None})
    monkeypatch.setattr(rahool, "_request", item)
    assert call(signed_in, name)["isError"]
    bearer = token(scp="manifest.read inventory.read")
    first = call(bearer, name, limit=1)["structuredContent"]
    assert first["total"] == 2 and first["nextOffset"] == 1
    assert first["manifestVersion"] == "test-manifest"
    assert first["rows"][0]["itemName"] == "Owned Gear"
    assert first["rows"][0]["gearTier"] == 5
    assert first["rows"][0]["damageType"] == 7
    assert first["rows"][0]["energy"] == {"energyUsed": 10, "energyCapacity": 11}
    assert "stats" not in first["rows"][0] and "raw" not in first["rows"][0]
    detail = call(bearer, name, instanceId="1234", details=True)["structuredContent"]["rows"][0]
    assert detail["gearTier"] == 5
    assert detail["stats"]["60"]["value"] == 42 and detail["statNames"]["60"] == "Range"
    assert detail["sockets"][0]["plugName"] == "Plug"
    assert detail["reusablePlugs"]["0"][0]["plugName"] == "Plug"
    item.assert_not_called()
    analysis = call(bearer, name, instanceId="1234", detail="analysis")["structuredContent"]["rows"][0]
    assert analysis["canEquip"] is True and analysis["energy"]["energyUnused"] == 1
    assert analysis["activePerks"] == [{"perkHash": 55}]
    assert analysis["objectives"] == [{"progress": 2}]
    assert "raw" not in analysis and analysis["itemDetailsStatus"] == "checked"
    full = call(bearer, name, instanceId="1234", detail="full")["structuredContent"]["rows"][0]
    assert full["raw"]["instance"]["quality"] == 42
    assert full["raw"]["item"]["itemInstanceId"] == "1234"
    assert full["raw"]["supplemental"]["objectives"]["data"]["objectives"] == [{"progress": 2}]
    assert item.call_args_list[0].args == ("123", "Item/1234/", rahool._ITEM_COMPONENTS)
    assert call(bearer, name, detail="verbose")["isError"]
    second = call(bearer, name, snapshot=first["snapshot"], offset=1)["structuredContent"]
    assert second["rows"][0]["instanceId"] == "5678"
    assert second["rows"][0]["gearTier"] is None
    fetch.assert_called_once_with("123")
    catalog, service = rahool_catalog
    service.resolve_many.reset_mock()
    unchanged = call(bearer, name, refresh=True)["structuredContent"]
    assert unchanged["snapshot"] == first["snapshot"]
    service.resolve_many.assert_not_called()
    catalog.version = "new-manifest"
    changed = call(bearer, name, refresh=True)["structuredContent"]
    assert changed["snapshot"] != first["snapshot"]
    assert changed["manifestVersion"] == "new-manifest"
    assert service.resolve_many.call_count == 2
    profile["profileInventory"]["data"]["items"].pop()
    assert call(bearer, name, refresh=True, snapshot=first["snapshot"])["structuredContent"]["restart"]
    monkeypatch.setenv("RAHOOL_OWNER_OID", CLIENT)
    assert call(bearer, name)["isError"]


def test_rahool_vendor_mirror(signed_in, monkeypatch, rahool_catalog):
    from VaultSentinelPlatform.vault import rahool
    monkeypatch.setenv("RAHOOL_MEMBERSHIP_ID", "123")
    monkeypatch.setenv("RAHOOL_OWNER_OID", USER)
    monkeypatch.setattr(rahool, "_vendor_cache", {})
    sale = {"itemHash": 20, "saleStatus": 1, "costs": [{"itemHash": 30, "quantity": 50}]}
    fetch = Mock(return_value={"vendors": {"data": {"10": {"enabled": True}}},
                               "sales": {"data": {"10": {"saleItems": {"1": sale}},
                                                  "11": {"saleItems": {"2": sale}}}}})
    monkeypatch.setattr(rahool, "_request", fetch)
    tool = "searchRahoolVendors"
    bearer = token(scp="query.read inventory.read")
    assert call(signed_in, tool, characterId="1")["isError"]
    assert call(bearer, tool, characterId="../")["isError"]
    fetch.assert_not_called()
    def read(character="1", **args):
        return call(bearer, tool, characterId=character, **args)["structuredContent"]
    assert read()["total"] == 2
    _, service = rahool_catalog
    service.resolve_many.reset_mock()
    row = read(vendorName="rahool")["rows"][0]
    assert row["itemName"] == "Gear"
    service.resolve_many.assert_not_called()
    assert row["costs"][0]["itemName"] == "Glimmer" and row["saleStatus"] == 1
    page = read(itemHash=20, limit=1)
    assert page["total"] == 2 and page["nextOffset"] == 1
    fetch.assert_called_once_with("123", "Character/1/Vendors/", "400,402")
    assert read("2", snapshot=page["snapshot"])["restart"]
    read(refresh=True)
    assert fetch.call_count == 3


def test_rahool_profile_shared_snapshot(signed_in, monkeypatch, rahool_catalog):
    from VaultSentinelPlatform.vault import rahool
    monkeypatch.setenv("RAHOOL_MEMBERSHIP_ID", "123")
    monkeypatch.setenv("RAHOOL_OWNER_OID", USER)
    monkeypatch.setattr(rahool, "_snapshot", None)
    profile = {
        "profileInventory": {"data": {"items": [
            {"itemHash": 42, "bucketHash": 138197802, "itemInstanceId": "1234"}]}},
        "characterEquipment": {"data": {}}, "characterInventories": {"data": {}},
        "itemComponents": {k: {"data": {}} for k in ("instances", "stats", "sockets", "reusablePlugs")},
        "profileCurrencies": {"data": {"items": [{"itemHash": 30, "quantity": 159653}]}},
        "characters": {"data": {"1": {"classType": 2, "light": 550}}},
        "characterLoadouts": {"data": {"1": {"loadouts": [
            {"nameHash": 70, "items": [{"itemInstanceId": "1234", "plugItemHashes": [50, 0, 42]}]},
            {"nameHash": 0, "items": [{"itemInstanceId": "0"}]}]}}},
    }
    fetch = Mock(return_value=profile)
    monkeypatch.setattr(rahool, "_request", fetch)
    bearer = token(scp="manifest.read inventory.read")
    assert call(signed_in, "getRahoolProfile")["isError"]
    assert call(bearer, "getRahoolProfile", characterId="../")["isError"]
    fetch.assert_not_called()
    vault = call(bearer, "searchRahoolInventory", location="vault")["structuredContent"]
    assert vault["total"] == 1
    currency = call(bearer, "searchRahoolInventory", itemHash=30,
                    snapshot=vault["snapshot"])["structuredContent"]
    assert currency["currencyCoverage"] and currency["total"] == 1
    assert currency["rows"][0]["quantity"] == 159653
    assert currency["rows"][0]["itemName"] == "Glimmer"
    assert currency["rows"][0]["location"] == "currency"
    assert currency["rows"][0]["gearTier"] is None
    default = call(bearer, "searchRahoolInventory")["structuredContent"]
    assert default["total"] == 1  # Existing unfiltered inventory count contract.
    result = call(bearer, "getRahoolProfile", characterId="1", currencyHash=30,
                  includeLoadouts=True, snapshot=vault["snapshot"])["structuredContent"]
    assert result["snapshot"] == vault["snapshot"]
    assert result["currencies"][0]["quantity"] == 159653
    assert result["characters"][0]["className"] == "Warlock"
    assert result["characters"][0]["light"] == 550
    assert result["loadouts"]["1"][0]["name"] == "Strand"
    assert result["loadouts"]["1"][0]["loadoutIndex"] == 0
    assert result["loadouts"]["1"][0]["items"][0]["plugItemHashes"] == [50, 0, 42]
    assert result["loadouts"]["1"][1]["empty"]
    assert result["loadouts"]["1"][1]["name"] is None
    fetch.assert_called_once_with("123", "", rahool._COMPONENTS)
    assert {"103", "200", "206"} <= set(rahool._COMPONENTS.split(","))

    # A currency-only change invalidates the common snapshot.
    profile["profileCurrencies"]["data"]["items"][0]["quantity"] = 0
    changed = call(bearer, "getRahoolProfile", refresh=True,
                   snapshot=vault["snapshot"])["structuredContent"]
    assert changed["restart"]
    zero = call(bearer, "getRahoolProfile", currencyHash=30)["structuredContent"]
    assert zero["currencies"][0]["quantity"] == 0

    # An unavailable component must not masquerade as a zero balance.
    profile.pop("profileCurrencies")
    profile.pop("characterLoadouts")
    unknown = call(bearer, "getRahoolProfile", includeLoadouts=True,
                   refresh=True)["structuredContent"]
    assert unknown["currencies"] is None and unknown["loadouts"] is None
    missing = call(bearer, "searchRahoolInventory", itemHash=30)["structuredContent"]
    assert missing["total"] == 0 and not missing["currencyCoverage"]


def test_rahool_move_requires_owner_and_delegated_write_scope(signed_in, monkeypatch):
    from VaultSentinelPlatform.vault import operations

    monkeypatch.setenv("RAHOOL_MEMBERSHIP_ID", "123")
    monkeypatch.setenv("RAHOOL_OWNER_OID", USER)
    monkeypatch.setattr(operations, "enabled", lambda: True)
    move = Mock(return_value={"status": "accepted"})
    monkeypatch.setattr(operations, "move_and_equip", move)
    args = dict(operationId="12345678-1234-1234-1234-123456789abc",
                instanceId="1", sourceCharacterId="2", targetCharacterId="3")
    name = "moveAndEquipRahoolItem"

    assert call(token(scp="manifest.read inventory.read"), name, **args)["isError"]
    writer = token(scp="manifest.read inventory.read inventory.write")
    assert call(writer, name, **args)["structuredContent"] == {"status": "accepted"}
    monkeypatch.setenv("RAHOOL_OWNER_OID", CLIENT)
    assert call(writer, name, **args)["isError"]
    move.assert_called_once_with(**args)


def test_rahool_standalone_write_tool_is_owner_scoped(signed_in, monkeypatch):
    from VaultSentinelPlatform.vault import operations

    monkeypatch.setenv("RAHOOL_MEMBERSHIP_ID", "123")
    monkeypatch.setenv("RAHOOL_OWNER_OID", USER)
    monkeypatch.setattr(operations, "enabled", lambda: True)
    execute = Mock(return_value={"status": "accepted"})
    monkeypatch.setattr(operations, "execute", execute)
    args = dict(operationId="12345678-1234-1234-1234-123456789abc",
                instanceId="1", characterId="2", locked=True)
    writer = token(scp="manifest.read inventory.read inventory.write")
    assert call(token(scp="manifest.read inventory.read"), "setRahoolItemLockState", **args)["isError"]
    assert call(writer, "setRahoolItemLockState", **args)["structuredContent"] == {"status": "accepted"}
    execute.assert_called_once_with("lock", **args)
