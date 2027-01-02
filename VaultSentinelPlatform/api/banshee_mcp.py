"""Stateless Banshee and owner-scoped Rahool MCP tools."""
import asyncio
import logging
import time

import azure.functions as func
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings

from . import banshee_metrics, rahool_tools
from VaultSentinelPlatform.vault import operations, rahool
from VaultSentinelPlatform.manifest import analytics, sql_worker
from VaultSentinelPlatform.exceptions import DependencyUnavailableError
from VaultSentinelPlatform.manifest.upgrade_costs import UpgradeCostQuery
from VaultSentinelPlatform.manifest.banshee import CatalogQuery, InvalidRoll, WeaponStatQuery
from VaultSentinelPlatform.manifest.cache import ManifestCache

_LOG = logging.getLogger(__name__)
_SERVER = Server("VaultSentinelMCP", version=sql_worker.VERSION)
_WEAPON_SERVER = Server("VaultSentinelMCP", version=sql_worker.VERSION)
_QUERY_SERVER = Server("VaultSentinelMCP", version=sql_worker.VERSION)
_SCHEMA = "getBansheeSchema"
_QUERY = "queryBanshee"
_COSTS = "getBansheeUpgradeCosts"
_CALCULATE = "calculateBansheeWeaponStats"
_SEARCH = "searchBansheeWeapons"
_SOCKETS = "getBansheeSockets"
_ARMOR = "searchBansheeArmor"
_ARMOR_SOCKETS = "getBansheeArmorSockets"
_MOVE = "moveAndEquipRahoolItem"
_INVENTORY_READ = "searchRahoolInventory"
_VENDOR_READ = "searchRahoolVendors"
_PROFILE_READ = "getRahoolProfile"
_LOADOUT_READ = "getRahoolLoadouts"
_KNOWN = (_MOVE, *rahool_tools.ACTIONS, _INVENTORY_READ, _VENDOR_READ, _PROFILE_READ, _LOADOUT_READ,
          _COSTS, _CALCULATE, _SEARCH, _SOCKETS, _ARMOR, _ARMOR_SOCKETS, _SCHEMA, _QUERY)
_TEXT = {"type": "string", "minLength": 1, "maxLength": 128}
_HASH = {"type": "integer", "minimum": 1, "maximum": 4294967295}
_SLOT = {"type": "integer", "minimum": 0, "maximum": 65535}
_INSTANCE = {
    "type": "object", "additionalProperties": False,
    "required": ["itemHash", "itemInstanceId", "sockets", "stats"],
    "properties": {
        "itemHash": _HASH,
        "weaponLevel": {**_HASH, "description": "Optional verified Weapon Level objective progress, never Power."},
        "itemInstanceId": {"type": "string", "pattern": "^[0-9]{1,20}$"},
        "stats": {"type": "object", "minProperties": 1, "maxProperties": 64,
                  "additionalProperties": {"type": "integer", "minimum": -100000, "maximum": 100000}},
        "sockets": {"type": "array", "minItems": 1, "maxItems": 64, "items": {
            "type": "object", "additionalProperties": False,
            "required": ["socketIndex", "plugHash", "enabled"],
            "properties": {"socketIndex": _SLOT, "enabled": {"type": "boolean"},
                           "plugHash": {"type": ["integer", "null"], "minimum": 0, "maximum": 4294967295},
                           "plug": {"type": ["string", "null"], "maxLength": 256}},
        }},
    },
}
_PAGE = {
    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
    "offset": {"type": "integer", "minimum": 0, "maximum": 1000000, "default": 0},
}


def _tool(name, description, fields, required, *, paged=True):
    fields = {**fields, "evaluation": banshee_metrics.EVALUATION}
    if paged:
        description += " Use nextOffset for the next page. Restart if manifestVersion changes."
        fields = {**fields, **_PAGE}
    return types.Tool(
        name=name,
        description=description,
        annotations=types.ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                          idempotentHint=True, openWorldHint=False),
        inputSchema={"type": "object", "properties": fields,
                     "required": required, "additionalProperties": False},
    )


@_SERVER.list_tools()
async def list_tools():
    return [
        _tool(_COSTS, "List weapon or armor material requirements by equipment itemHash. "
              "Crafting slots belong to recipes. Insertion slots belong to equipment. "
              "Each row is independent. No rows means unknown, never free. Optionally supply "
              "Destiny2MCP totals by material hash. Missing balances are unknown.",
              {"itemHash": _HASH, "slot": _SLOT, "plugHash": _HASH,
               "operation": {"type": "string", "enum": ["crafting", "insertion"]},
               "inventory": {"type": "array", "maxItems": 128, "items": {
                   "type": "object", "additionalProperties": False, "required": ["itemHash", "quantity"],
                   "properties": {"itemHash": _HASH, "quantity": {
                       "type": "integer", "minimum": 0, "maximum": 9007199254740991}}}}},
              ["itemHash"]),
        _tool(_CALCULATE, "Default theoretical mode adds explicit entry selections only. Omit selections "
              "for base stats. For equipped mode match Destiny2MCP search_inventory and get_item_details "
              "by itemInstanceId. Send instance with itemHash, string itemInstanceId, complete sockets "
              "and named stats from one snapshot, without selections. Conditional intrinsic bonuses "
              "are inferred from displayed stats. levelHypothesis is experimental. "
              "Never use equipped mode to prove roll eligibility.",
              {"weaponHash": _HASH, "mode": {"type": "string", "enum": ["theoretical", "equipped"],
                                             "default": "theoretical"},
               "instance": _INSTANCE,
               "selections": {"type": "array", "maxItems": 64, "items": {
                   "type": "object", "additionalProperties": False, "required": ["slot", "plugHash"],
                   "properties": {"slot": _SLOT, "plugHash": _HASH}}}},
              ["weaponHash"], paged=False),
        _tool(_SEARCH, "Search weapon definitions by name substring, exact type, damage or exact perk names. "
              "perk2 requires perk in a different socket. Results do not imply ownership or availability.",
              {k: _TEXT for k in ("name", "type", "damage", "perk", "perk2")}, []),
        _tool(_ARMOR, "Find armor definitions by name substring or exact className, slotName "
              "(e.g. Gauntlets), tier, setName or possible random archetype. No ownership data.",
              {k: _TEXT for k in ("name", "className", "slotName", "tier", "setName", "archetype")}, []),
        _socket_tool(_SOCKETS, "weaponHash", "Inspect weapon base stats, plug stat modifiers, sockets and effects."),
        _socket_tool(_ARMOR_SOCKETS, "armorHash", "Inspect armor mods, costs, rules, exotic effects "
                     "and set bonuses. Filter category by armor_archetypes, armor_stats or "
                     "core.gear_systems.armor_tiering.plugs.tuning.mods. Options are not owned rolls."),
    ]


def _socket_tool(name, key, description):
    return _tool(name, description + " Use the hash from search. Slot is zero-based. "
                 "Start with detail=summary for plug names and sources. Use analysis for descriptions "
                 "and effects. Use full for stat modifiers, eligibility rules or source diagnostics. "
                 "Filter first. Restart offset at zero when changing detail. Catalog only.",
                 {key: _HASH,
                  "detail": {"type": "string", "enum": ["summary", "analysis", "full"],
                             "default": "full", "description": "Choose summary unless more evidence is needed."},
                  "slot": _SLOT,
                  "source": {"type": "string", "enum": ["initial", "intrinsic", "inline", "random", "reusable"]},
                  "plug": _TEXT, "category": _TEXT}, [key])


def _read(query):
    return ManifestCache.instance().query_catalog(query)


def _error(message):
    return types.CallToolResult(isError=True, content=[types.TextContent(type="text", text=message)])


@_SERVER.call_tool()
async def call_tool(name, arguments):
    arguments = {k: v for k, v in arguments.items() if k != "evaluation"}
    if name not in (_SEARCH, _SOCKETS, _ARMOR, _ARMOR_SOCKETS, _CALCULATE, _COSTS):
        return _error("Unknown Banshee tool.")
    try:
        if name == _COSTS:
            query = UpgradeCostQuery.parse(arguments)
        elif name == _CALCULATE:
            query = WeaponStatQuery.parse(arguments)
        else:
            fields = {k: str(v) for k, v in arguments.items()}
            armor = name in (_ARMOR, _ARMOR_SOCKETS)
            item = None
            if name in (_SOCKETS, _ARMOR_SOCKETS):
                item = fields.pop("armorHash" if armor else "weaponHash")
            query = CatalogQuery.parse(fields, item, armor=armor)
    except (ValueError, KeyError):
        if name == _COSTS:
            return _error("Supply one equipment itemHash and at most one total per material hash.")
        if name == _CALCULATE:
            return _error("Use unique entry selections for theoretical mode or one complete instance for equipped mode.")
        return _error("Invalid equipment filters. A second perk requires a first perk.")
    try:
        return await asyncio.to_thread(_read, query)
    except InvalidRoll as exc:
        return _error(str(exc))
    except KeyError:
        return _error("Unknown equipment hash.")
    except DependencyUnavailableError:
        return _error("Equipment catalog unavailable. Retry later.")
    except Exception:
        _LOG.error("Banshee catalog request failed")
        return _error("Equipment catalog request failed.")


# Separate servers keep the SDK tool caches isolated across concurrent callers.
@_WEAPON_SERVER.list_tools()
async def weapon_tools():
    return [tool for tool in await list_tools() if tool.name in (_SEARCH, _SOCKETS, _CALCULATE)]


@_WEAPON_SERVER.call_tool()
async def call_weapon_tool(name, arguments):
    if name not in (_SEARCH, _SOCKETS, _CALCULATE):
        return _error("Tool unavailable with this scope.")
    return await call_tool(name, arguments)


@_QUERY_SERVER.list_tools()
async def query_tools():
    return [*await list_tools(),
            _tool(_SCHEMA, "Only for custom SQL. Skip schema discovery for dedicated tools. "
                  "Use structure with relation to check uncertain columns.",
                  {"level": {"type": "string", "enum": ["overview", "structure", "semantics", "examples"]},
                   "relation": {"type": "string", "enum": sorted(sql_worker.RELATIONS)}}, [], paged=False),
            _tool(_QUERY, "One read-only SQLite SELECT or WITH on banshee_* catalog relations. "
                  "Prefer dedicated tools for routine work, even search followed by sockets. "
                  "Warm SQL can take more server time despite fewer calls or bytes. "
                  "Use for explicit SQL requests, unsupported questions, or joins, aggregates and rankings "
                  "that avoid many calls or large results. "
                  "No account data or SQL parameters. Check truncated and manifestVersion.",
                  {"sql": {"type": "string", "minLength": 1, "maxLength": 8192},
                   "limit": {**_PAGE["limit"]}}, ["sql"], paged=False)]


@_QUERY_SERVER.call_tool()
async def call_query_tool(name, arguments):
    if name not in (_QUERY, _SCHEMA):
        return await call_tool(name, arguments)
    args = {k: v for k, v in arguments.items() if k != "evaluation"}
    try:
        if name == _SCHEMA:
            return await asyncio.to_thread(_read, analytics.SchemaQuery(**args))
        return await asyncio.to_thread(lambda: analytics.query(ManifestCache.instance(), **args))
    except analytics.QueryError as exc:
        return _error(str(exc))
    except Exception:
        _LOG.error("Banshee analytical reader failed")
        return _error(analytics.ERRORS["unavailable"])


def _with_inventory(catalog_tools, dispatch, *, allow_write=False):
    server = Server("VaultSentinelMCP", version="1.3.0")
    name, vendors, profile, loadouts = _INVENTORY_READ, _VENDOR_READ, _PROFILE_READ, _LOADOUT_READ

    @server.list_tools()
    async def tools():
        items = [*await catalog_tools(), _tool(
            name, "Owned items by hash, instance or location. Rows include Bungie gearTier when applicable. "
            "Use detail=summary for browsing, analysis for equipped stats, plugs and live flags, or full for raw item data. "
            "Analysis and full have a 5-row cap and may fetch missing item components on demand. "
            "Legacy details=true keeps its cached stats and sockets. A currency hash or location=currency also searches cached profile currencies. "
            "currencyCoverage=false means unknown. Pass snapshot with nextOffset. Restart on restart=true. Confirmed Rahool changes appear before the next upstream refresh.",
            {"itemHash": {"type": "integer", "minimum": 1},
             "instanceId": _TEXT, "characterId": _TEXT, "snapshot": _TEXT,
             "location": {"type": "string", "enum": ["vault", "profile", "carried", "equipped", "postmaster", "currency"]},
             "refresh": {"type": "boolean"}, "details": {"type": "boolean"},
             "detail": {"type": "string", "enum": ["summary", "analysis", "full"]}, **_PAGE},
            [], paged=False), _tool(
            vendors, "Character vendor directory. Filter by vendorName or vendorHash for offers, "
            "or itemHash across all vendors. Pass snapshot with nextOffset. Restart on restart=true.",
            {"characterId": {"type": "string", "pattern": "^[0-9]{1,20}$"},
             "vendorName": _TEXT, "vendorHash": {"type": "integer", "minimum": 1},
             "itemHash": {"type": "integer", "minimum": 1}, "snapshot": _TEXT,
             "refresh": {"type": "boolean"}, **_PAGE}, ["characterId"], paged=False), _tool(
            profile, "Cached character summaries, profile currencies, and optional saved loadouts. "
            "Shares the inventory snapshot. Filter by characterId or currencyHash; null means unavailable. "
            "Saved item plug lists are unmodified Bungie data, not live sockets. Restart on restart=true.",
            {"characterId": {"type": "string", "pattern": "^[0-9]{1,20}$"},
             "currencyHash": _HASH, "includeLoadouts": {"type": "boolean"},
             "snapshot": _TEXT, "refresh": {"type": "boolean"}}, [], paged=False)]

        items.append(_tool(loadouts, "Read saved in-game loadouts and their freshness.",
                           {"characterId": {"type": "string", "pattern": "^[0-9]{1,20}$"},
                            "refresh": {"type": "boolean"}}, [], paged=False))
        if allow_write:
            items.extend(rahool_tools.write_tools())
            identifier = {"type": "string", "pattern": "^[0-9]{1,20}$"}
            items.append(types.Tool(
                name=_MOVE,
                description="Move a carried item between characters via the vault and equip it. "
                            "Use a unique operation UUID and reuse it if the request is interrupted.",
                annotations=types.ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                                  idempotentHint=True, openWorldHint=True),
                inputSchema={"type": "object", "additionalProperties": False,
                             "required": ["operationId", "instanceId", "sourceCharacterId", "targetCharacterId"],
                             "properties": {key: identifier for key in
                                            ("instanceId", "sourceCharacterId", "targetCharacterId")} |
                             {"operationId": {"type": "string", "pattern":
                              "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"}}},
            ))
        return items

    @server.call_tool()
    async def invoke(tool, arguments):
        if tool == _MOVE or tool in rahool_tools.ACTIONS:
            if not allow_write:
                return _error("Tool unavailable with this scope.")
            try:
                if tool == _MOVE:
                    return await asyncio.to_thread(operations.move_and_equip, **arguments)
                return await asyncio.to_thread(operations.execute, rahool_tools.ACTIONS[tool], **arguments)
            except operations.MoveUnavailable as exc:
                return _error(str(exc))
            except Exception:
                _LOG.exception("Rahool move unavailable")
                return _error("Move unavailable. Reuse the same operation ID to check the outcome.")
        if tool not in (name, vendors, loadouts, profile):
            return await dispatch(tool, arguments)
        try:
            reader = {name: rahool.search, vendors: rahool.vendors, loadouts: rahool.loadouts, profile: rahool.profile}[tool]
            return await asyncio.to_thread(reader, **{k: v for k, v in arguments.items() if k != "evaluation"})
        except Exception:
            _LOG.error("Rahool profile unavailable")
            return _error("Inventory unavailable. Check the linked Bungie session.")

    return server


_INVENTORY = _with_inventory(list_tools, call_tool)
_INVENTORY_SQL = _with_inventory(query_tools, call_query_tool)
_WRITE = _with_inventory(list_tools, call_tool, allow_write=True)
_WRITE_SQL = _with_inventory(query_tools, call_query_tool, allow_write=True)


async def handle(req: func.HttpRequest, host: str, *, allow_armor: bool, allow_query: bool = False,
                 allow_inventory: bool = False, allow_write: bool = False) -> func.HttpResponse:
    # Functions has no persistent ASGI lifespan. Each invocation owns its task group.
    server = _QUERY_SERVER if allow_query else _SERVER
    if allow_inventory:
        server = _INVENTORY_SQL if allow_query else _INVENTORY
    if allow_inventory and allow_write and allow_armor:
        server = _WRITE_SQL if allow_query else _WRITE
    manager = StreamableHTTPSessionManager(
        app=server if allow_armor else _WEAPON_SERVER, stateless=True, json_response=True, max_request_body_size=65536,
        security_settings=TransportSecuritySettings(
            allowed_hosts=[host, host + ":443"], allowed_origins=["https://" + host]),
    )
    # Forward only protocol headers. Normalize casing for ASGI and discard the bearer token.
    headers = {k.lower(): v for k, v in req.headers.items() if k.lower() in {
        "host", "origin", "accept", "content-type", "mcp-protocol-version", "mcp-session-id",
    }}
    request = func.HttpRequest("POST", f"https://{host}/api/banshee/mcp",
                               headers=headers, body=req.get_body())
    started = time.monotonic()
    response = None
    try:
        async with manager.run():
            response = await func.AsgiMiddleware(manager.handle_request).handle_async(request)
            return response
    finally:
        banshee_metrics.record(request.get_body(), response, started, _KNOWN)
