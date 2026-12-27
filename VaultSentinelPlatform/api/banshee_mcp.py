"""Read-only, stateless Banshee MCP server. No SQL or credentials in tool inputs."""
import asyncio
import logging

import azure.functions as func
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings

from VaultSentinelPlatform.exceptions import DependencyUnavailableError
from VaultSentinelPlatform.manifest.banshee import CatalogQuery, InvalidRoll, WeaponStatQuery
from VaultSentinelPlatform.manifest.cache import ManifestCache

_LOG = logging.getLogger(__name__)
_SERVER = Server("banshee")
_WEAPON_SERVER = Server("banshee")
_CALCULATE = "calculateBansheeWeaponStats"
_SEARCH = "searchBansheeWeapons"
_SOCKETS = "getBansheeSockets"
_ARMOR = "searchBansheeArmor"
_ARMOR_SOCKETS = "getBansheeArmorSockets"
_TEXT = {"type": "string", "minLength": 1, "maxLength": 128}
_PAGE = {
    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
    "offset": {"type": "integer", "minimum": 0, "maximum": 1000000, "default": 0},
}


def _tool(name, description, fields, required, *, paged=True):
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
        _tool(_CALCULATE, "Calculate base and displayed weapon stats plus explicit slot choices. "
              "Use entry slots and plug hashes from getBansheeSockets. Omit selections for base stats. "
              "Unselected slots and conditional effects are excluded. Does not establish roll availability.",
              {"weaponHash": {"type": "integer", "minimum": 1, "maximum": 4294967295},
               "selections": {"type": "array", "maxItems": 64, "items": {
                   "type": "object", "additionalProperties": False, "required": ["slot", "plugHash"],
                   "properties": {"slot": {"type": "integer", "minimum": 0, "maximum": 65535},
                                  "plugHash": {"type": "integer", "minimum": 1, "maximum": 4294967295}}}}},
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
    return _tool(name, description + " Use the hash from search. Slot is zero-based.",
                 {key: {"type": "integer", "minimum": 1, "maximum": 4294967295},
                  "slot": {"type": "integer", "minimum": 0, "maximum": 65535},
                  "source": {"type": "string", "enum": ["initial", "intrinsic", "inline", "random", "reusable"]},
                  "plug": _TEXT, "category": _TEXT}, [key])


def _read(query):
    return ManifestCache.instance().query_catalog(query)


def _error(message):
    return types.CallToolResult(isError=True, content=[types.TextContent(type="text", text=message)])


@_SERVER.call_tool()
async def call_tool(name, arguments):
    if name not in (_SEARCH, _SOCKETS, _ARMOR, _ARMOR_SOCKETS, _CALCULATE):
        return _error("Unknown Banshee tool.")
    try:
        if name == _CALCULATE:
            query = WeaponStatQuery.parse(arguments)
        else:
            fields = {k: str(v) for k, v in arguments.items()}
            armor = name in (_ARMOR, _ARMOR_SOCKETS)
            item = None
            if name in (_SOCKETS, _ARMOR_SOCKETS):
                item = fields.pop("armorHash" if armor else "weaponHash")
            query = CatalogQuery.parse(fields, item, armor=armor)
    except (ValueError, KeyError):
        if name == _CALCULATE:
            return _error("Use a weapon hash and at most one plug per zero-based entry slot.")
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


async def handle(req: func.HttpRequest, host: str, *, allow_armor: bool) -> func.HttpResponse:
    # Functions has no persistent ASGI lifespan. Each invocation owns its task group.
    manager = StreamableHTTPSessionManager(
        app=_SERVER if allow_armor else _WEAPON_SERVER, stateless=True, json_response=True, max_request_body_size=65536,
        security_settings=TransportSecuritySettings(
            allowed_hosts=[host, host + ":443"], allowed_origins=["https://" + host]),
    )
    # Forward only protocol headers. Normalize casing for ASGI and discard the bearer token.
    headers = {k.lower(): v for k, v in req.headers.items() if k.lower() in {
        "host", "origin", "accept", "content-type", "mcp-protocol-version", "mcp-session-id",
    }}
    request = func.HttpRequest("POST", f"https://{host}/api/banshee/mcp",
                               headers=headers, body=req.get_body())
    async with manager.run():
        return await func.AsgiMiddleware(manager.handle_request).handle_async(request)
