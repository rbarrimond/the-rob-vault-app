"""Read-only, stateless Banshee MCP server. No SQL or credentials in tool inputs."""
import asyncio
import logging

import azure.functions as func
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings

from VaultSentinelPlatform.exceptions import DependencyUnavailableError
from VaultSentinelPlatform.manifest.banshee import WeaponQuery
from VaultSentinelPlatform.manifest.cache import ManifestCache

_LOG = logging.getLogger(__name__)
_SERVER = Server("banshee")
_SEARCH = "searchBansheeWeapons"
_SOCKETS = "getBansheeSockets"
_TEXT = {"type": "string", "minLength": 1, "maxLength": 128}
_PAGE = {
    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
    "offset": {"type": "integer", "minimum": 0, "maximum": 1000000, "default": 0},
}


def _tool(name, description, fields, required):
    return types.Tool(
        name=name,
        description=description + " Use nextOffset for the next page. Restart if manifestVersion changes.",
        annotations=types.ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                          idempotentHint=True, openWorldHint=False),
        inputSchema={"type": "object", "properties": {**fields, **_PAGE},
                     "required": required, "additionalProperties": False},
    )


@_SERVER.list_tools()
async def list_tools():
    return [
        _tool(_SEARCH, "Search weapon definitions by name substring, exact type, damage or exact perk names. "
              "perk2 requires perk in a different socket. Results do not imply ownership or availability.",
              {k: _TEXT for k in ("name", "type", "damage", "perk", "perk2")}, []),
        _tool(_SOCKETS, "Inspect a weapon's sockets, plug sources, compatibility and effects. "
              "slot is zero-based. Use weapon_hash returned by search.",
              {"weaponHash": {"type": "integer", "minimum": 1, "maximum": 4294967295},
               "slot": {"type": "integer", "minimum": 0, "maximum": 65535},
               "source": {"type": "string", "enum": ["initial", "intrinsic", "inline", "random", "reusable"]},
               "plug": _TEXT}, ["weaponHash"]),
    ]


def _read(query):
    return ManifestCache.instance().query_weapons(query)


def _error(message):
    return types.CallToolResult(isError=True, content=[types.TextContent(type="text", text=message)])


@_SERVER.call_tool()
async def call_tool(name, arguments):
    if name not in (_SEARCH, _SOCKETS):
        return _error("Unknown Banshee tool.")
    fields = {k: str(v) for k, v in arguments.items()}
    try:
        weapon = fields.pop("weaponHash") if name == _SOCKETS else None
        query = WeaponQuery.parse(fields, weapon)
    except (ValueError, KeyError):
        return _error("Invalid weapon filters. A second perk requires a first perk.")
    try:
        return await asyncio.to_thread(_read, query)
    except KeyError:
        return _error("Unknown weapon hash.")
    except DependencyUnavailableError:
        return _error("Weapon catalog unavailable. Retry later.")
    except Exception:
        _LOG.error("Banshee catalog request failed")
        return _error("Weapon catalog request failed.")


async def handle(req: func.HttpRequest, host: str) -> func.HttpResponse:
    # Functions has no persistent ASGI lifespan. Each invocation owns its task group.
    manager = StreamableHTTPSessionManager(
        app=_SERVER, stateless=True, json_response=True, max_request_body_size=65536,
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
