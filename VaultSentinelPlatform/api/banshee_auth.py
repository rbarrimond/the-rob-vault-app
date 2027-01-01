"""Entra v2 authorization and OAuth discovery for Banshee only."""
import asyncio
from dataclasses import dataclass
from functools import lru_cache
import json
import logging
import os
import re
import time
from uuid import UUID

import azure.functions as func
from azure.core import MatchConditions
from azure.core.exceptions import ResourceExistsError, ResourceModifiedError, ResourceNotFoundError
from azure.data.tables import TableClient
import jwt

from VaultSentinelPlatform.vault import operations

_LOG = logging.getLogger(__name__)
_PATH = "/api/banshee/mcp"
_METADATA = "/.well-known/oauth-protected-resource" + _PATH
_SCOPE = "manifest.read"
_WEAPONS = "weapons.read"
_QUERY = "query.read"


@dataclass(frozen=True)
class Access:
    host: str
    tenant: str
    audience: str
    scope: str
    users: frozenset[str]
    clients: frozenset[str]

    @property
    def issuer(self):
        return f"https://login.microsoftonline.com/{self.tenant}/v2.0"


def _ids(key):
    return frozenset(str(UUID(value.strip())) for value in os.environ[key].split(","))


def _access():
    try:
        tenant = str(UUID(os.environ["BANSHEE_TENANT_ID"]))
        audience = str(UUID(os.environ["BANSHEE_AUDIENCE"]))
        host = os.environ["WEBSITE_HOSTNAME"].lower()
        scope = os.environ["BANSHEE_SCOPE"]
        if not re.fullmatch(r"[a-z0-9-]+\.azurewebsites\.net", host):
            return None
        if not re.fullmatch(rf"api://{tenant}/banshee-[a-zA-Z0-9-]+/{re.escape(_SCOPE)}", scope):
            return None
        if not os.environ.get("BANSHEE_LIMIT_TABLE"):
            return None
        return Access(host, tenant, audience, scope, _ids("BANSHEE_USERS"), _ids("BANSHEE_CLIENTS"))
    except (ValueError, KeyError):
        return None


def metadata():
    access = _access()
    if access is None:
        return func.HttpResponse(status_code=404)
    return func.HttpResponse(json.dumps({
        "resource": "https://" + access.host + _PATH,
        "authorization_servers": [access.issuer],
        "scopes_supported": [access.scope, access.scope.rsplit("/", 1)[0] + "/" + _WEAPONS,
                             access.scope.rsplit("/", 1)[0] + "/" + _QUERY,
                             access.scope.rsplit("/", 1)[0] + "/inventory.read",
                             *([access.scope.rsplit("/", 1)[0] + "/inventory.write"]
                               if operations.enabled() else [])],
        "bearer_methods_supported": ["header"],
    }), mimetype="application/json")


@lru_cache(maxsize=1)
def _keys(tenant):
    return jwt.PyJWKClient(f"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys", timeout=5)


def _verify(token, access):
    key = _keys(access.tenant).get_signing_key_from_jwt(token)
    return jwt.decode(
        token, key.key, algorithms=["RS256"], issuer=access.issuer, audience=access.audience,
        options={"strict_aud": True, "require": ["exp", "iat", "nbf", "tid", "ver"]},
    )


@lru_cache(maxsize=1)
def _table():
    return TableClient.from_connection_string(
        os.environ["AZURE_STORAGE_CONNECTION_STRING"], os.environ["BANSHEE_LIMIT_TABLE"],
        retry_total=1, connection_timeout=3, read_timeout=5,
    )


def _is_protocol(body):
    # Unknown or malformed requests use the stricter tool budget.
    try:
        message = json.loads(body)
    except (ValueError, RecursionError):
        return False
    return isinstance(message, dict) and message.get("method") in (
        "initialize", "notifications/initialized", "tools/list", "ping",
    )


def _take(user, protocol=False):
    """A fixed minute per authorized identity across workers, one row per budget."""
    limit = 180 if protocol else 60
    if protocol:
        user += "-protocol"
    table = _table()
    for _ in range(5):
        minute = int(time.time()) // 60
        try:
            row = table.get_entity("banshee", user)
        except ResourceNotFoundError:
            try:
                table.create_entity({"PartitionKey": "banshee", "RowKey": user, "Minute": minute, "Calls": 1})
                return True
            except ResourceExistsError:
                continue
        count = row["Calls"] if row["Minute"] >= minute else 0
        if count >= limit:
            return False
        row["Minute"], row["Calls"] = max(minute, row["Minute"]), count + 1
        try:
            table.update_entity(row, etag=row.metadata["etag"], match_condition=MatchConditions.IfNotModified)
            return True
        except ResourceModifiedError:
            continue
    return False


async def serve(req: func.HttpRequest) -> func.HttpResponse:
    access = _access()
    if access is None:
        return func.HttpResponse(status_code=404)
    if req.headers.get("Host", "").lower() not in (access.host, access.host + ":443"):
        return func.HttpResponse(status_code=421)
    if req.headers.get("Origin") not in (None, "https://" + access.host):
        return func.HttpResponse(status_code=403)
    challenge = f'Bearer resource_metadata="https://{access.host}{_METADATA}", scope="{access.scope}"'
    unauthorized = func.HttpResponse(status_code=401, headers={"WWW-Authenticate": challenge})
    scheme, _, token = req.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token or len(token) > 16384:
        return unauthorized
    try:
        claims = await asyncio.to_thread(_verify, token, access)
    except jwt.PyJWKClientConnectionError:
        return func.HttpResponse(status_code=503)
    except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
        return unauthorized

    if claims["tid"] != access.tenant or claims["ver"] != "2.0":
        return unauthorized
    user, client, scopes = claims.get("oid"), claims.get("azp"), claims.get("scp")
    granted = set(scopes.split()) if isinstance(scopes, str) else set()
    if (not isinstance(user, str) or user.lower() not in access.users or
            not isinstance(client, str) or client.lower() not in access.clients or
            granted.isdisjoint({_SCOPE, _WEAPONS, _QUERY}) or claims.get("idtyp") == "app"):
        return func.HttpResponse(status_code=403, headers={"WWW-Authenticate": challenge + ', error="insufficient_scope"'})
    if req.method != "POST":
        return func.HttpResponse(status_code=405, headers={"Allow": "POST"})
    if len(req.get_body()) > 65536:
        return func.HttpResponse(status_code=413)
    try:
        if not await asyncio.to_thread(_take, user.lower(), _is_protocol(req.get_body())):
            return func.HttpResponse(status_code=429, headers={"Retry-After": str(60 - int(time.time()) % 60)})
    except Exception:
        _LOG.error("Banshee rate control unavailable")
        return func.HttpResponse(status_code=503)

    from VaultSentinelPlatform.api.banshee_mcp import handle
    owner = (user.lower() == os.getenv("RAHOOL_OWNER_OID", "").lower() and
             os.getenv("RAHOOL_MEMBERSHIP_ID", "").isdigit())
    can_write = owner and {"inventory.read", "inventory.write"} <= granted and operations.enabled()
    return await handle(req, access.host, allow_armor=_SCOPE in granted or _QUERY in granted,
                        allow_query=_QUERY in granted,
                        allow_inventory=owner and "inventory.read" in granted,
                        **({"allow_write": True} if can_write else {}))
