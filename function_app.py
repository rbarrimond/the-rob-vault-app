# pylint: disable=invalid-name, line-too-long, unused-argument
"""
Azure Function App for Destiny 2 Vault Assistant.

Exposes HTTP-triggered Azure Functions for:
- Health checks and diagnostics
- OAuth authentication and session management
- Fetching Destiny 2 vault and character data
- Decoding and accessing manifest items
- DIM backup management
- Querying the Vault Sentinel agent
All endpoints return JSON or HTML responses suitable for web and API clients.
"""

import hmac
import json
import logging
import os
import platform
import sys
import threading
import time
import types

import azure.functions as func
from requests.exceptions import RequestException
from sqlalchemy.exc import SQLAlchemyError

from VaultSentinelPlatform.api.http_utils import (
    INVALID_PAGINATION_MESSAGE,
    PYODBC_ERROR,
    build_save_response,
    compress_response_if_requested,
    compute_refresh_schedule,
    decode_save_content,
    endpoint,
    json_http_response,
    parse_pagination_params,
)
from VaultSentinelPlatform.vault.assistant import VaultAssistant
from VaultSentinelPlatform.manifest.banshee import WeaponQuery
from VaultSentinelPlatform.manifest.cache import ManifestCache

# NOTE: Logging bootstrap for Azure Functions
# We intentionally configure root logging early so that:
#  - Local development respects LOG_LEVEL (default DEBUG)
#  - In Azure, Application Settings LOG_LEVEL can raise/lower verbosity
#  - Avoid creating duplicate handlers if the host already attached one
#  - Provide consistent, concise format for queryable logs in App Insights

if not logging.getLogger().handlers:
    # Determine desired level from env, fallback to INFO in production codebase.
    _log_level_name = os.getenv("LOG_LEVEL", "INFO").upper()
    _level = getattr(logging, _log_level_name, logging.INFO)
    logging.basicConfig(
        level=_level,
        format="%(asctime)s %(levelname)-8s %(name)s %(message)s"
    )
else:
    # Ensure level reflects environment override even if handler exists.
    logging.getLogger().setLevel(getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO))

app = func.FunctionApp()

_assistant_state: dict[str, VaultAssistant | None] = {"instance": None}
_assistant_lock = threading.Lock()


def _get_assistant() -> VaultAssistant:
    """Create the assistant on first use so import-time checks stay side-effect free."""
    if _assistant_state["instance"] is None:
        with _assistant_lock:
            if _assistant_state["instance"] is None:
                _assistant_state["instance"] = VaultAssistant()
    return _assistant_state["instance"]


class _AssistantProxy:
    """Lazily proxy VaultAssistant method access without changing endpoint call sites."""

    def __getattr__(self, name: str):
        return getattr(_get_assistant(), name)


assistant = _AssistantProxy()
_PROCESS_START_TIME = time.time()

_refresh_schedule, _refresh_interval_minutes = compute_refresh_schedule(
    os.getenv("VAULT_REFRESH_INTERVAL_MINUTES")
)

if _refresh_schedule:

    @app.schedule(schedule=_refresh_schedule, arg_name="timer", run_on_startup=False, use_monitor=True)
    def refresh_inventory(timer: func.TimerRequest) -> None:
        """Periodic task to refresh Bungie data and persist decoded results."""
        interval_env = os.getenv("VAULT_REFRESH_INTERVAL_MINUTES")
        if interval_env:
            try:
                if int(interval_env) < 0:
                    logging.info("Vault refresh timer skipped (runtime disabled).")
                    return
            except ValueError:
                pass

        logging.info("Vault refresh timer triggered.")
        try:
            _, status = assistant.get_vault()
            if status != 200:
                logging.warning("Timer refresh: get_vault returned status %s", status)
            _, decode_status = assistant.decode_vault(include_perks=True, force_refresh=True)
            if decode_status != 200:
                logging.warning("Timer refresh: decode_vault returned status %s", decode_status)
        except (RuntimeError, RequestException, SQLAlchemyError, PYODBC_ERROR, ValueError, KeyError) as exc:  # pragma: no cover - background task best effort
            logging.error("Timer refresh: Vault workflow failed: %s", exc, exc_info=True)

        try:
            _, status = assistant.get_characters()
            if status != 200:
                logging.warning("Timer refresh: get_characters returned status %s", status)
            _, decode_status = assistant.decode_characters(include_perks=True, force_refresh=True)
            if decode_status != 200:
                logging.warning("Timer refresh: decode_characters returned status %s", decode_status)
        except (RuntimeError, RequestException, SQLAlchemyError, PYODBC_ERROR, ValueError, KeyError) as exc:  # pragma: no cover
            logging.error("Timer refresh: Character workflow failed: %s", exc, exc_info=True)

else:
    logging.info("Vault refresh timer not registered (disabled).")

# ----------------------
# Route Handler Functions
# ----------------------


@app.route(route="health", methods=["GET"], auth_level=func.AuthLevel.ANONYMOUS)
@endpoint()
def healthcheck(req: func.HttpRequest) -> func.HttpResponse:
    """
    Health check endpoint for Azure monitoring.
    Returns process diagnostics using standard-library-only runtime metadata.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: JSON response with diagnostics or error.
    """
    diagnostics = {
        "status": "ok",
        "python_version": sys.version,
        "platform": platform.platform(),
        "process": {
            "pid": os.getpid(),
            "uptime_seconds": round(time.time() - _PROCESS_START_TIME, 3),
        },
        "cpu_count": os.cpu_count(),
        "env": {
            "LOG_LEVEL": logging.getLevelName(logging.getLogger().getEffectiveLevel()),
            "BUNGIE_API_KEY": bool(os.getenv("BUNGIE_API_KEY")),
            "AZURE_STORAGE_CONNECTION_STRING": bool(os.getenv("AZURE_STORAGE_CONNECTION_STRING")),
        }
    }
    return json_http_response(diagnostics, status_code=200, indent=2)


# --- Authentication & Session ---


@app.route(route="auth", methods=["GET"], auth_level=func.AuthLevel.ANONYMOUS)
def auth(req: func.HttpRequest) -> func.HttpResponse:
    """
    Handles Bungie OAuth callback.
    Exchanges the authorization code for access and refresh tokens, stores the session, and returns an HTML page to initialize the assistant.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: HTML response for OAuth completion.
    """
    logging.info("[auth] GET request received.")
    code = req.params.get("code")
    if not code:
        logging.error("[auth] Missing OAuth 'code' parameter in request.")
        return func.HttpResponse("Missing OAuth 'code' parameter.", status_code=400)
    try:
        token_data = assistant.exchange_code_for_token(code)
        logging.info(
            "[auth] Successfully exchanged code for tokens and stored session.")
    except (RequestException, ValueError, KeyError, RuntimeError) as e:
        logging.error("[auth] Token exchange failed: %s", e)
        return func.HttpResponse("OAuth token exchange failed.", status_code=500)
    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Authorization Complete</title>
        <script>
            async function sendToken() {{
                const response = await fetch('/api/assistant/init', {{
                    method: 'POST',
                    headers: {{
                        'Content-Type': 'application/json'
                    }},
                    body: JSON.stringify({{ access_token: "{token_data['access_token']}" }})
                }});
                const result = await response.text();
                document.getElementById('result').textContent = result;
            }}
            window.onload = sendToken;
        </script>
    </head>
    <body>
        <h1>Authorization Complete</h1>
        <p>Initializing assistant…</p>
        <pre id="result">Please wait...</pre>
    </body>
    </html>
    """
    logging.info("[auth] Responding with OAuth HTML content and token data.")
    return func.HttpResponse(html_content, mimetype="text/html")


@app.route(route="assistant/init", methods=["POST"], auth_level=func.AuthLevel.ANONYMOUS)
def assistant_init(req: func.HttpRequest) -> func.HttpResponse:
    """
    Initializes the assistant for the user.
    Authenticates the user and fetches their Destiny 2 character summary.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: JSON response with user summary or error.
    """
    logging.info("[assistant/init] POST request received.")
    result, status = assistant.initialize_user()
    if not result:
        return func.HttpResponse("Failed to initialize user", status_code=status)
    logging.info("[assistant/init] Successfully initialized user.")
    return json_http_response(result, indent=2)


@app.route(route="session", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def get_session(req: func.HttpRequest) -> func.HttpResponse:
    """
    Returns the current session information including access token and membership ID.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: JSON response with session info or error.
    """
    try:
        session_data = assistant.get_session()
        return json_http_response(session_data, indent=2)
    except (RuntimeError, KeyError) as e:
        logging.error("[session] Failed to get session data: %s", e)
        return func.HttpResponse("Failed to get session data.", status_code=500)


@app.route(route="session/token", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def session_token(req: func.HttpRequest) -> func.HttpResponse:
    """
    Returns the current access token and membership ID.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: JSON response with token info or error.
    """
    try:
        result, status_code = assistant.get_session_token()
        return json_http_response(result, status_code=status_code, indent=2)
    except (RuntimeError, KeyError) as e:
        logging.error("[session/token] Failed to get session token: %s", e)
        return func.HttpResponse("Failed to get session token.", status_code=500)


@app.route(route="token/refresh", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def refresh_token(req: func.HttpRequest) -> func.HttpResponse:
    """
    Refreshes the access token using the stored refresh token via the assistant.
    Returns the new access token.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: JSON response with new access token or error.
    """
    logging.info("[token/refresh] GET request received.")
    try:
        session = assistant.get_session()
        refresh_token_val = session.get("RefreshToken")
        if not refresh_token_val:
            logging.warning("[token/refresh] No refresh token found. Re-authentication required.")
            return func.HttpResponse("No refresh token found. Please re-authenticate.", status_code=403)
        token_data, _ = assistant.refresh_token(refresh_token_val)
        logging.info("[token/refresh] Successfully refreshed token.")
        return json_http_response({"access_token": token_data["access_token"]})
    except (RuntimeError, KeyError, ValueError) as e:
        logging.error("Token refresh failed: %s", e)
        return func.HttpResponse("Failed to refresh token.", status_code=500)


# --- Main Functionality Endpoints ---

@app.route(route="vault", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def vault(req: func.HttpRequest) -> func.HttpResponse:
    """
    Returns the user's Destiny 2 vault inventory items.

    Args:
        req (func.HttpRequest): The HTTP request object. Accepts 'limit' and 'offset' query params for pagination.
    Returns:
        func.HttpResponse: JSON response with inventory items or error.
    """
    logging.info("[vault] GET request received.")
    logging.info("[vault] Query params: limit=%s, offset=%s", req.params.get('limit'), req.params.get('offset'))
    try:
        limit, offset = parse_pagination_params(req)
    except ValueError:
        return func.HttpResponse(INVALID_PAGINATION_MESSAGE, status_code=400)
    inventory, status = assistant.get_vault()
    if inventory is None:
        logging.error(
            "[vault] Failed to get vault inventory. Status: %d", status)
        return func.HttpResponse("Failed to get vault inventory", status_code=status)
    # Apply pagination
    paged_inventory = inventory[offset:offset+limit] if limit is not None else inventory[offset:]
    logging.debug("[vault] Pagination applied: offset=%s, limit=%s, returned_items=%s", offset, limit, len(paged_inventory))
    response_json = json.dumps(paged_inventory, indent=2)
    logging.debug("[vault] Response size: %s bytes", len(response_json))
    logging.info("[vault] Successfully returned vault inventory.")
    return compress_response_if_requested(response_json, req, status_code=status)


@app.route(route="characters", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def characters(req: func.HttpRequest) -> func.HttpResponse:
    """
    Returns the user's Destiny 2 character equipment data.

    Args:
        req (func.HttpRequest): The HTTP request object. Accepts 'limit' and 'offset' query params for pagination.
    Returns:
        func.HttpResponse: JSON response with character equipment or error.
    """
    logging.info("[characters] GET request received.")
    logging.debug("[characters] Query params: limit=%s, offset=%s", req.params.get('limit'), req.params.get('offset'))
    try:
        limit, offset = parse_pagination_params(req)
    except ValueError:
        return func.HttpResponse(INVALID_PAGINATION_MESSAGE, status_code=400)
    equipment, status = assistant.get_characters()
    if equipment is None:
        logging.error(
            "[characters] Failed to get character equipment. Status: %d", status)
        return func.HttpResponse("Failed to get character equipment", status_code=status)
    # Apply pagination per character
    total_items = 0
    if isinstance(equipment, dict):
        paged_equipment = {}
        for char_id, char_data in equipment.items():
            items = char_data.get("items", [])
            paged_items = items[offset:offset+limit] if limit is not None else items[offset:]
            paged_equipment[char_id] = {**char_data, "items": paged_items}
            total_items += len(paged_items)
        logging.debug("[characters] Pagination applied: offset=%s, limit=%s, characters=%s, total_items_returned=%s", offset, limit, len(paged_equipment), total_items)
    else:
        paged_equipment = equipment
        total_items = len(paged_equipment) if isinstance(paged_equipment, list) else 1
        logging.debug("[characters] Pagination applied: offset=%s, limit=%s, total_items_returned=%s", offset, limit, total_items)
    response_json = json.dumps(paged_equipment, indent=2)
    logging.debug("[characters] Response size: %s bytes", len(response_json))
    logging.info("[characters] Successfully returned character equipment.")
    return compress_response_if_requested(response_json, req, status_code=status)


@app.route(route="vault/decoded", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def vault_decoded(req: func.HttpRequest) -> func.HttpResponse:
    """
    Returns the decoded version of the user's Destiny 2 vault inventory.
    Optional query param: includePerks (bool), limit, offset.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: JSON response with decoded inventory or error.
    """
    logging.info("[vault/decoded] GET request received.")
    include_perks = req.params.get("includePerks", "false").lower() == "true"
    force_refresh = req.params.get("forceRefresh", "false").lower() == "true"
    try:
        limit, offset = parse_pagination_params(req)
    except ValueError:
        return func.HttpResponse(INVALID_PAGINATION_MESSAGE, status_code=400)
    try:
        result, status = assistant.decode_vault(
            include_perks=include_perks,
            limit=limit,
            offset=offset,
            force_refresh=force_refresh,
        )
        response_json = json.dumps(result, indent=2)
        return compress_response_if_requested(response_json, req, status_code=status)
    except (RequestException, ValueError, RuntimeError, KeyError) as e:
        logging.error("[vault/decoded] Failed to decode vault: %s", e)
        return func.HttpResponse("Failed to decode vault.", status_code=500)


@app.route(route="characters/decoded", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def characters_decoded(req: func.HttpRequest) -> func.HttpResponse:
    """
    Returns the decoded version of the user's Destiny 2 character equipment.
    Optional query param: includePerks (bool), limit, offset.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: JSON response with decoded equipment or error.
    """
    logging.info("[characters/decoded] GET request received.")
    include_perks = req.params.get("includePerks", "false").lower() == "true"
    force_refresh = req.params.get("forceRefresh", "false").lower() == "true"
    try:
        limit, offset = parse_pagination_params(req)
    except ValueError:
        return func.HttpResponse(INVALID_PAGINATION_MESSAGE, status_code=400)
    try:
        result, status = assistant.decode_characters(
            include_perks=include_perks,
            limit=limit,
            offset=offset,
            force_refresh=force_refresh,
        )
        response_json = json.dumps(result, indent=2)
        return compress_response_if_requested(response_json, req, status_code=status)
    except (RequestException, ValueError, RuntimeError, KeyError) as e:
        logging.error("[characters/decoded] Failed to decode character equipment: %s", e)
        return func.HttpResponse("Failed to decode character equipment.", status_code=500)


def _banshee_response(req: func.HttpRequest, weapon: str | None = None) -> func.HttpResponse:
    # A legacy host key alone must not authorize the new APIM-only operations.
    secret = os.getenv("BANSHEE_GATEWAY_SECRET", "")
    supplied = req.headers.get("x-banshee-gateway", "")
    if (not secret or secret.startswith("@Microsoft.KeyVault")
            or not hmac.compare_digest(supplied.encode(), secret.encode())):
        return json_http_response({"error": "Banshee gateway required."}, status_code=403)
    query = WeaponQuery.parse(req.params, weapon)
    return json_http_response(ManifestCache.instance().query_weapons(query))


@app.route(route="banshee/weapons", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def search_banshee_weapons(req: func.HttpRequest) -> func.HttpResponse:
    """Search manifest weapons and compatible random perk combinations."""
    return _banshee_response(req)


@app.route(route="banshee/weapons/{weaponHash}/sockets", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def get_banshee_sockets(req: func.HttpRequest) -> func.HttpResponse:
    """Return socket options with their sources, compatibility and sandbox effects."""
    return _banshee_response(req, req.route_params["weaponHash"])


@app.route(route="manifest/item", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def manifest_item(req: func.HttpRequest) -> func.HttpResponse:
    """
    Returns the manifest definition for a given Destiny 2 item.
    Requires 'hash' query parameter and optional 'type'.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: JSON response with manifest item or error.
    """
    logging.info("[manifest/item] GET request received.")
    hash_val = req.params.get("hash")
    if not hash_val:
        logging.error("[manifest/item] Missing 'hash' in request.")
        return func.HttpResponse("Missing 'hash' query parameter.", status_code=400)
    try:
        hash_str = str(hash_val)
        int(hash_val)
    except (ValueError, TypeError):
        return func.HttpResponse("'hash' must be an integer.", status_code=400)
    type_val = req.params.get("type")
    definition_data, status = assistant.get_manifest_item(hash_str, type_val)
    if definition_data is None or (isinstance(definition_data, dict) and definition_data.get("error")):
        logging.error("[manifest/item] Item not found in manifest. Status: %d", status)
        return func.HttpResponse("Item not found in manifest", status_code=status)
    logging.info("[manifest/item] Successfully returned manifest item.")
    return json_http_response(definition_data, indent=2)


# --- DIM Backup and Data Management Endpoints ---

@app.route(route="dim/backup", methods=["POST"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def dim_backup(req: func.HttpRequest) -> func.HttpResponse:
    """
    Uploads a DIM backup and stores it in blob storage with metadata.
    Expects 'membership_id' and 'dim_backup' in the POST body.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: JSON response with backup result or error.
    """
    logging.info("[dim/backup] POST request received.")
    try:
        body = req.get_json()
        membership_id = body.get("membership_id")
        dim_backup_data = body.get("dim_backup")
        if not membership_id or not dim_backup_data:
            return func.HttpResponse("Missing membership_id or dim_backup", status_code=400)
        result, status = assistant.save_dim_backup(
            membership_id, dim_backup_data)
        logging.info("[dim/backup] DIM backup saved successfully.")
        return json_http_response(result, status_code=status, indent=2)
    except (ValueError, KeyError, RuntimeError) as e:
        logging.error("[dim/backup] Error: %s", e)
        return func.HttpResponse("Failed to save DIM backup", status_code=500)


@app.route(route="dim/list", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def dim_list(req: func.HttpRequest) -> func.HttpResponse:
    """
    Lists available DIM backups stored in blob storage for the current membership ID.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: JSON response with backup list or error.
    """
    logging.info("[dim/list] GET request received.")
    try:
        session = assistant.get_session()
        # Use snake_case key returned by VaultAssistant.get_session()
        membership_id = session.get("membership_id")
        if not membership_id:
            logging.warning("[dim/list] No stored membership ID found.")
            return func.HttpResponse("No stored membership ID found.", status_code=400)
        result, _ = assistant.list_dim_backups(membership_id)
        logging.info("[dim/list] Successfully retrieved DIM backups.")
        return json_http_response(result, indent=2)
    except (RuntimeError, KeyError, ValueError) as e:
        logging.error("[dim/list] Error: %s", e)
        return func.HttpResponse("Failed to list DIM backups", status_code=500)


@app.route(route="query", methods=["POST"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def query_agent(req: func.HttpRequest) -> func.HttpResponse:
    """
    Accept a JSON query conforming to the Vault Sentinel schema and return the agent response.

    Typed semantic and dependency exceptions are intentionally left for `@endpoint()` to
    translate into the correct HTTP 400/503 responses.
    """
    logging.info("[query] POST request received.")
    try:
        query = req.get_json()
    except ValueError as exc:
        logging.error("[query] Invalid JSON: %s", exc)
        return json_http_response({"error": "Invalid JSON"}, status_code=400)

    result = assistant.process_query(query)
    return json_http_response(result, status_code=200, indent=2)


@app.route(route="static/{filename}", methods=["GET"], auth_level=func.AuthLevel.FUNCTION)
def serve_static(req: func.HttpRequest) -> func.HttpResponse:
    """
    [DEPRECATED] This endpoint is deprecated and no longer serves static files.
    Use a dedicated static file host or CDN instead.

    Args:
        req (func.HttpRequest): The HTTP request object.
    Returns:
        func.HttpResponse: 410 Gone response.
    """
    filename = req.route_params.get("filename")
    logging.warning(
        "[static/%s] Deprecated endpoint called. Returning 410 Gone.", filename)
    return func.HttpResponse(
        "This endpoint is deprecated and no longer serves static files.",
        status_code=410,
        mimetype="text/plain"
    )


@app.route(route="save", methods=["POST"], auth_level=func.AuthLevel.FUNCTION)
@endpoint()
def save_object(req: func.HttpRequest) -> func.HttpResponse:
    """Save an object or file to Azure Blob Storage."""
    logging.info("[save] POST request received.")
    try:
        body = req.get_json()
    except ValueError:
        body = None

    if not body:
        return json_http_response({"error": "Missing request body"}, status_code=400)

    filename = body.get("filename")
    content_type = body.get("content_type")
    content = body.get("content")
    encoding = body.get("encoding")

    if not filename or not content:
        return json_http_response(
            {"error": "Missing filename or content in MIME object."},
            status_code=400,
        )

    try:
        content_bytes = decode_save_content(content, encoding)
    except ValueError as exc:
        return json_http_response({"error": str(exc)}, status_code=400)

    mime_obj = types.SimpleNamespace(
        filename=filename,
        content_type=content_type or "application/octet-stream",
        content=content_bytes,
    )
    result, status = assistant.save_object(mime_obj)
    response_payload, response_status = build_save_response(result, status, filename)
    return json_http_response(response_payload, status_code=response_status)
