"""Execute Bungie actions and publish their confirmed effects for lazy reads."""
import json
import logging
import os
import re
import time
from email.utils import parsedate_to_datetime
from functools import lru_cache
from urllib3.exceptions import ReadTimeoutError

import requests
from azure.core import MatchConditions
from azure.core.exceptions import AzureError, HttpResponseError, ResourceExistsError, ResourceNotFoundError
from azure.data.tables import TableServiceClient, UpdateMode

from VaultSentinelPlatform.bungie.session_manager import BungieSessionManager
from . import polling

_SETTINGS = ("RAHOOL_WRITE_API_KEY", "RAHOOL_WRITE_CLIENT_ID", "RAHOOL_WRITE_CLIENT_SECRET",
             "RAHOOL_WRITE_REDIRECT_URI", "RAHOOL_WRITE_STORAGE_CONNECTION_STRING")
_VAULT_BUCKET = 138197802
_ACTION_INTERVAL = 0.1
_RECONCILIATION_WINDOW = 120
_DESTINY_ITEM_NOT_FOUND = 1623
_SOCKET_ENDPOINT = "Items/InsertSocketPlugFree"
_LOG = logging.getLogger(__name__)


class MoveUnavailable(ValueError):
    """A validation or planning failure safe to show to the owner."""


def enabled():
    return (os.getenv("RAHOOL_WRITES_ENABLED") == "1"
            and bool(os.getenv("AZURE_STORAGE_CONNECTION_STRING"))
            and all(os.getenv(key) for key in _SETTINGS))


def session_manager(member):
    return BungieSessionManager(
        api_key=os.environ["RAHOOL_WRITE_API_KEY"],
        client_id=os.environ["RAHOOL_WRITE_CLIENT_ID"],
        client_secret=os.environ["RAHOOL_WRITE_CLIENT_SECRET"],
        redirect_uri=os.environ["RAHOOL_WRITE_REDIRECT_URI"],
        storage_conn_str=os.environ["RAHOOL_WRITE_STORAGE_CONNECTION_STRING"],
        table_name="RahoolWriteSessions", expected_membership=member, timeout=8,
    )


@lru_cache(maxsize=1)
def table():
    return TableServiceClient.from_connection_string(
        os.environ["AZURE_STORAGE_CONNECTION_STRING"], retry_total=0,
        connection_timeout=3, read_timeout=5,
    ).create_table_if_not_exists("RahoolOperations")


def partition(member):
    return f"{os.environ['RAHOOL_OWNER_OID'].lower()}-{member}"


def receipts(member):
    return list(table().query_entities("PartitionKey eq @partition",
                                       parameters={"partition": partition(member)}))


def _lease(member):
    blob = polling.container().get_blob_client(polling.prefix(member) + "writes")
    try:
        blob.upload_blob(b"", overwrite=False)
    except ResourceExistsError:
        pass
    return blob.acquire_lease(lease_duration=60)


def _socket_event(phase, operation_id, **fields):
    _LOG.info("RahoolSocket %s", json.dumps(
        dict(phase=phase, operationId=operation_id, **fields), separators=(",", ":")))


def _retry_after(header):
    if not isinstance(header, str):
        return None
    try:
        return max(0, int(header))
    except ValueError:
        try:
            date = parsedate_to_datetime(header)
            return max(0, date.timestamp() - time.time()) if date.tzinfo else None
        except (ValueError, TypeError, OverflowError):
            return None


def _transport_reason(exc):
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return "connectTimeout"
    if isinstance(exc, requests.exceptions.ReadTimeout) or any(
            isinstance(cause, ReadTimeoutError) for cause in exc.args):
        return "readTimeout"
    if isinstance(exc, requests.exceptions.Timeout):
        return "timeout"
    return "transportError"


def _post(manager, session, endpoint, body, diagnostics=None):
    response = None
    try:
        response = requests.post(
            f"{manager.api_base}/Destiny2/Actions/{endpoint}/",
            json={**body, "membershipType": int(session["membership_type"])},
            headers={"X-API-Key": manager.api_key, "Authorization": "Bearer " + session["access_token"]},
            timeout=manager.timeout, allow_redirects=False, **({"stream": True} if diagnostics is not None else {}),
        )
        if diagnostics is not None:
            diagnostics.update(responsePhase="headers", headersAt=time.time(),
                               httpStatus=response.status_code,
                               retryAfterSeconds=_retry_after(response.headers.get("Retry-After")))
        envelope = response.json()
        code = envelope["ErrorCode"]
        if type(code) is not int:
            raise ValueError("Invalid Bungie response")
    except requests.exceptions.JSONDecodeError:
        if diagnostics is not None:
            diagnostics.update(responsePhase="body", reason="invalidJson")
        return {"status": "unknown"}
    except requests.RequestException as exc:
        if diagnostics is not None:
            diagnostics["reason"] = _transport_reason(exc)
        return {"status": "unknown"}
    except (ValueError, KeyError, TypeError):
        if diagnostics is not None:
            if response is None:
                diagnostics["reason"] = "invalidRequest"
            else:
                diagnostics.update(responsePhase="body", reason="invalidEnvelope")
        return {"status": "unknown"}
    finally:
        if diagnostics is not None and response is not None:
            response.close()
    error_status = envelope.get("ErrorStatus")
    if diagnostics is not None:
        diagnostics.update(responsePhase="envelope", errorCode=code)
        if isinstance(error_status, str) and re.fullmatch(r"[A-Za-z0-9_]{1,80}", error_status):
            diagnostics["errorStatus"] = error_status
        throttle = envelope.get("ThrottleSeconds")
        if type(throttle) is int:
            diagnostics["throttleSeconds"] = throttle
    if code == 1 and 200 <= response.status_code < 300:
        result = {"status": "accepted"}
        if endpoint == "Items/EquipItems":
            payload = envelope.get("Response")
            results = payload.get("equipResults") if isinstance(payload, dict) else None
            result["equipResults"] = [
                {"itemInstanceId": str(entry["itemInstanceId"]), "equipStatus": entry["equipStatus"]}
                for entry in results or [] if isinstance(entry, dict)
                and "itemInstanceId" in entry and "equipStatus" in entry
            ] if isinstance(results, list) else []
        return result
    item_not_found = (endpoint == "Items/TransferItem" and code == _DESTINY_ITEM_NOT_FOUND
                      and error_status == "DestinyItemNotFound")
    if code == 1 or response.is_redirect:
        return {"status": "unknown", "httpStatus": response.status_code}
    if not item_not_found and (response.status_code == 408 or response.status_code >= 500
                               or "timeout" in str(error_status).lower()):
        return {"status": "unknown", "errorCode": code, "errorStatus": error_status,
                "httpStatus": response.status_code}
    return {"status": "rejected", "errorCode": code, "errorStatus": error_status,
            "throttleSeconds": envelope.get("ThrottleSeconds")}


def _result(record):
    result = {"operationId": record["RowKey"], "status": record["status"],
              "steps": json.loads(record["steps"]),
              "lastConfirmed": json.loads(record["effect"]) if record.get("effect") else None,
              "confirmedEffects": _record_effects(record)}
    if "unattemptedStepCount" in record:
        result["unattemptedStepCount"] = record["unattemptedStepCount"]
    return result


def move_and_equip(operationId, instanceId, sourceCharacterId, targetCharacterId):
    return execute("move", operationId, instanceId=instanceId, characterId=sourceCharacterId,
                   targetCharacterId=targetCharacterId)


def execute(action, operationId, **arguments):
    from . import inventory_actions

    if not enabled():
        raise MoveUnavailable("Rahool writes are disabled")
    member = os.environ["RAHOOL_MEMBERSHIP_ID"]
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", operationId):
        raise MoveUnavailable("Supply an operation UUID")
    signature = json.dumps([action, arguments], sort_keys=True, separators=(",", ":"))
    try:
        lease = _lease(member)
    except HttpResponseError as exc:
        if exc.status_code != 409:
            raise
        return {"operationId": operationId, "status": "busy"}

    try:
        store = table()
        pk = partition(member)
        try:
            record = store.get_entity(pk, operationId)
        except ResourceNotFoundError:
            record = None
        if record is not None:
            previous = record.get("signature")
            if previous is None:
                previous = json.dumps(["move", {"instanceId": record["instanceId"],
                                      "characterId": record["source"], "targetCharacterId": record["target"]}],
                                      sort_keys=True, separators=(",", ":"))
            if previous != signature:
                raise MoveUnavailable("Operation ID is already bound to different arguments")
            if record["status"] == "unknown" and _socket_completed_at(record) is not None:
                data = polling.read_prepared(member, "profile")
                if data:
                    history = [record]
                    project(data, history)
                    record = history[0]
            return _result(record)

        history = receipts(member)
        data = polling.read_prepared(member, "profile")
        if not data:
            raise MoveUnavailable("Load Rahool inventory before writing")
        rows, loadouts, _ = project(data, history)
        actions, resources = inventory_actions.plan(action, arguments, data, rows, loadouts)
        for row in history:
            if row["status"] not in {"inFlight", "unknown"}:
                continue
            blocked = json.loads(row["resources"]) if "resources" in row else [row["instanceId"]]
            if set(blocked) & resources:
                completed = _socket_completed_at(row)
                if completed is not None:
                    _socket_event("guarded", row["RowKey"], blockedOperationId=operationId,
                                  guardAgeMs=round(1000 * (time.time() - completed)))
                raise MoveUnavailable("A previous action on this item or character has an unresolved outcome")

        if not actions:
            record = {"PartitionKey": pk, "RowKey": operationId, "signature": signature,
                      "status": "alreadySatisfied", "sequence": 0, "steps": "[]"}
            store.create_entity(record)
            return _result(record)
        manager = session_manager(member)
        session = manager.valid_session()
        if str(session["membership_id"]) != member or not session["access_token"]:
            raise MoveUnavailable("Linked Bungie membership unavailable")
        steps, effects = [], []
        record = {"PartitionKey": pk, "RowKey": operationId, "signature": signature,
                  "resources": json.dumps(sorted(resources)), "status": "inFlight",
                  "sequence": max((row["sequence"] for row in history), default=0) + 1,
                  "steps": "[]"}
        store.create_entity(record)
        had_rejection = False
        last_endpoints = {}
        for previous in history:
            for endpoint, timestamp in json.loads(previous.get("endpointTimes", "{}")).items():
                last_endpoints[endpoint] = max(timestamp, last_endpoints.get(endpoint, 0))
        endpoint_times, socket_diagnostics = {}, []
        for index, step in enumerate(actions):
            lease.renew()
            now = time.time()
            wait = max(_ACTION_INTERVAL if index else 0,
                       min(step.interval, last_endpoints.get(step.endpoint, 0) + step.interval - now))
            if wait > 0:
                time.sleep(wait)
            if step.endpoint == _SOCKET_ENDPOINT:
                started = time.monotonic()
                diagnostics = dict(responsePhase="noHeaders", dispatchedAt=time.time())
                _socket_event("dispatch", operationId, step=index, plannedSteps=len(actions),
                              **diagnostics)
                result = _post(manager, session, step.endpoint, step.body, diagnostics)
                completed = time.time()
                observed = dict(step=index, status=result["status"], completedAt=completed,
                                elapsedMs=round(1000 * (time.monotonic() - started), 2), **diagnostics)
                _socket_event("response", operationId, plannedSteps=len(actions), **observed)
                socket_diagnostics.append(observed)
                record["socketDiagnostics"] = json.dumps(socket_diagnostics, separators=(",", ":"))
            else:
                result = _post(manager, session, step.endpoint, step.body)
                completed = time.time()
            last_endpoints[step.endpoint] = endpoint_times[step.endpoint] = completed
            record["endpointTimes"] = json.dumps(endpoint_times)
            if result["status"] == "accepted":
                accepted_at = time.time()
                confirmed = step.confirmed(result)
                effects.extend({**effect, "acceptedAt": accepted_at} for effect in confirmed)
                record["acceptedAt"] = accepted_at
                record["effects"] = json.dumps(effects, separators=(",", ":"))
                if action == "move" and confirmed:
                    record["effect"] = json.dumps(confirmed[0]["value"])
                if step.endpoint == "Items/EquipItems":
                    statuses = {item["itemInstanceId"]: item["equipStatus"] for item in result["equipResults"]}
                    requested = set(step.body["itemIds"])
                    successful = {key for key in requested if statuses.get(key) == 1}
                    omitted = requested - statuses.keys()
                    failed = requested - successful - omitted
                    if omitted:
                        result["unconfirmedItemIds"] = sorted(omitted)
                        effects.append({"kind": "refresh", "target": f"equipment:{step.body['characterId']}",
                                        "acceptedAt": accepted_at, "value": None})
                        record["effects"] = json.dumps(effects, separators=(",", ":"))
                    if failed:
                        result["failedItemIds"] = sorted(failed)
                    if successful != requested:
                        result["status"] = "partial" if successful else "unconfirmed" if omitted else "rejected"
            steps.append({"action": step.name, **result})
            record["steps"] = json.dumps(steps)
            status = result["status"]
            if status == "unknown" and step.endpoint == _SOCKET_ENDPOINT:
                record["unresolvedSocket"] = json.dumps(step.confirmed(result)[0])
                record["unattemptedStepCount"] = len(actions) - index - 1
            had_rejection |= status == "rejected"
            keep_going = status == "accepted" or (step.continue_on_rejection and status == "rejected")
            if keep_going and index < len(actions) - 1:
                record["status"] = "inFlight"
            elif had_rejection and keep_going:
                record["status"] = "partial" if effects else "rejected"
            else:
                record["status"] = status
            try:
                store.update_entity(record, mode=UpdateMode.REPLACE)
            except AzureError:
                if step.endpoint == _SOCKET_ENDPOINT:
                    _socket_event("publishFailed", operationId, step=index, status=record["status"])
                return {**_result(record), "published": False}
            if not keep_going:
                break
        return _result(record)
    finally:
        try:
            lease.release()
        except HttpResponseError:
            pass


def _record_effects(record):
    if "effects" in record:
        return json.loads(record["effects"])
    if record.get("effect"):
        return [{"kind": "location", "target": record["instanceId"],
                 "value": json.loads(record["effect"]), "acceptedAt": record["acceptedAt"]}]
    return []


def _matches(effect, items, loadouts):
    value = effect["value"]
    kind, target = effect["kind"], effect["target"]
    if kind == "loadout":
        slots = loadouts.get(target, {}).get("loadouts", [])
        if effect["slot"] >= len(slots):
            return False
        return all(slots[effect["slot"]].get(key) == field for key, field in value.items())
    row = items.get(target, {})
    if kind == "location":
        fields = ("location", "characterId")
        if value.get("bucketHash") is not None:
            fields += ("bucketHash",)
        return all(row.get(key) == value[key] for key in fields)
    if kind == "lock":
        return "state" in row and bool(row["state"] & 1) == value
    if kind == "socket":
        sockets = row.get("sockets", [])
        return effect["slot"] < len(sockets) and sockets[effect["slot"]].get("plugHash") == value
    return False


def _apply(effect, items, loadouts):
    kind, target, value = effect["kind"], effect["target"], effect["value"]
    if kind == "location":
        fields = ("location", "characterId", "bucketHash")
        items[target] = {"stats": {}, "sockets": [], "reusablePlugs": {}, **value, **items.get(target, {}), **{key: value[key] for key in fields}}
        if value["location"] == "equipped" and value["bucketHash"] is not None:
            for key, row in items.items():
                if (key != target and row["location"] == "equipped"
                        and row["characterId"] == value["characterId"]
                        and row["bucketHash"] == value["bucketHash"]):
                    items[key] = {**row, "location": "carried"}
    elif kind == "lock" and target in items:
        row = items[target]
        items[target] = {**row, "state": (row.get("state", 0) & ~1) | int(value)}
    elif kind == "socket" and target in items:
        row = items[target]
        sockets = list(row.get("sockets", []))
        if effect["slot"] < len(sockets):
            sockets[effect["slot"]] = {**sockets[effect["slot"]], "plugHash": value}
            items[target] = {**row, "sockets": sockets, "stats": {}, "socketDetailsPending": True}
    elif kind == "loadout":
        character = loadouts.get(target, {})
        slots = list(character.get("loadouts", []))
        if effect["slot"] < len(slots):
            slots[effect["slot"]] = {**slots[effect["slot"]], **value}
            loadouts[target] = {**character, "loadouts": slots}


def prepared_loadouts(data):
    if "loadouts" in data:
        return dict(data["loadouts"])
    return {character: {"loadouts": slots}
            for character, slots in (data.get("profile", {}).get("loadouts") or {}).items()}


def _socket_completed_at(record):
    return json.loads(record.get("endpointTimes", "{}")).get(_SOCKET_ENDPOINT)


def _socket_outcome(record, steps):
    """Recover a resolved plug hash from the receipt or a legacy numeric request."""
    if "unresolvedSocket" in record:
        return json.loads(record["unresolvedSocket"]), record["unattemptedStepCount"]
    action, args = json.loads(record.get("signature", "[null, {}]"))
    if action != "socket" or len(steps) > len(args["plugs"]):
        return None
    plug = args["plugs"][len(steps) - 1]["plug"]
    if isinstance(plug, str) and plug.isascii() and plug.isdigit():
        plug = int(plug)
    slot = args["plugs"][len(steps) - 1]["socketIndex"]
    if type(plug) is not int or steps[-1]["action"] != f"socket:{slot}":
        return None
    return (dict(kind="socket", target=args["instanceId"], slot=slot, value=plug),
            len(args["plugs"]) - len(steps))


def _reconcile_socket(record, minted, observed):
    if record["status"] != "unknown" or not hasattr(record, "metadata"):
        return record
    completed = _socket_completed_at(record)
    if completed is None or minted <= completed:
        return record
    steps = json.loads(record["steps"])
    if not steps or steps[-1]["status"] != "unknown" or not steps[-1]["action"].startswith("socket:"):
        return record
    outcome = _socket_outcome(record, steps)
    if outcome is None:
        return record
    effect, remaining = outcome
    if not _matches(effect, observed, {}):
        return record

    steps[-1].update(status="observed", responseStatus="unknown")
    effects = [*_record_effects(record), {**effect, "acceptedAt": completed}]
    partial = remaining or any(step["status"] == "rejected" for step in steps)
    updated = {**record, "status": "partial" if partial else "reconciled",
               "steps": json.dumps(steps), "effects": json.dumps(effects),
               "unattemptedStepCount": remaining, "observedAt": minted, "acceptedAt": completed}
    try:
        table().update_entity(updated, mode=UpdateMode.REPLACE, etag=record.metadata["etag"],
                              match_condition=MatchConditions.IfNotModified)
    except AzureError:
        return record
    _socket_event("reconciled", record["RowKey"], socket=effect["slot"],
                  status=updated["status"], remaining=remaining, sourceMintedAt=minted,
                  observedLatencyMs=round(1000 * (minted - completed)),
                  guardAgeMs=round(1000 * (time.time() - completed)))
    return updated


def project(data, history):
    """Apply the latest confirmed effect per field to a prepared Bungie view."""
    items = {row["instanceId"]: row for row in data["rows"] if row["instanceId"]}
    loadouts = prepared_loadouts(data)
    observed = dict(items)
    observed_loadouts = dict(loadouts)
    minted = polling.profile_minted_at(data)
    for index, record in enumerate(history):
        history[index] = _reconcile_socket(record, minted, observed)
    latest = {}
    for record in sorted(history, key=lambda row: row["sequence"]):
        for effect in _record_effects(record):
            key = (effect["kind"], effect["target"], effect.get("slot"))
            latest.pop(key, None)
            latest[key] = (record, effect)
    pending, caught_up, socket_observations = set(), {}, {}
    for record, effect in latest.values():
        operation_id = record["RowKey"]
        if record.get("reconciledAt", 0) and minted >= record["reconciledAt"]:
            continue
        accepted = effect["acceptedAt"]
        wait = 60 if effect["kind"] == "refresh" else _RECONCILIATION_WINDOW
        matches = minted >= accepted and _matches(effect, observed, observed_loadouts)
        if minted >= accepted and (minted >= accepted + wait or matches):
            caught_up[operation_id] = record
            if effect["kind"] == "socket":
                socket_observations.setdefault(operation_id, []).append((effect["slot"], accepted, matches))
            continue
        _apply(effect, items, loadouts)
        pending.add(operation_id)
    for operation_id, record in caught_up.items():
        if operation_id not in pending and hasattr(record, "metadata"):
            try:
                table().update_entity({**record, "reconciledAt": minted}, mode=UpdateMode.REPLACE,
                                      etag=record.metadata["etag"],
                                      match_condition=MatchConditions.IfNotModified)
                for socket, accepted, matches in socket_observations.get(operation_id, ()):
                    _socket_event("profileObserved" if matches else "overlayExpired", operation_id,
                                  socket=socket, sourceMintedAt=minted,
                                  observedLatencyMs=round(1000 * (minted - accepted)))
            except AzureError:
                pass
    if not pending:
        return data["rows"], loadouts, 0
    rows = [items[row["instanceId"]] if row["instanceId"] else row for row in data["rows"]]
    rows.extend(row for instance, row in items.items() if instance not in observed)
    return rows, loadouts, len(pending)


def apply_effects(data, operations):
    rows, _, pending = project(data, operations)
    return rows, pending
