"""Plan supported Bungie inventory writes using only the prepared view."""
from dataclasses import dataclass
from typing import Callable

from VaultSentinelPlatform.manifest.cache import ManifestCache
from .operations import MoveUnavailable

_ITEMS = "DestinyInventoryItemDefinition"
_LOADOUT_FIELDS = {"nameHash": "Name", "colorHash": "Color", "iconHash": "Icon"}


@dataclass(frozen=True)
class Action:
    name: str
    endpoint: str
    body: dict
    confirmed: Callable[[dict], list]
    interval: float = 0.1
    continue_on_rejection: bool = False


def _effect(kind, target, value=None, **fields):
    return dict(kind=kind, target=target, value=value, **fields)


def _location(item, location, character):
    value = {key: item[key] for key in ("instanceId", "itemHash", "bucketHash")}
    value.update(location=location, characterId=character, gearTier=item.get("gearTier"))
    if location == "vault":
        value["bucketHash"] = 138197802
    return _effect("location", item["instanceId"], value)


def _transfer(args, item, *, pull=False):
    character = args["characterId"]
    iid = args["instanceId"]
    to_vault = args.get("toVault", False)
    body = dict(itemId=iid, itemReferenceHash=args["itemHash"],
                stackSize=args.get("stackSize", 1), characterId=character)
    endpoint = "PullFromPostmaster" if pull else "TransferItem"
    if not pull:
        body["transferToVault"] = to_vault
    if item and item["location"] in {"vault", "postmaster"}:
        definition = ManifestCache.instance().resolve_exact(item["itemHash"], _ITEMS) or {}
        item = {**item, "bucketHash": (definition.get("inventory") or {}).get("bucketTypeHash")}
    effect = (_location(item, "vault" if to_vault else "carried", None if to_vault else character)
              if item else _effect("refresh", f"inventory:{character}"))
    return Action("pull" if pull else "transfer", f"Items/{endpoint}", body, lambda _: [effect])


def _equip(item, character):
    body = dict(itemId=item["instanceId"], characterId=character)
    effect = _location(item, "equipped", character)
    return Action("equip", "Items/EquipItem", body, lambda _: [effect])


def _name(definition):
    return (definition.get("displayProperties") or {}).get("name", "")


def _socket_actions(item, character, plugs):
    actions = []
    sockets = item.get("sockets", [])
    choices = item.get("reusablePlugs", {})
    for request in plugs:
        index, plug = request["socketIndex"], request["plug"]
        if index >= len(sockets):
            raise MoveUnavailable("Socket index is missing from Rahool inventory")
        if isinstance(plug, int) or plug.isascii() and plug.isdigit():
            plug_hash = int(plug)
            if not 0 < plug_hash < 2**32:
                raise MoveUnavailable("Invalid plug hash")
        else:
            options = {entry["plugItemHash"] for entry in choices.get(str(index), [])
                       if entry.get("plugItemHash")}
            if sockets[index].get("plugHash"):
                options.add(sockets[index]["plugHash"])
            definitions = ManifestCache.instance().resolve_many(sorted(options), _ITEMS)
            matches = [int(key) for key, definition in definitions.items()
                       if _name(definition).casefold() == plug.casefold()]
            if len(matches) != 1:
                raise MoveUnavailable("Plug name does not identify one option in this socket; supply its hash")
            plug_hash = matches[0]
        effect = _effect("socket", item["instanceId"], plug_hash, slot=index)
        body = dict(itemId=item["instanceId"], characterId=character,
                    plug=dict(socketIndex=index, socketArrayType=0, plugItemHash=plug_hash))
        actions.append(Action(f"socket:{index}", "Items/InsertSocketPlugFree", body,
                              lambda _, effect=effect: [effect], 0.5, True))
    return actions


def _loadout(action, args, loadouts):
    character, index = args["characterId"], args["loadoutIndex"]
    slots = loadouts.get(character, {}).get("loadouts", [])
    if index >= len(slots):
        raise MoveUnavailable("Loadout slot is missing from Rahool inventory. Refresh and retry.")
    current = slots[index]
    body = dict(characterId=character, loadoutIndex=index)
    if action == "equipLoadout":
        return Action(action, "Loadouts/EquipLoadout", body,
                      lambda _: [_effect("refresh", f"equipment:{character}")], 1)
    if action == "clearLoadout":
        fields = dict(nameHash=0, iconHash=0, colorHash=0, items=[])
        return Action(action, "Loadouts/ClearLoadout", body,
                      lambda _: [_effect("loadout", character, fields, slot=index)], 1)
    identifiers = {key: args[key] for key in _LOADOUT_FIELDS if key in args}
    if args.get("name"):
        definitions = ManifestCache.instance().get_all_definitions("DestinyLoadoutNameDefinition")
        matches = [int(key) for key, entry in definitions.items()
                   if entry.get("name", "").casefold() == args["name"].casefold()]
        if len(matches) != 1:
            raise MoveUnavailable("Loadout name must match an in-game loadout name")
        identifiers["nameHash"] = matches[0]
    if action == "renameLoadout" and not identifiers:
        raise MoveUnavailable("Supply a loadout name, color, or icon")
    for key, definition in _LOADOUT_FIELDS.items():
        if not identifiers.get(key):
            if current.get(key):
                identifiers[key] = current[key]
            else:
                options = ManifestCache.instance().get_all_definitions(f"DestinyLoadout{definition}Definition")
                if not options:
                    raise MoveUnavailable("Loadout identifiers are unavailable in the manifest")
                identifiers[key] = min(map(int, options))
    effects = [_effect("loadout", character, identifiers, slot=index)]
    if action == "snapshotLoadout":
        effects.append(_effect("refresh", f"loadout:{character}:{index}"))
    endpoint = "SnapshotLoadout" if action == "snapshotLoadout" else "UpdateLoadoutIdentifiers"
    return Action(action, f"Loadouts/{endpoint}", {**body, **identifiers}, lambda _: effects, 1)


def _subclass(args, rows):
    character = args["characterId"]
    owned = [row for row in rows if row["characterId"] == character
             and row["instanceId"] and row["location"] in {"carried", "equipped"}]
    definitions = ManifestCache.instance().resolve_many(
        list({row["itemHash"] for row in owned}), _ITEMS)
    query = args["subclassName"].casefold()
    elements = {1: "kinetic", 2: "arc", 3: "solar", 4: "void", 6: "stasis", 7: "strand"}
    for row in sorted(owned, key=lambda row: row["location"] != "equipped"):
        definition = definitions.get(str(row["itemHash"]), {})
        if definition.get("itemType") == 16:
            element = elements.get((definition.get("talentGrid") or {}).get("hudDamageType"))
            if query == element or query in _name(definition).casefold():
                return row
    raise MoveUnavailable("Subclass is missing from Rahool inventory")


def plan(action, args, data, rows, loadouts):
    character = args["characterId"]
    characters = set(data.get("characterIds", [])) | {row["characterId"] for row in rows}
    if character not in characters:
        raise MoveUnavailable("Character is missing from Rahool inventory")
    resources = {f"character:{character}"}
    items = {row["instanceId"]: row for row in rows if row["instanceId"]}
    if action.endswith("Loadout"):
        return [_loadout(action, args, loadouts)], resources
    if action == "equipItems":
        ids = args["instanceIds"]
        if len(set(ids)) != len(ids) or any(
                key not in items or items[key]["characterId"] != character
                or items[key]["location"] not in {"carried", "equipped"} for key in ids):
            raise MoveUnavailable("Supply distinct items carried or equipped by the target character")
        def confirmed(result):
            statuses = {row["itemInstanceId"]: row["equipStatus"] for row in result["equipResults"]}
            return [_location(items[key], "equipped", character) for key in ids if statuses.get(key) == 1]
        return [Action(action, "Items/EquipItems", dict(itemIds=ids, characterId=character),
                       confirmed)], resources | set(ids)
    if action == "subclass":
        item = _subclass(args, rows)
        actions = [] if item["location"] == "equipped" else [_equip(item, character)]
        actions.extend(_socket_actions(item, character, args.get("plugs", [])))
        return actions, resources | {item["instanceId"]}

    iid = args["instanceId"]
    item = items.get(iid)
    resources.add(iid)
    if action in {"transfer", "pull"}:
        expected = "postmaster" if action == "pull" else "carried" if args["toVault"] else "vault"
        if iid == "0":
            if not any(row["instanceId"] is None and row["itemHash"] == args["itemHash"]
                       and row["location"] == expected
                       and row["characterId"] == (None if expected == "vault" else character)
                       for row in rows):
                raise MoveUnavailable("Stack is missing from the requested source")
        elif (not item or item["itemHash"] != args["itemHash"] or item["location"] != expected
              or item["characterId"] != (None if expected == "vault" else character)):
            raise MoveUnavailable("Item is missing from the requested source")
        return [_transfer(args, item, pull=action == "pull")], resources
    if action == "lock" and item and (item["location"] == "vault" or item["characterId"] == character):
        locked = args["locked"]
        return [Action(action, "Items/SetLockState", dict(itemId=iid, characterId=character, state=locked),
                       lambda _: [_effect("lock", iid, locked)])], resources
    if not item or item["characterId"] != character:
        raise MoveUnavailable("Item is missing from the requested character")
    if action == "move":
        target = args["targetCharacterId"]
        if item["location"] != "carried" or character == target or target not in characters:
            raise MoveUnavailable("Move requires a carried item and a different target character")
        transfer = dict(instanceId=iid, itemHash=item["itemHash"])
        first = _transfer({**transfer, "characterId": character, "toVault": True}, item)
        second = _transfer({**transfer, "characterId": target, "toVault": False}, item)
        return [Action("toVault", first.endpoint, first.body, first.confirmed),
                Action("toCharacter", second.endpoint, second.body, second.confirmed),
                _equip(item, target)], resources | {f"character:{target}"}
    if item["location"] not in {"carried", "equipped"}:
        raise MoveUnavailable("Item must be carried or equipped")
    if action == "equip":
        return [_equip(item, character)], resources
    if action == "socket":
        return _socket_actions(item, character, args["plugs"]), resources
    raise MoveUnavailable("Unknown inventory action")
