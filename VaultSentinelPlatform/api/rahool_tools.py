"""Schemas for the owner-scoped Rahool inventory tools."""
from mcp import types

_ID = {"type": "string", "pattern": "^[0-9]{1,20}$"}
_OP = {"type": "string", "pattern": "^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$"}
_HASH = {"type": "integer", "minimum": 1, "maximum": 4294967295}
_BOOL = {"type": "boolean"}
_STACK = {"type": "integer", "minimum": 1, "maximum": 2147483647}
_NAME = {"type": "string", "minLength": 1, "maxLength": 128}
_LOADOUT = {"characterId": _ID, "loadoutIndex": {"type": "integer", "minimum": 0, "maximum": 99}}
_IDENTIFIERS = {"name": _NAME, **{key: _HASH for key in ("nameHash", "colorHash", "iconHash")}}
_ITEM = {"instanceId": _ID, "characterId": _ID}
_PLUGS = {"type": "array", "maxItems": 12, "items": {
    "type": "object", "additionalProperties": False, "required": ["socketIndex", "plug"],
    "properties": {"socketIndex": {"type": "integer", "minimum": 0, "maximum": 127},
                   "plug": {"anyOf": [_HASH, _NAME]}},
}}
_TOOLS = {
    "transferRahoolItem": ("transfer", "Move an item between a character and the vault; use instanceId '0' for a stack.",
                           {**_ITEM, "itemHash": _HASH, "toVault": _BOOL}, {"stackSize": _STACK}),
    "pullRahoolPostmasterItem": ("pull", "Pull an item from the Postmaster; use instanceId '0' for a stack.",
                                 {**_ITEM, "itemHash": _HASH}, {"stackSize": _STACK}),
    "equipRahoolItem": ("equip", "Equip an item already on the target character.", _ITEM, {}),
    "equipRahoolItems": ("equipItems", "Equip items already on the character. Returns per-item results.",
                         {"characterId": _ID, "instanceIds": {"type": "array", "minItems": 1, "maxItems": 20,
                                                              "uniqueItems": True, "items": _ID}}, {}),
    "setRahoolItemLockState": ("lock", "Lock or unlock an instanced item.", {**_ITEM, "locked": _BOOL}, {}),
    "insertRahoolPlugs": ("socket", "Apply free, reversible plugs to one item using socket indexes.",
                           {**_ITEM, "plugs": {**_PLUGS, "minItems": 1}}, {}),
    "changeRahoolSubclass": ("subclass", "Equip a subclass by name or element and optionally set its free plugs.",
                             {"characterId": _ID, "subclassName": _NAME}, {"plugs": _PLUGS}),
    "equipRahoolLoadout": ("equipLoadout", "Apply a saved in-game loadout.", _LOADOUT, {}),
    "snapshotRahoolLoadout": ("snapshotLoadout", "Overwrite a saved slot with current equipment.",
                             _LOADOUT, _IDENTIFIERS),
    "renameRahoolLoadout": ("renameLoadout", "Update a saved slot's name, color, or icon.",
                           _LOADOUT, _IDENTIFIERS),
    "clearRahoolLoadout": ("clearLoadout", "Clear a saved slot and its identifiers.", _LOADOUT, {}),
}
ACTIONS = {name: spec[0] for name, spec in _TOOLS.items()}


def write_tools():
    return [
        types.Tool(
            name=name,
            description=description + " Reuse the same operation UUID after an interrupted request.",
            annotations=types.ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                              idempotentHint=True, openWorldHint=True),
            inputSchema={"type": "object", "additionalProperties": False,
                         "required": ["operationId", *required],
                         "properties": {"operationId": _OP, **required, **optional}},
        )
        for name, (_, description, required, optional) in _TOOLS.items()
    ]
