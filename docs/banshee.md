# Banshee weapon catalog

The portable [SQL layer](../VaultSentinelPlatform/manifest/banshee.sql) reads the English mobile manifest in SQLite. The Azure Functions adapter uses the existing per-worker manifest connection. The first Banshee request creates indexed TEMP tables and views under the service lock. Later requests reuse them. After five minutes the next request checks the current Bungie version. A changed version gets a fresh connection and fresh TEMP objects. A failed version check returns a dependency error. The first request after a change pays the build cost. Ensure the returned manifestVersion stays constant across pages.

## Running SQL locally

From the project root, open the original manifest with a JSON1-enabled SQLite shell. The following example uses an in-memory copy without writing anything to the manifest.

```sh
sqlite3 :memory: <<SQL
.restore "$manifest"
PRAGMA temp_store=MEMORY;
.read VaultSentinelPlatform/manifest/banshee.sql
.headers on
SELECT DISTINCT w.weapon_name,w.weapon_hash,a.slot AS rapid_hit,b.slot AS opening_shot
FROM banshee_weapon w
JOIN banshee_roll a USING(weapon_hash)
JOIN banshee_roll b USING(weapon_hash)
WHERE w.damage='Arc' AND w.weapon_type='Hand Cannon'
  AND a.plug_name='Rapid Hit' AND b.plug_name='Opening Shot' AND a.slot<>b.slot
ORDER BY 1,2,3,4;
SQL
```

- `banshee_weapon` contains every inventory definition with itemType 3. Hashes use unsigned 32-bit values. Separate releases can share a name.
- `banshee_socket` keys each position by weapon, block and zero-based slot. `banshee_socket_category` maps entry slots to UI groupings. Initial and intrinsic sockets have independent index spaces.
- `banshee_source` preserves initial, intrinsic, inline, random and reusable evidence. `banshee_pool` stores shared set contents once. A null can_roll means the source supplied no flag.
- `banshee_option` joins plugs and checks the type whitelist using both category hash and identifier. Keep placeholders and redacted rows visible for diagnostics.
- `banshee_roll` indexes distinct non-dummy, whitelisted random candidates explicitly marked currentlyCanRoll. This checks a possible combination across distinct slots. It cannot establish acquisition, ownership, crafting requirements, enhanced variants or every runtime restriction.
- `banshee_item_perk` links weapon or plug items to ordered sandbox effects, including visibility and unresolved IDs. A named perk search uses the plug display name. Plug IDs and sandbox effect IDs belong to separate namespaces.

## HTTP contract

The companion azure-infra branch maps these GET operations through APIM. Only fixed, parameterized queries are available. The two Functions require both Function authentication and an APIM-injected secret. Missing configuration and unresolved Key Vault references fail closed. The Azure SQL agent and character session are outside the catalog query path.

| Function route | Parameters |
| --- | --- |
| `/api/banshee/weapons` | Optional name substring, exact type and damage, exact perk and optional perk2 requiring separate slots |
| `/api/banshee/weapons/{weaponHash}/sockets` | Unsigned decimal hash. Optional slot, exact plug name and source (initial, intrinsic, inline, random or reusable) |

Both return manifestVersion, rows and nextOffset. Pass limit (1–200, default 50) and offset (default 0). A null nextOffset indicates the end. Socket responses include weapon and weaponEffects. Each option has categories and effects. Without a source or plug filter an empty socket has null option fields. Text filters follow SQLite's ASCII case folding. Invalid parameters return 400, a failed gateway check 403, an unknown weapon hash 404 and an unavailable catalog 503.

## Local validation

Run `python -m pytest tests` and `python -m admin.check_banshee "$manifest"` with the app dependencies installed. The check independently expands JSON in Python and verifies every source row, position and perk reference. Only the test harness does this expansion outside SQL.

On world_sql_content_4cb61ea5896949005e95c255e7369197.content with Python 3.13.18 and SQLite 3.55.0, 2,208 weapons had 27,260 socket positions and 2,291,433 source rows. Of those, 2,287,367 were listed, 2,059 were intrinsic infusion placeholders and 2,007 were redacted. All 7,358 sandbox links across weapon and plug definitions resolved. There were 97,283 distinct eligible random slot and plug combinations.

The local build and first search took 1.248 seconds after deserialization. The 100-run median and p95 were 0.401 and 0.523 ms for the pair query and 2.367 and 2.786 ms for a page of Waking Vigil options. The TEMP database allocated 43.17 MiB per initialized worker, in addition to the original 343 MiB manifest, retained input bytes, Python objects and working space. These figures exclude network, HTTP serialization, Azure cold start and the version check. Measure actual worker peak memory and concurrent latency before scaling.
