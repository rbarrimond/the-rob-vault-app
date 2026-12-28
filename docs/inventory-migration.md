# Migrate personal inventory reads to Destiny2MCP

The four GET operations below are deprecated in the [OpenAPI contract](../static/openapi.yaml). They remain available with the same Function key, parameters, status codes and response formats. No removal date is set. Existing clients that depend on stored snapshots or decode side effects should stay on HTTP until those dependencies are resolved.

## Read workflow

Use the connected Destiny2MCP client with its own authorized Bungie session. Never forward Vault session tokens or Function keys. The [Python example](../admin/inventory_reads.py) accepts a synchronous adapter that calls a named MCP tool and returns its decoded JSON payload. It runs on the client side and has no HTTP fallback.

| Deprecated GET | Read through Destiny2MCP | Comparison and limits |
| --- | --- | --- |
| `/api/vault` | `search_inventory` with `{"query":"is:invault","limit":200}` | Compare instance IDs, item hashes, location and stack quantities. Omitted singleton quantities count as one. Preserve separate stacks without instance IDs. Raw Bungie fields can differ. |
| `/api/vault/decoded` | Join the vault results to `get_item_details` | Match by string `itemInstanceId`, including copies with identical names and hashes. Compare shared named stats and installed plugs by socket index. Missing details remain unknown. |
| `/api/characters` | `get_profile`, then `get_character` with each `character_id` and `search_inventory` with `is:oncharacter -is:equipped` | Compare the legacy ID map and `light` to `characterId` and `power`. Group carried rows by ID. The legacy source reads character inventories. Use the separate equipped list from `get_character` for worn gear. |
| `/api/characters/decoded` | For each character, look up the selected instances with `get_item_details` | Match legacy `charId` to `characterId`. Compare equipped and carried gear separately. The old artifact, emblem and persistence fields have no guaranteed equivalent. |

```python
from admin.inventory_reads import characters, details, inventory

vault = inventory(call, "is:invault")
by_character = characters(call)
# selected_ids contains exact string instance IDs chosen from the search.
rolls = details(call, [row for row in vault if row.get("itemInstanceId") in selected_ids])
```

- **Completeness.** Inventory searches return `count`, `total` and `items`. The inspected client caps results at 200 and has no inventory offset. Split truncated queries into complementary subsets such as `is:primary` and `-is:primary` within the same location. Check counts, duplicate instance IDs and the presence of previously observed instances across subsets. Restart on conflicting ownership, equipped state, class or power. If coverage is incomplete, narrow the request or report the gap. Separate calls do not guarantee an atomic snapshot.
- **Details.** Request at most 15 IDs per call. A per-item error leaves that instance unresolved. Match `perks.sockets[].equipped.hash` to the installed `plugHash`. Optional plug choices use `option_offset` and `nextOffset` separately. Keep Banshee catalog results distinct from ownership.
- **Manifest decision.** Keep `GET /api/manifest/item` supported. [VaultAssistant](../VaultSentinelPlatform/vault/assistant.py) searches multiple definition types when the type is omitted. Destiny2MCP `get_definition` defaults to the inventory item table and trims results. Use explicit `table`, `hashes` and `full: true` for known types. The Postman request supplies `DestinyInventoryItemDefinition` and expects a raw definition. The assistant permits an omitted type. Banshee returns equipment projections and cannot replace this general contract. Verify both workflows before revisiting this operation.

## Dependencies and removal criteria

| Consumer | Current disposition | Before removal |
| --- | --- | --- |
| [Assistant](vault-sentinel-instructions.md), generated clients and [Postman](../tests/destiny-vault-assistant.postman_collection.json) | Personal reads use MCP. HTTP examples remain for compatibility testing. | Confirm external callers have migrated using sanitized route counts and client-owner confirmation. Repository searches cannot establish external usage. |
| `GET /api/auth` and `POST /api/assistant/init` | The Bungie redirect stores the session. Its callback page invokes initialization. Postman exercises both routes. | Replace the registered callback and initialization flow before retiring either endpoint. |
| `GET /api/session` and `GET /api/session/token` | Postman checks both. The [legacy index](../static/index.html) links to the token endpoint. DIM listing and the timer use stored session state internally. | Migrate callers and remove stale links separately. Preserve the session manager while jobs or DIM still need it. |
| `GET /api/token/refresh` | Postman documents the existing 403. The session manager renews tokens internally. | Check external use before removing the manual route. Keep background renewal independent. |
| [Refresh timer](../function_app.py), Blob snapshots and SQL | The timer invokes Python methods directly. Forced decodes refresh complete snapshots and can synchronize SQL. MCP reads do neither. | Identify readers and agree on replacement jobs, freshness and retention before retiring the timer or credentials. |
| DIM backups, saved objects and [SQL query agent](db-agent-instructions.md) | Keep these separate operations and their storage. | Review each workflow independently. The existing SQL prompt packaging limitation still applies. |
| Banshee, health, OAuth discovery and hosted static pages | Preserve the worker, SQLite manifest refresh, Entra checks, shared rate table, callbacks and legal pages. | Verify these independently before any shared package or infrastructure change. |

## Validation and rollback

1. Run `python -m pytest tests` and [Banshee validation](banshee.md#validation-and-rollback). The [migration tests](../tests/test_inventory_migration.py) compare synthetic observations with network access blocked for the replacement reads. They also exercise compatibility handlers, the timer, DIM and mocked persistence.
2. Before retirement, compare approved same-account observations in a quiet interval. Record build identifiers, UTC window, snapshot freshness and manifest version where available. Follow HTTP offsets per character and check for repeated cached pages. Prefer existing snapshots. Forced decodes can write storage. Review differences using the table above and restart on inventory drift.
3. Record aggregate counts and exceptions only. Keep IDs, tokens and personal payloads out of issues and logs. Verify health, discovery, six full-scope tools, three weapon-only tools, restricted direct-call denial and manifest refresh. Track removal separately until all dependencies are cleared.
4. To roll back, restore the previous client guidance and OpenAPI document. If deployed, restore the prior Function App package with its matching `host.json`. Recheck authentication, snapshots, timer, DIM and Banshee. No storage migration or infrastructure rollback is required for this deprecation.
