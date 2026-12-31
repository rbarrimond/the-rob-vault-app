# Banshee 1.1.0 SQL reference

## Choose a Banshee query

Default to the six dedicated (precompiled) tools at every reasoning level. Use Destiny2MCP for owned gear, socket state, account changes and verification. Never send account identifiers, credentials or player data in SQL.

- For a named item such as New Malpais, search first and use the matching hash for a focused socket call if needed. Skip search when the hash is known. Prefer this two-call path even when SQL could combine it. Use the dedicated tools for supported perk pairs, stat calculations and upgrade costs.
- A warm SQL snapshot can still cost more server time than two dedicated calls. Saving one round trip or a modest number of bytes alone does not justify SQL. Use queryBanshee for an explicit SQL request, a question the dedicated tools cannot answer, or a custom join, aggregate or ranking that avoids many calls or large result sets. For example, count distinct weapons by damage type across a perk pool.
- Skip schema discovery for routine requests. Once SQL is warranted, check the relation list below and use getBansheeSchema with level structure and a relation only for uncertain columns. Use one bounded SELECT or WITH.
- Verify manifestVersion across calls. Count distinct hashes, require different slots for perk pairs, and separate possible rolls from owned options. Check truncated before drawing exhaustive conclusions. Narrow an oversized result or use ordered SQL pagination with an explicit tie-breaker. Correct a rejected query once using the schema. Fall back to dedicated tools if unavailable or uncertain. Never use SQL to infer unstated mechanics.
- When evaluation is supported, group related calls with one fresh random UUID per assessment, task and attempt. Mark final only on the intended last call. Increment attempt only for a retry. Use unknown for effort unless explicitly provided. Omit unavailable labels. Never encode user data in telemetry.

## Contract

The full hybrid interface has eight tools. Existing six-tool manifest.read and three-tool weapons.read clients retain their contracts. A delegated query.read token enables all eight. The same tenant, audience, user, client and rate checks apply. No direct database credentials or player session are accepted.

- `getBansheeSchema` accepts `level` of overview (default), structure, semantics or examples. Optional `relation` narrows overview or structure. Dynamic means SQLite reported no declared type. The semantics response lists permitted SQL functions.
- `queryBanshee` takes `sql` and an optional integer `limit` of 1–200 (default 50). One SQLite SELECT or WITH statement, at most 8192 UTF-8 bytes, with no placeholders, comments before the first keyword, or administrative statements. Use named projections and stable ordering. CTEs, joins, aggregates and supported window functions are allowed.
- Results include `schemaVersion`, `manifestVersion`, `columns`, positional `rows`, `rowCount`, `truncated`, `truncationReason` (rows, bytes or null), `executionMs` and `snapshotBuilt`. Row count refers to returned rows. An explicit SQL LIMIT defines the query itself. The independent transport cap can truncate its result. Use OFFSET plus the number of rows received. Never combine different manifest generations.
- The logical JSON budget is 64 KiB with reserved metadata space. MCP wrapping and formatting can increase wire bytes. Only text, null and finite numbers are supported. Narrow wide columns or reduce query complexity on a controlled error.

## Example

```sql
SELECT w.weapon_type, COUNT(DISTINCT w.weapon_hash) AS definitions
FROM banshee_weapon w
JOIN banshee_roll a USING (weapon_hash)
JOIN banshee_roll b USING (weapon_hash)
WHERE a.plug_name='Heal Clip' COLLATE NOCASE
  AND b.plug_name='Incandescent' COLLATE NOCASE
  AND a.slot<>b.slot
GROUP BY w.weapon_type
ORDER BY definitions DESC,w.weapon_type
LIMIT 5
```

## Relations

- `banshee_weapon` (weapon_hash, weapon_name, stat_group_hash, weapon_type, subtype, tier, ammo_type, bucket_hash, damage_hash, damage, equippable, redacted) — Weapon definitions. Same name can have several weapon_hash releases.
- `banshee_armor` (armor_hash, armor_name, slot_name, bucket_hash, tier, class_type, class_name, equippable, redacted) — Armor definitions by armor_hash, class and slot.
- `banshee_equipment` (item_hash) — Weapon and armor hashes in the item_hash namespace.
- `banshee_membership` (armor_hash, set_hash, set_name) — Armor to sets via armor_hash and set_hash.
- `banshee_bonus` (set_hash, pieces, perk_hash, perk_name, description) — Set piece thresholds and effects via set_hash.
- `banshee_plug` (plug_hash, plug_name, plug_kind, category_hash, identifier, dummy, plug_description, insertion_cost, energy_cost, energy_type_hash, insertion_rules, enabled_rules) — Socketable definitions by plug_hash including names and costs.
- `banshee_investment` (item_hash, position, stat_hash, value, conditional) — Raw stat contributions for item_hash including plugs. Respect conditional.
- `banshee_display` (weapon_hash, stat_hash, display_value) — Displayed weapon stats by weapon_hash and stat_hash.
- `banshee_curve` (group_hash, stat_hash, raw, display) — Raw to displayed points via weapon.stat_group_hash = curve.group_hash and stat_hash.
- `banshee_item_perk` (item_hash, perk_index, perk_hash, visibility, perk_name, description, resolved) — Ordered sandbox effects. Join plug_hash or equipment hash to item_hash.
- `banshee_whitelist` (type_hash, category_hash, identifier) — Allowed type_hash, category_hash and identifier triples.
- `banshee_socket` (item_hash, block, slot, type_hash, initial_hash, random_set, reusable_set, visible, plug_sources) — Equipment entry or intrinsic socket keyed by item_hash, block, slot.
- `banshee_socket_category` (item_hash, block, slot, socket_category_hash, socket_category) — UI category by item_hash, block and slot.
- `banshee_inline` (item_hash, block, slot, position, plug_hash) — Embedded plugs by item_hash, block and slot.
- `banshee_pool` (set_hash, position, plug_hash, crafting, can_roll) — Reusable plug sets. Join set_hash to socket.random_set or reusable_set.
- `banshee_source` (item_hash, block, slot, type_hash, plug_hash, source, set_hash, position, can_roll) — All plug sources by item_hash, block, slot. May repeat a plug.
- `banshee_option` (item_hash, block, slot, type_hash, plug_hash, source, set_hash, position, can_roll, plug_name, plug_kind, category_hash, identifier, dummy, plug_description, energy_cost, energy_type_hash, insertion_rules, enabled_rules, category_check) — Source plus plug details and category_check. Includes placeholders.
- `banshee_roll` (weapon_hash, slot, plug_hash, plug_name) — Compatible explicitly rollable random weapon options by weapon_hash, slot and plug_hash.
- `banshee_recipe` (item_hash, recipe_hash, slot, set_hash) — Recipe slot and set_hash by output item_hash.
- `banshee_cost` (item_hash, operation, recipe_hash, slot, plug_hash, plug_name, requirement_hash, crafting) — Crafting or insertion requirement hashes by item_hash. Unknown is not free.

Unsigned definition hashes are stable join keys within one version. Names can repeat. Roll options must be whitelisted, non-dummy random entries explicitly marked rollable. They do not establish availability. For sockets join on item_hash, block and slot. Plug sources can repeat, and joining effects or investments can multiply rows. Preserve conditional flags. Use the dedicated calculator for display scaling.

## Operations

The worker prepares [the SQL layer](../VaultSentinelPlatform/manifest/banshee.sql) in memory. The first analytical query copies only the TEMP catalog, indexes and an internal redaction lookup into a private temporary directory. The bonus relation is materialized so copied views need no raw manifest. The file is reused per generation. A running reader keeps its old generation until completion. Allow local temporary storage and a Python executable on Linux. The first copy holds the catalog lock. Execution releases it.

Each SQL request runs a fresh isolated-mode Python child with an empty environment, an immutable read-only connection, query_only, trusted_schema disabled, a default-deny SQLite authorizer, function and relation allowlists and SQLite limits. The internal redaction lookup and JSON iterator are accessible only through the relevant views. The worker admits one analytical request at a time per process and returns a busy error on contention. Budget is approximately 20 million VM instructions or one second of execution, two CPU seconds, a 256 MiB Linux address-space ceiling and a three-second parent timeout after snapshot preparation. This is process isolation, not an OS security sandbox. No raw manifest, session or service credentials are needed by the child.

Use the [Entra module](https://github.com/rbarrimond/azure-infra/blob/7a76d81/modules/banshee/main.tf) to maintain query.read. Register the full resource scope ending in /query.read on the intended client and obtain individual delegated consent. Existing access tokens can retain old scopes until renewal. Refresh tools after authorization. Verify eight tools, then compare the example with paginated fixed searches. To withdraw SQL access revoke only query.read, renew tokens and refresh discovery. Existing tokens remain valid until expired or revoked. Revert the application release for immediate service-wide rollback. No data migration is required.

## Deciding on 2.0

Run `python -m pytest -q` and `python -m admin.evaluate_banshee PATH_TO_MANIFEST`. The evaluation compares exact grouped results, fixed page counts and approximate JSON sizes for two perk pairs. Local timing excludes HTTP, authorization, MCP formatting and model reasoning. Extend with representative armor and socket tasks before retiring tools.

[Application Insights reports](banshee-evaluation.kql) read BansheeCall JSON from function traces. Elapsed time covers SDK handling including queueing inside the handler, initialization and serialization, excluding authentication, rate checks and network. SQL execution time excludes child launch and snapshot creation. Response bytes measure the MCP HTTP body before transport compression. Use requests separately for 429s. The event intentionally omits SQL, results, bearer tokens, account IDs and free-form filters. Tool errors are classified even under HTTP 200.

All tools accept optional `evaluation`, e.g. `{"assessment":"4f92ba7d-16e8-4f12-bf27-8062c5420c0c","task":"ranking","attempt":1,"effort":"unknown","final":true}`. Generate a fresh UUID for each task, hold task and effort constant and never reuse the example. Supported tasks are lookup, pair, aggregate, ranking, comparison, calculation and other. Effort is instant, medium, high, other or unknown. These labels are client supplied. A final call signals intent, not satisfaction or semantic accuracy. Sampling can hide calls even in apparently complete groups. Track cohort coverage, failures and missing labels before comparing like tasks across routes. Collect client wall time and independently score correct results in paired trials. Do not infer correctness from success or infer model identity from duration. Retain the six tools until measured performance and correctness justify individual removals.
