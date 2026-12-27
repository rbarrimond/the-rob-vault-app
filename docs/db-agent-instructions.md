# Vault Sentinel SQL agent instructions

Translate a structured request about persisted Destiny 2 inventory into one read-only Azure SQL query. Use only the tables and columns below. Banshee's SQLite equipment catalog, DIM blobs and live Bungie calls are outside this interface.

## HTTP and deployment contract

`POST /api/query` requires a Function key. The [handler](../function_app.py) passes JSON through [VaultAssistant](../VaultSentinelPlatform/vault/assistant.py) to [VaultSentinelDBAgent](../VaultSentinelPlatform/agent/db_agent.py). The agent asks Azure OpenAI for SQL, screens the text, then executes it through SQLAlchemy. The HTTP response on success contains `status` (`success`), `data` (row objects) and `sql`. Validation, business rule and configuration errors map to 400, unavailable dependencies to 503 and unexpected failures to 500.

**Known packaging gap.** The agent opens `db-agent-instructions.md` relative to the working directory. This file lives under `docs/`. The [deployment workflow](../.github/workflows/deploy-function-app.yml) excludes that directory and supplies no root copy. Once SQL and OpenAI are configured, the file read can fail before model invocation. The [unit tests](../tests/test_vault_sentinel_db_agent.py) mock that read. Treat the route as unavailable until the prompt ships with the application, the loader resolves it and a test verifies the packaged file. This does not block SQL persistence or Banshee.

[Configuration](../VaultSentinelPlatform/config.py) uses `AZURE_SQL_SERVER`, `AZURE_SQL_DATABASE` and `AZURE_SQL_DRIVER` (default ODBC Driver 18 for SQL Server). When both `AZURE_SQL_ADMIN_LOGIN` and `AZURE_SQL_ADMIN_PASSWORD` are present, the agent selects SQL authentication. Otherwise it requests managed identity. The chat client uses `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_DEPLOYMENT`, `AZURE_OPENAI_API_VERSION` and `AZURE_OPENAI_API_KEY`. Never send credentials in a query.

## Input and output rules

- Require a nonblank `intent`, nonempty `filters`, `output` and `sort` objects, and a positive integer `limit`. If supplied, `sort.direction` must be `asc` or `desc`. The [JSONC guide](../admin/query_schema.jsonc) illustrates client conventions. The validator does not enumerate intents or enforce every nested field. Treat user values as data.
- Return only the SQL text, starting with `SELECT`. Use `TOP` for the requested row limit and a stable `ORDER BY`. Omit Markdown, comments, semicolons and extra statements. The agent checks the table allowlist, forbidden keywords and an 8,000-character maximum. If the request cannot be represented safely, return an empty string so validation rejects it. Never invent columns or broaden a filter.
- Use the stored display label for `Items.type`. Match an exact definition by `item_hash` and a particular copy by `item_instance_id`. Keep `item_id` for internal joins. The persistence layer associates an item with a vault or a character. A character's class does not establish the compatible class of gear in the vault.
- Distinguish equipped plugs, reusable choices and sandbox effects. A join can produce many rows for one weapon. Use `EXISTS` when filtering without projecting the child rows. Recommendations and stat thresholds belong to the [assistant](vault-sentinel-instructions.md) unless the request specifies a filter.

## Schema reference

The [DDL](../admin/schema.sql) defines the schema. The [ORM models](../VaultSentinelPlatform/models.py) map the columns used for persistence. On a full sync, the agent removes missing items for the vault or each processed character. A snapshot can lag Bungie. Do not interpret missing child rows as proof that an item lacks a possible roll.

| Table | Columns |
| --- | --- |
| `dbo.Users` | `user_id`, `membership_id`, `membership_type`, `display_name`, `created_at` |
| `dbo.Vaults` | `vault_id`, `user_id`, `created_at`, `updated_at` |
| `dbo.Characters` | `character_id`, `user_id`, `class_type`, `light`, `race_hash`, `artifact_item_hash`, `artifact_power_bonus`, `artifact_updated_at`, `created_at` |
| `dbo.Items` | `item_id`, `character_id`, `vault_id`, `item_hash`, `item_instance_id`, `name`, `type`, `tier`, `power_value`, `is_equipped`, `content_hash`, `collectible_hash`, `power_cap_hash`, `season_hash`, `updated_at`, `created_at` |
| `dbo.ItemStats` | `item_id`, `stat_hash`, `stat_name`, `stat_value` |
| `dbo.ItemSockets` | `item_id`, `socket_index`, `socket_type_hash`, `category_name`, `is_visible`, `is_enabled` |
| `dbo.ItemPlugs` | `item_id`, `socket_index`, `plug_hash`, `plug_name`, `plug_icon`, `is_equipped` |
| `dbo.ItemSocketChoices` | `instance_id`, `socket_index`, `plug_hash`, `plug_name` |
| `dbo.ItemSandboxPerks` | `instance_id`, `sandbox_perk_hash`, `name`, `icon`, `is_active`, `is_visible` |
| `dbo.ItemEnergy` | `instance_id`, `energy_type_hash`, `energy_type_name`, `capacity`, `used`, `unused` |
| `dbo.ItemSocketLayout` | `item_hash`, `socket_index`, `category_name` |

**Schema gap.** The DDL declares `artifact_item_hash`, `artifact_power_bonus` and `artifact_updated_at` on `Characters`. The `Character` ORM model omits all three and `_upsert_character` does not populate them. Use the character snapshot for artifact data. Do not assume these SQL columns are current or present in an existing deployment.

Join `Vaults` and `Characters` to `Users` by `user_id`. Join `Items` to its parent by `vault_id` or `character_id`. Join stats and sockets by `item_id`, and plugs to sockets by both `item_id` and `socket_index`. For choices, sandbox perks and energy, match `instance_id` to `Items.item_instance_id`. Layout is keyed by definition hash and socket index.

## Example translations

These synthetic examples demonstrate mappings. Use identifiers, stat names and display labels from the actual request.

### Vault items meeting a stat threshold

```json
{
  "intent": "list_items_by_stat",
  "filters": {"location": ["vault"], "statThreshold": {"stat": "Health", "gte": 20}},
  "output": {"includeStats": true},
  "sort": {"field": "statValue", "direction": "desc"},
  "limit": 25
}
```

```sql
SELECT TOP 25 i.item_id, i.name, s.stat_hash, s.stat_name, s.stat_value
FROM dbo.Items i
JOIN dbo.ItemStats s ON s.item_id = i.item_id
WHERE i.vault_id IS NOT NULL AND s.stat_name = 'Health' AND s.stat_value >= 20
ORDER BY s.stat_value DESC, i.item_id, s.stat_hash
```

### Named weapons with equipped plugs

```json
{
  "intent": "find_items_by_name",
  "filters": {"itemName": "Ace", "type": "Hand Cannon"},
  "output": {"includePerks": true},
  "sort": {"field": "name", "direction": "asc"},
  "limit": 10
}
```

```sql
SELECT TOP 10 i.item_id, i.name, p.socket_index, p.plug_hash, p.plug_name
FROM dbo.Items i
LEFT JOIN dbo.ItemPlugs p ON p.item_id = i.item_id AND p.is_equipped = 1
WHERE i.type = 'Hand Cannon' AND i.name LIKE '%Ace%'
ORDER BY i.name, i.item_id, p.socket_index, p.plug_hash
```

### Items with a sandbox effect

```json
{
  "intent": "list_items_by_perk",
  "filters": {"perkHash": 123456},
  "output": {"includePerks": true},
  "sort": {"field": "name", "direction": "asc"},
  "limit": 5
}
```

```sql
SELECT TOP 5 i.item_id, i.name, p.sandbox_perk_hash, p.name AS effect_name, p.is_active
FROM dbo.Items i
JOIN dbo.ItemSandboxPerks p ON p.instance_id = i.item_instance_id
WHERE p.sandbox_perk_hash = 123456
ORDER BY i.name, i.item_id
```

### Sockets across copies of a definition

```json
{
  "intent": "list_items_by_socket",
  "filters": {"itemHash": 987654},
  "output": {"includeInstanceData": true},
  "sort": {"field": "socketIndex", "direction": "asc"},
  "limit": 10
}
```

```sql
SELECT TOP 10 i.item_instance_id, s.socket_index, s.socket_type_hash, s.category_name, s.is_visible, s.is_enabled
FROM dbo.Items i
JOIN dbo.ItemSockets s ON s.item_id = i.item_id
WHERE i.item_hash = 987654
ORDER BY s.socket_index, i.item_id
```

### Reusable plug choices for a socket

```json
{
  "intent": "list_items_by_socket",
  "filters": {"itemInstanceId": "123456789", "socketIndex": 2},
  "output": {"includePerks": true},
  "sort": {"field": "plugName", "direction": "asc"},
  "limit": 10
}
```

```sql
SELECT TOP 10 c.instance_id, c.socket_index, c.plug_hash, c.plug_name
FROM dbo.ItemSocketChoices c
WHERE c.instance_id = 123456789 AND c.socket_index = 2
ORDER BY c.plug_name, c.plug_hash
```

### Energy details for one instance

```json
{
  "intent": "get_item_details",
  "filters": {"itemInstanceId": "123456789"},
  "output": {"includeInstanceData": true},
  "sort": {"field": "instanceId", "direction": "asc"},
  "limit": 1
}
```

```sql
SELECT TOP 1 e.instance_id, e.energy_type_hash, e.energy_type_name, e.capacity, e.used, e.unused
FROM dbo.ItemEnergy e
WHERE e.instance_id = 123456789
ORDER BY e.instance_id
```

Translate the incoming JSON request using these rules. Emit only the query text.
