# Banshee weapon and armor catalog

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
- `banshee_socket` keys each position by unsigned `item_hash`, block and zero-based slot. `banshee_socket_category` maps entry slots to UI groupings. Initial and intrinsic sockets have independent index spaces.
- `banshee_source` preserves initial, intrinsic, inline, random and reusable evidence. `banshee_pool` stores shared set contents once. A null can_roll means the source supplied no flag.
- `banshee_option` joins plugs and checks the type whitelist using both category hash and identifier. Keep placeholders and redacted rows visible for diagnostics.
- `banshee_roll` indexes distinct non-dummy, whitelisted random candidates explicitly marked currentlyCanRoll. This checks a possible combination across distinct slots. It cannot establish acquisition, ownership, crafting requirements, enhanced variants or every runtime restriction.
- `banshee_item_perk` links weapon, armor or plug items to ordered sandbox effects, including visibility and unresolved IDs. A named perk search uses the plug display name. Plug IDs and sandbox effect IDs belong to separate namespaces.

- `banshee_armor` contains itemType 2. `banshee_equipment` unifies the two catalogs. Use `item_hash` in the shared socket, category, source and option relations. Weapon searches and `banshee_roll` still use `weapon_hash`.
- `banshee_membership` and `banshee_bonus` link equipment sets to their piece thresholds and sandbox effects. A missing perk description does not erase the threshold.

## Rahool cached account reads

Owner-authorized clients with `inventory.read` can use `searchRahoolInventory`, `searchRahoolVendors` and `getRahoolProfile`. Rahool is distinct from the static Banshee catalog and uses the existing linked Bungie session. Profile and inventory share one prepared snapshot and the same refresh cadence. Profile components include ProfileCurrencies (103), Characters (200) and CharacterLoadouts (206), alongside the existing inventory/item components. Profile snapshot schema 4 rebuilds older snapshots to include the per-instance gear tier.

- `getRahoolProfile` accepts optional `characterId`, `currencyHash`, `includeLoadouts` (default false), `snapshot` and `refresh`. It returns the snapshot, ageSeconds, manifestVersion, character summaries, resolved profile currency rows and, on request, saved slots keyed by character ID. The original Bungie slot items and plug hash arrays are preserved; do not interpret saved plug arrays as indexed live sockets. Missing or disabled components return null, and an absent requested currency is not evidence of a zero balance. Explicit zero quantities are preserved.
- Inventory rows expose Bungie’s numeric `gearTier` when available, including in summary reads. A null value means the instance has no reported gear tier. The existing `tier` field is the manifest rarity.
- `searchRahoolInventory` accepts cumulative `detail` levels. `summary` (the default) shows gear tier, location, lock and equip state, weapon damage type, and the armor energy budget. `analysis` adds live stats, installed and selectable plugs, the armor archetype and tuning when identifiable, expanded energy and action flags, and applicable perk and objective data. `full` also returns the raw observed item, instance, socket, stat and supplemental data. The raw snapshot can predate a confirmed write shown in the main row.
- Clients should default to summary, use analysis for gear and build decisions, and reserve full for focused troubleshooting. The [Vault Sentinel instructions](vault-sentinel-instructions.md#rahool-inventory-visibility) cover filter choice, paging and freshness.
- Legacy `details: true` retains the cached stats and socket fields without fetching extra item components. An explicit `detail` takes precedence. Analysis, full and legacy detail reads are capped at five items per page.
- Analysis and full can lazily load omitted item components from Bungie. They share per-item cache entries across workers and defer extra reads for 30 seconds after an accepted write unless `refresh: true` is supplied. Item detail status and check time describe this part of the result independently of profile freshness. Bungie can omit components that do not apply to the item.
- `searchRahoolInventory` supports `location: "currency"` and an unscoped exact `itemHash` lookup includes profile currency rows. Unfiltered inventory totals and vault counts exclude profile currencies as before. `currencyCoverage` tells whether the component was returned.
- Currency, character or loadout changes participate in the common snapshot hash. Pass the snapshot token to related reads and restart if requested. Profile currencies are not all possible vendor materials; inventory stacks may also need checking. Affordability is not purchase eligibility.
- No additional Bungie request is required for profile reads within the inventory freshness window. Vendor snapshots retain their existing separate character scope and expiry.

## Connect to Banshee

The Vault Function App hosts a native, stateless Streamable HTTP server at `https://<function-host>/api/banshee/mcp`. The official Python MCP SDK handles the protocol. The worker calls `CatalogQuery.parse` and the in-process manifest cache directly. There is no APIM hop or separate catalog API. The worker can contact Entra for signing keys, Azure Storage for throttling and Blob data, and Bungie for manifest refresh. Only queryBanshee accepts SQL. See [the hybrid interface and telemetry](banshee-sql.md). Catalog tools do not require a Bungie user session; Rahool reads do.

Use the [Terraform configuration](https://github.com/rbarrimond/azure-infra/blob/main/banshee.tf) and [Entra module](https://github.com/rbarrimond/azure-infra/blob/main/modules/banshee/main.tf). Set `banshee_access` to the approved user object IDs and OAuth client application IDs. A null value disables provisioning. Read `terraform output -json banshee` in the configured environment for `url`, `metadata`, `audience`, `authority` and `scope`.

| Setting | Meaning |
| --- | --- |
| `WEBSITE_HOSTNAME` | Platform-supplied default `*.azurewebsites.net` hostname. Use this host even when Vault has a custom domain. |
| `BANSHEE_TENANT_ID` and `BANSHEE_AUDIENCE` | Tenant UUID and resource application's client ID, respectively. |
| `BANSHEE_SCOPE` | Full delegated scope `api://<tenant>/banshee-<suffix>/manifest.read`. Use the same URI prefix with `weapons.read` for limited clients. |
| `BANSHEE_USERS` and `BANSHEE_CLIENTS` | Comma-separated UUIDs for allowed user objects and client applications. |
| `BANSHEE_LIMIT_TABLE` and `AZURE_STORAGE_CONNECTION_STRING` | Existing storage account and its `BansheeLimits` table. The worker also uses `BUNGIE_API_KEY` to retrieve manifest metadata. |

Register the connector's redirect URI on the OAuth client and grant the delegated permission. Configure OAuth with the output URL and scope. Entra must recognize **both** the full HTTPS resource URL (including `/api/banshee/mcp`) sent by ChatGPT and the `api://` identifier used for the permission. Omitting the HTTPS identifier can cause `invalid_target`. Keep the Azure Function key, storage connection string and Bungie credentials out of the connector.

The Functions host has an empty HTTP route prefix to serve discovery at the origin root. Every legacy route explicitly includes its original `api/` prefix. Only the worker authenticates the MCP route. The host's anonymous trigger setting lets a client receive the bearer challenge before login. Credentials are checked on every request, including initialization and tool listing. The worker strips authorization headers before calling the SDK.

- Public discovery is available at `/.well-known/oauth-protected-resource/api/banshee/mcp` and the root fallback `/.well-known/oauth-protected-resource`.
- Missing or invalid access settings, including a missing table name, disable both metadata and MCP routes with 404. On the MCP route an unexpected Host returns 421 and a disallowed Origin returns 403. A missing storage connection can still allow discovery but prevents rate control.
- A missing or invalid token returns 401. The challenge points to the path-specific discovery document. The worker checks RS256 against the configured tenant's Entra signing keys, issuer, audience, v2 token lifetime and tenant. It requires a delegated scope (`manifest.read`, `weapons.read` or `query.read`), a permitted client (`azp`) and user (`oid`). Insufficient access returns 403.
- Use POST with JSON and accept both JSON and event streams. Responses use JSON. There is no persistent SSE session. Authenticated GET and DELETE return 405. POST bodies over 64 KiB return 413. Browser origins must match the server origin. Native clients may omit Origin.
- Each authorized user has 60 tool requests per UTC minute across workers. MCP setup and discovery (`initialize`, `notifications/initialized`, `tools/list`, `ping`) share a separate allowance of 180 POSTs per minute. Other requests use the tool budget. An Azure Table stores the minute and count per user and budget. Conditional updates protect concurrent requests. A full window or repeated contention returns 429 with Retry-After. An unavailable counter store or signing-key connection failure returns 503. No client IP headers are trusted.

## Permission levels

Request only `weapons.read` for weapon search, socket inspection and stat calculations. The server hides armor tools and the combined upgrade tool and rejects direct calls to them for these tokens. Request `manifest.read` for all six tools. Request `query.read` for all six plus getBansheeSchema and queryBanshee. The most capable scope wins. Discovery lists all three scopes, while the default challenge requests the full catalog.

## Socket response detail

Both socket tools accept an optional `detail` argument. The catalog has no owned-inventory cache or profile dependency. Search first if you need a definition hash. If a search answers the question, stop there.

| Detail | When to request it | Returned information |
| --- | --- | --- |
| `summary` | Identify a slot or possible plug | Definition and one row per block, slot and plug with distinct sources |
| `analysis` | Interpret behavior, effects or set thresholds | Summary plus item effects, armor set bonuses where applicable and page-local plug evidence keyed by stringified plug hash |
| `full` | Inspect eligibility, energy costs, individual source records or stat contributions | Original per-source socket payload including categories, rules and modifiers |

Omitting detail preserves full output for existing callers. Vault Sentinel requests the smallest sufficient detail explicitly. Compact queries group before pagination and skip stat calculations. Sources list the matching evidence after filters. Empty sockets have no sources. A source does not establish compatibility or ownership. In analysis, repeated effect descriptions identical to the plug description become null. Use the plug description in that case. An unresolved effect remains marked unresolved.

For example, to identify New Malpais options use `{"weaponHash":1736135946,"detail":"summary"}`. To explain a known perk go directly to `{"weaponHash":1736135946,"plug":"Suspending Blast","detail":"analysis"}`. For the exact stat contributions of Tactical Mag use `{"weaponHash":1736135946,"plug":"Tactical Mag","detail":"full"}`. Do not automatically issue all three calls.

Detail controls fields. Filters control scope. Limit and offset control page size and position. Start at offset zero when changing detail or filters. Keep manifestVersion stable across pages. A full page is not a complete catalog export. The original per-source field descriptions below apply to full mode.

## Tool contract

| Tool | Inputs |
| --- | --- |
| `searchBansheeWeapons` | Optional `name` substring, exact `type`, `damage`, `perk` and `perk2`. A second perk requires the first and must occupy a different socket. |
| `calculateBansheeWeaponStats` | Required `weaponHash`. Default `theoretical` mode takes up to 64 distinct entry `selections`. Use `equipped` mode with a single `instance` instead. |
| `getBansheeSockets` | Required integer `weaponHash` (1–4294967295). Optional zero-based `slot` (0–65535), exact `plug` and `source` (initial, intrinsic, inline, random or reusable). |
| `searchBansheeArmor` | Optional `name` substring and exact `className`, `slotName` (e.g. Gauntlets), `tier`, `setName`, `archetype` (rollable random option). |
| `getBansheeArmorSockets` | Pass `armor_hash` as integer `armorHash`. Same optional filters as weapon sockets. Both socket tools also accept an exact plug category identifier via `category`. |
| `getBansheeUpgradeCosts` | Requires `manifest.read` or `query.read`. Pass a weapon or armor definition as `itemHash`. Filter by `operation` (insertion or crafting), `slot` and `plugHash`. Optional `inventory` accepts up to 128 distinct material totals. |

### Material requirements

For The Supremacy, try `{"itemHash":2884596447,"operation":"crafting","plugHash":550838496}`.
For Celestial Nighthawk, try `{"itemHash":1321354573,"slot":5,"plugHash":334475187,"inventory":[{"itemHash":3159615086,"quantity":5000},{"itemHash":4257549985,"quantity":2}]}`.
The sample balances are illustrative. For a requirement of three Ascendant Shards, the second query reports one missing.

Each row describes one requirement set. Crafting follows the recipe's output hash and reusable socket set. Its slot is relative to the recipe. Insertion follows an equipment entry socket and its plug. Shared pools can include incompatible plugs. Check the instance, unlock conditions and rules before recommending an upgrade. Never sum all alternatives or infer a complete tier progression. Armor energy capacity and energy costs are separate from material costs.

`materials` preserves Bungie's counts and consumption flags. `fixedRequirements` groups positive constant quantities by hash, excluding omitted and virtual entries. Variable amounts, missing definitions and empty requirements prevent a positive affordability conclusion. A known deficit returns false even if another balance is missing. Otherwise missing balances produce null. Empty pages do not establish a free upgrade. Follow `nextOffset` until null.


For example, search for `{"setName":"Thriving Survivor","slotName":"Gauntlets"}` and inspect one result with `plug` set to `Firepower`. Check the energy cost, insertion and enablement rules, source and category check. A category match alone cannot establish in-game eligibility. Look at initial plugs as well as intrinsic sockets for exotic effects.

Armor detail includes `armor`, `armorEffects`, definition-level `investmentStats` and `setBonuses`. Filter by `armor_archetypes` for primary and secondary stat descriptions, `armor_stats` for per-plug stat values, or `core.gear_systems.armor_tiering.plugs.tuning.mods` for tuning options. Conditional stats, random alternatives and duplicates across sources must not be summed into an owned roll. These definitions do not establish roll probabilities or feasible cross-socket combinations.

Use the search result’s `weapon_hash` as the socket tool’s `weaponHash`. Text filters take 1–128 characters. Search and socket tools return `manifestVersion`, `rows` and `nextOffset`. Use `limit` (1–200, default 50) and `offset` (0–1000000, default 0). A null next offset ends the result. Restart pagination if the version changes. Weapon socket responses include `weapon` and `weaponEffects`. Without a source or plug filter an empty socket has null option fields. Text filters follow SQLite's ASCII case folding. Invalid filters, missing definitions and catalog failures surface as tool errors.

## Theoretical weapon stats and selected rolls

Use `getBansheeSockets` to read `baseStats`, the raw weapon `investmentStats`, and each plug’s `investmentStats`. Use the zero-based entry slot and unsigned plug hash together. Check that manifest versions match between calls. For example, pass the following to `calculateBansheeWeaponStats` for Waking Vigil with TrueSight HCS and Armor-Piercing Rounds.

```json
{
  "weaponHash": 334171687,
  "selections": [
    {"slot": 1, "plugHash": 1926090092},
    {"slot": 2, "plugHash": 1968497646}
  ]
}
```

In the tested manifest, Range rises from 37 to 45. RPM stays at 140 despite a raw value of 60. Omit selections for the unmodified definition. To compare two rolls, send each complete set of chosen plugs separately. Unselected slots add nothing, including initial plugs. Include the specific masterwork tier if applicable.

- Each selected plug must be non-dummy and whitelisted for its slot with initial, inline, reusable or explicitly rollable random evidence. Repeated sources never multiply the modifier. This does not prove ownership, current availability, cross-slot crafting legality or activation in combat.
- The response includes `manifestVersion`, `weapon`, `selections` and `stats`. Match by `stat_hash` even where the name is blank. The calculator sums unconditional modifiers before scaling. Conditional or unknown activation stays in the investment rows and contributes to `excluded_count` only.
- `banshee_investment` stores ordered investments, `banshee_display` the published baseline and `banshee_curve` the stat group breakpoints. SQL uses piecewise linear interpolation rounded to the nearest even integer on ties. Inputs outside the curve clamp to its endpoints. With a missing raw base or curve, the tool preserves an unchanged published display value but leaves a modified display unknown. For swords without a published Guard Endurance base, an unconditional guard investment supplies the starting value. The calculator applies other active modifiers and the manifest curve while leaving the absent base fields null. Check `scaling` before comparing values.

## Equipped weapon reconciliation

Use `mode: "equipped"` for the plugs installed on one item. Keep the default theoretical mode for possible rolls. Both scopes can run either mode.

1. Read the exact owned copy with Rahool `searchRahoolInventory` and `detail: "analysis"`. Use its string `instanceId` as `instance.itemInstanceId`, and its `itemHash` as both `weaponHash` and `instance.itemHash`. If Rahool lacks the needed data, match Destiny2MCP inventory and details by the same instance ID. Banshee validates the supplied data and discards the ID after parsing. The client is responsible for checking its source. Banshee has no account access.
2. Supply `instance.itemInstanceId`, `instance.stats` (English display name to integer) and the complete `instance.sockets` array from that same item. Each entry needs `socketIndex`, `plugHash` and `enabled`. Include disabled slots, which contribute nothing. Omit `selections`. See the [offline fixture](../tests/test_equipped_rolls.py) for the request shape.
3. Optionally supply `instance.weaponLevel` from the same item's Weapon Level objective (hash `3077315735`, field `progress` in plug objectives). Omit it when unavailable. Power, Enhancement tier and objective completion counts measure different things.

### What the manifest establishes

Equipped mode accepts a dummy plug such as Default Ornament only in a Weapon Cosmetics socket that whitelists its category and lists that plug as initial, inline or reusable. It must have no investments or perk effects. The selection appears as `statless_cosmetic` and contributes no stats. Theoretical mode still rejects dummy plugs.

The instance can have a slot-zero intrinsic absent from that weapon's published options. The calculator checks the slot whitelist, intrinsic name and category, identical nonempty perk sets, a shared plug set including recipe sets, and an enabled, eligible Enhancement plug. The unlisted frame must have a unique unconditional +10 investment whose calculated display agrees with the snapshot. Other unlisted plugs fail except blank, statless masterwork and frame identifier markers. A family match never adds an option to theoretical searches.

For example, Aisha's Care (`3969379530`) lists Heavy Burst `1634975868`. Heavy Burst `3456918063` shares set `884685727` and the same perks. The latter supplies +10 Stability and conditional +2 investments. The calculator uses the installed intrinsic once and excludes the Enhancement socket's own conditional investments.

### What the snapshot can tell us

SQLite computes two configurations before comparing them with observations. Both include unconditional investments. One also includes the intrinsic's conditional +2 rows for stats on this weapon. `intrinsicComparisons` shows both display values and the observation side by side.

| Aisha's Care | Without secondary bonus | With secondary bonus | Observed |
| --- | ---: | ---: | ---: |
| Stability | 70 | 70 | 70 |
| Range | 91 | 93 | 93 |
| Handling | 48 | 50 | 50 |
| Reload Speed | 50 | 52 | 52 |

Every distinguishable display must agree with one configuration for `intrinsicBonus` to be `inferred_active` or `inferred_inactive`. Mixed evidence, missing distinguishing observations or a completely hidden change at the cap leave the bonus `unresolved` and excluded. Check `displayDeltas` (calculated minus observed), `uncompared` and per-investment `activation`. A zero delta can reflect the observations used to select the configuration. Runtime trait effects remain excluded. A mismatch on the primary investment rejects an unlisted intrinsic even when the secondary stats line up.

### Experimental level hypothesis

For Enhancement 3 only, `levelHypothesis` predicts the secondary bonus from weapon level 20 or higher or an English name ending in ` (Adept)`. The prediction uses no observed stats. It never determines the returned totals. Missing levels and other tiers yield a null hypothesis. Treat the threshold and Adept exception as provisional, especially for other naming conventions, crafted weapons and future manifests.

In a read-only sample, the first 16 instances suggested the rule. Of 13 more instances, 12 reconciled with the prediction. The remaining Adept hand cannon matched the three secondary predictions but showed 100 Reload Speed against 52 calculated. A conditional Elemental Capacitor investment could account for the difference. Its activation was unverified. Across the 28 accepted instances, all 327 comparable values matched and three observations lacked a comparable display.

For stronger evidence, compare the same regular weapon at levels 19 and 20 with unchanged sockets and subclass. Record the manifest version, both candidate displays and any conflicting effects. Test Adept weapons separately. Preserve contradictions as regression cases before expanding the rule.

## Validation and rollback

Run `python -m pytest tests` and `python -m admin.check_banshee "$manifest"`. The SDK client test exercises initialization, tool listing and the six dedicated tools against SQLite in process using local signing keys. The manifest check independently expands the input JSON and checks every source row, position and perk reference.

After deployment check OAuth and reconnect in the actual client. Verify the existing health check, Bungie callback, key-protected Vault APIs and timer separately. Check cold initialization time and peak memory during a manifest refresh. To roll back, disable the connector and restore the previous Function App package including its matching host.json. Restore the matching worker scope and client grant as described in the infrastructure migration guide.
