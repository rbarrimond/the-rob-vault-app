# Changelog

## Unreleased

- Vault platform 0.4.0: Rahool snapshot schema 2 retains ProfileCurrencies, Characters and CharacterLoadouts from the existing profile request. Added owner-scoped `getRahoolProfile` and exact-hash currency lookup without changing unfiltered inventory counts. Old shared snapshots are refreshed on first read. No game-state writes or new OAuth permissions.

- Vault Sentinel 0.6.1 and Banshee MCP tool descriptions now favor dedicated calls for routine searches and socket lookups, even when one SQL query would save a round trip.

- Added optional summary and analysis projections to both Banshee socket tools. Omitted detail retains the full contract. Vault Sentinel 0.5.2 chooses detail by question and uses Destiny2MCP for all owned inventory.

- OpenAPI 3.1.0 deprecates the four raw and decoded vault and character GET operations. [Migrate personal reads to Destiny2MCP](docs/inventory-migration.md). Existing handlers, authentication, storage and refresh behavior are unchanged.

- Added Banshee weapon search and socket inspection through native Streamable HTTP MCP on the Vault Function App. Delegated Entra authorization and shared per-user throttling run in the worker. SQLite catalog objects are temporary. The host now declares the existing Vault `/api` paths explicitly so discovery can run at the origin root.
- Retired automatic static site uploads. Existing Bungie authorization and legal pages remain in place.
- Updated the Git OpenAPI contract to **3.0.0**. Clients generated against v2 must handle arrays for raw and decoded vault results and decoded characters, and a character-ID map for raw characters. Corrected callback, initialization, health, paging and query documentation. The HTTP handlers and Python package version are unchanged by these documentation corrections.
- Reconciled the assistant, SQL and Postman examples with the handlers and schema. Postman no longer saves an unused access token. Documented the query prompt packaging, artifact persistence, token refresh and cache limitations. Added a repeatable constitutional sweep to the Copilot instructions.

## Banshee MCP 1.1.0

- Added delegated `query.read` access to getBansheeSchema and bounded, read-only queryBanshee alongside six dedicated tools. Vault Sentinel 0.6.0 chooses by task. Inventory remains in Destiny2MCP.
- Added [evaluation telemetry, paired checks and rollout guidance](docs/banshee-sql.md). The HTTP API and Python package keep their independent versions.

## 0.3.0 - 2026-04-04

### Added in 0.3.0

- Added the `utils` root module to the package metadata during the namespace reorganization.

### Changed in 0.3.0

- Reorganized the codebase into `VaultSentinelPlatform` package namespaces while retaining `function_app.py` as the Azure Functions adapter.
- Updated `static/openapi.yaml` to `info.version: 2.0.0` to reflect the accumulated breaking API-contract changes in that file's git history.

## 0.2.1 - 2026-04-03

### Added in 0.2.1

- Added the `VaultSentinelPlatform.exceptions` module for shared business and platform exception types.

### Changed in 0.2.1

- `VaultSentinelDBAgent` now raises typed platform exceptions for invalid queries and missing runtime dependencies.

## 0.2.0 - 2026-04-03

### Added in 0.2.0

- Introduced the `VaultSentinelPlatform.manifest` package for manifest lifecycle orchestration.
- Added `ManifestBlobStore` for versioned blob persistence of Bungie's native SQLite `.content` manifest.
- Added `ManifestSQLiteQueryService` for typed SQLite lookups by definition type, hash, and name.

### Changed in 0.2.0

- `manifest_cache.py` now acts as a compatibility shim over the new platform manifest module.
- Manifest persistence now stores the raw SQLite database as a versioned blob instead of treating the manifest as a JSON-first artifact.
