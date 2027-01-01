# The R.oB. Vault App

Prefer the owner-scoped Rahool mirror for supported inventory, character, saved loadout and currency reads. Use Destiny2MCP for account changes, unsupported reads and exceptional verification. The Python Function App continues to host Banshee and the compatibility API. [Migration guide and comparison checks](docs/inventory-migration.md).

| Question | Interface | Access |
| --- | --- | --- |
| Which items are in the vault or on a character? What is the balance or saved loadout? | Rahool `searchRahoolInventory` / `getRahoolProfile` | Linked Bungie session and owner-scoped Entra `inventory.read` |
| Does an existing client require raw or decoded HTTP snapshots? | [Vault Sentinel HTTP API](static/openapi.yaml) under `/api` | A stored Bungie session for personal inventory and a Function key for protected routes |
| Which weapons roll a perk pair, and which armor supports a mod or set bonus? | [Banshee](docs/banshee.md) at `/api/banshee/mcp` | Native Streamable HTTP MCP with delegated Microsoft Entra OAuth and `manifest.read` |

[Banshee 1.1.0](docs/banshee-sql.md) adds schema discovery and bounded read-only SQL for delegated `query.read` clients. See the [evaluation reports](docs/banshee-evaluation.kql). Banshee offers [summary, analysis and full socket responses](docs/banshee.md#socket-response-detail). Banshee uses the English Bungie manifest directly. It needs neither APIM nor a player's Bungie session. A possible roll says nothing about what a player owns. See the [assistant instructions](docs/vault-sentinel-instructions.md) for choosing tools, interpreting snapshots and evaluating gear.

## Run locally

Use Python 3.11 or newer (GitHub Actions uses 3.13), Azure Functions Core Tools v4 and an ODBC driver manager for `pyodbc` (unixODBC on macOS). Live SQL connections require a SQL Server ODBC driver, by default Driver 18.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest tests --cov=VaultSentinelPlatform
cp -n local.settings.example.json local.settings.json
```

For a local host without SQL or Azure OpenAI, remove the example `AZURE_SQL_*` and `AZURE_OPENAI_*` placeholders from the local copy. Use development storage for `AzureWebJobsStorage` and `AZURE_STORAGE_CONNECTION_STRING`. For Azurite, start it separately and set both to `UseDevelopmentStorage=true`. Set `VAULT_REFRESH_INTERVAL_MINUTES` to `-1` to disable the refresh timer during local work. Keep credentials in ignored local settings. The SQL connectivity script under `tests/` reads local settings during test collection, so keep production credentials out of the test environment.

- For legacy snapshots and scheduled refresh, set `BUNGIE_API_KEY`, `BUNGIE_CLIENT_ID`, `BUNGIE_CLIENT_SECRET` and the registered `BUNGIE_REDIRECT_URI`. The HTML authorization flow exchanges a code at `GET /api/auth` and calls `POST /api/assistant/init`.
- For SQL persistence and the legacy query agent, see [configuration and limitations](docs/db-agent-instructions.md). These are separate from Banshee's SQLite queries.
- For Banshee, use the [in-process SDK tests and Entra settings](docs/banshee.md). A localhost request cannot satisfy the deployed host check.

```sh
func start
# In a second terminal
curl http://localhost:7071/api/health
```

Health reports process diagnostics and configuration flags. It does not exercise Bungie, storage, SQL, Entra or the MCP tools.

## Runtime and storage

[function_app.py](function_app.py) declares every route and the refresh timer. [host.json](host.json) leaves the host prefix empty so OAuth discovery can run at the origin root. The HTTP handlers include `api/` in their routes. Health, the Bungie callback and assistant initialization allow anonymous calls. Other Vault routes require a Function key in Azure. Banshee verifies bearer tokens in the worker.

| Component | Data and lifecycle |
| --- | --- |
| [Bungie session manager](VaultSentinelPlatform/bungie/session_manager.py) | Caches session state in the worker and stores tokens in the `VaultSessions` Azure Table. Treat session responses and callback HTML as sensitive. |
| [Vault assistant](VaultSentinelPlatform/vault/assistant.py) | Reads and writes raw and decoded inventory snapshots, DIM backups and saved objects in Blob storage. Full or forced decodes can also synchronize the [Azure SQL schema](admin/schema.sql). |
| [Manifest cache](VaultSentinelPlatform/manifest/cache.py) | Loads native SQLite from `vault-data/manifest/{version}/world.content` into worker memory. Falls back to Bungie on a cache miss or unavailable Blob read. Banshee builds connection-local TEMP objects. |
| [Banshee authorization](VaultSentinelPlatform/api/banshee_auth.py) | Uses the configured Azure Table to count authorized requests across workers. |

The timer defaults to every 30 minutes. It requests raw data before forcing a decode with perks for each of vault and characters. Invalid or nonpositive intervals disable registration. Values of 60 minutes or more use whole hours rounded down. See [compute_refresh_schedule](VaultSentinelPlatform/api/http_utils.py).

## Deployment and diagnostics

[GitHub Actions](.github/workflows/deploy-function-app.yml) runs on pushes to `master` and manual dispatch. The test job installs `.[dev]`. Deployment installs production dependencies from `requirements.txt` and packages `function_app.py`, `host.json`, `requirements.txt`, `VaultSentinelPlatform/`, `static/` and `.python_packages/`. It prefers Azure OIDC with a publish profile fallback. [azure-infra](https://github.com/rbarrimond/azure-infra) owns the Function App and Entra resources.

The separate static publishing workflow is retired. Preserve the hosted Bungie authorization and legal pages. The [OpenAPI file in Git](static/openapi.yaml) describes the active Vault HTTP operations. Hosted copies can be stale. The deprecated `GET /api/static/{filename}` returns 410.

Python logging defaults to `INFO` via `LOG_LEVEL`. Host filters also apply. Application Insights sampling targets five telemetry items per second. For local tracing adjust both logger and host levels, then restore the defaults. Keep tokens, Function keys and connection strings out of logs.

## Maintenance

Follow the [Copilot constitution](.github/copilot-instructions.md) for a constitutional sweep and record contract changes in the [changelog](CHANGELOG.md).

This project is for personal and educational use. It is unaffiliated with Bungie.
