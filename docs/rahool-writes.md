# Rahool move and equip

`moveAndEquipRahoolItem` transfers a carried, instanced item to the vault, moves it to another character, and equips it. The source item and destination character must be present in a prepared Rahool inventory snapshot. Equip restrictions still apply. Use one operation UUID for a request and its retries. Each response reports accepted steps and the last confirmed location. An uncertain step blocks another move for that item until an operator resolves the stored receipt by comparing it with fresh Bungie inventory.

## Covered actions

- Move an item to or from the vault, pull from the Postmaster, and equip one or more items. Stackable items use instance ID `0` and an explicit hash. Bungie can merge or split stacks, so Rahool records pending inventory reconciliation without guessing stack rows.
- Lock an item, change free sockets, and equip and configure a subclass. Socket indexes and named plug options come from the prepared inventory. Supply a plug hash when the name is ambiguous. Socket-derived stats are pending until observed.
- Equip, snapshot, rename, and clear saved loadouts. Use `getRahoolLoadouts` to read the cached slots. Refresh once if the prepared profile predates loadout support. A bulk equip exposes per-item outcomes and an omitted item remains unconfirmed. A native saved loadout equip or snapshot can have effects Bungie does not enumerate. Rahool records those views as awaiting reconciliation.

Each action uses cached planning data plus Bungie's POST results. Use an operation UUID for retries. Cut over the clients to the independently deployed Rahool writer after linking and verification. Destiny2MCP's named mutation tools and raw POST access are removed in its cutover build. Its build discovery and account reads still call their own upstream services.

## Activation

- Register a dedicated confidential Bungie OAuth app with inventory read and move/equip permissions. Configure a dedicated redirect URI that the operator can copy after authorization. Use an inert callback, separate from the legacy Vault OAuth route.
- Set `RAHOOL_WRITE_API_KEY`, `RAHOOL_WRITE_CLIENT_ID`, `RAHOOL_WRITE_CLIENT_SECRET`, `RAHOOL_WRITE_REDIRECT_URI`, and `RAHOOL_WRITE_STORAGE_CONNECTION_STRING`. Keep the writer session storage private to Rahool. From a trusted operator terminal with those settings and `RAHOOL_MEMBERSHIP_ID`, run `python -m admin.link_rahool_writer`. It checks OAuth state and verifies the configured Destiny membership before persisting the credentials.
- Expose the delegated Entra scope `inventory.write` on the Banshee app and grant it to the approved connector. Calls also require `inventory.read` and `manifest.read` or `query.read`. Rahool checks the configured Entra owner and connector on every request. Set `RAHOOL_WRITES_ENABLED=1` only after the writer session and connector are ready.
- The existing Azure Storage account holds the `RahoolOperations` table and the per-membership Blob lease used to coordinate writes. The writer's OAuth session lives in a separate `RahoolWriteSessions` table in the configured writer storage account.

## Read timing

Successful steps are recorded before the response. Other workers apply those effects to their inventory view immediately. An ordinary read reuses the prepared snapshot during the first 30 seconds after an accepted step. The refresh flag can request an earlier look, and scheduled polling remains independent. `nextCheckAt` is a client pacing suggestion. Use summary for routine reads, analysis when planning gear or builds, and full only to troubleshoot raw state. Deeper visibility can use the same cached view. In analysis and full, `itemDetailsStatus` and `itemDetailsCheckedAt` track supplemental reads separately. Use explicit refresh when a caller actually needs newer Bungie data.

Bungie documents invalidation on the next fetch after a successful write and describes transfers that can take roughly 60 seconds to appear due to cache and affinity behavior. Rahool keeps applying the confirmed effect until a profile minted after the write agrees. If a profile minted at least 120 seconds after acceptance still differs, that newer observation supersedes the local effect. This is a Rahool policy, not a Bungie latency guarantee. [Bungie cache FAQ](https://github.com/Bungie-net/api/wiki/FAQ%3A-Cache-times%2C-in-game-interactions%2C-and-busting-the-cache) · [Transfer FAQ](https://github.com/Bungie-net/api/wiki/FAQ%3A-Item-Transfer%2C-what-can-and-can%27t-happen)

## Socket acknowledgments and confirmation

The journal is created before the first outbound write. A socket dispatch event
marks the start of the HTTP attempt. It does not establish that Bungie received
the request. HTTP 2xx together with Bungie's integer success code acknowledges
the write. Rahool can then send the next planned step in order and overlay the
accepted change while the prepared profile catches up. A stale profile does
not change an acknowledgment into an uncertain outcome.

Transport failures, unreadable responses, and ambiguous upstream responses
can leave a step `unknown`. The same operation UUID returns the receipt and
does not send any steps again. A newer raw profile showing the exact expected
plug in the item's socket records the step as `observed`. The result is
`partial` if there were rejected or unsent steps, and
`unattemptedStepCount` describes the unsent tail when known. Check the
authoritative equipment, socket and energy state before making further
changes or saving a loadout.

Foreground reads, write preflight, same-UUID checks and the existing active
profile poll can reconcile socket receipts. The timer reuses the profile
already fetched on its regular cadence. Rahool retains the newest published
profile when Bungie returns an older mint timestamp. Supplemental item details
use a separate cache and do not replace the prepared profile's socket state.

The writer uses an eight-second Requests connect/read inactivity setting,
not an end-to-end call deadline. Socket writes are paced at 0.5 seconds per
endpoint and never retried by the HTTP client. The 60-second Azure Blob lease
coordinates writers and is renewed before each step. A receipt left
`inFlight` by an interruption remains guarded. A returned Retry-After or
Bungie throttle value is diagnostic. An ambiguous POST is not automatically
resent.

Application Insights receives `RahoolSocket` events for dispatch, response,
receipt publish failure, guard conflicts and reconciliation. The socket
receipt also keeps bounded per-step response diagnostics. These distinguish
failure before headers, an interrupted response body, invalid response data
and a parsed Bungie status without recording response bodies, headers with
credentials, or exception text. `RahoolSnapshot` records shared cache
decisions, and `BansheeCall` records connector call counts and timings.
