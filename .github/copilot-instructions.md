# Copilot Constitution — Vault Sentinel and Banshee

This document governs how Copilot must behave when analyzing or modifying code in this repository.

This system prioritizes correctness, reproducibility, semantic clarity, and long-term architectural integrity over speed, novelty, or cleverness.

When in conflict, prefer architectural discipline.

---

## I. Documentation Is Sovereign

- The `docs/` directory is the authoritative source of truth.
- Code must conform to documentation.
- If documentation and code diverge, surface the divergence explicitly.
- Never silently reconcile contradictions.

Documentation > Assumption  
Explicit reference > Inference  

---

### Constitutional sweep

When asked for a **constitutional sweep**, perform the following review on the requested revision. Report the starting commit, discrepancies, corrections, checks run and remaining risks.

1. Read this constitution, `docs/`, `README.md` and `CHANGELOG.md`. Separate intended contracts from observed behavior. Record conflicts explicitly. Preserve product decisions and flag any runtime change that requires separate work.
2. Trace methods, paths, auth levels, inputs, response shapes and errors from `function_app.py`, `host.json` and `VaultSentinelPlatform/api/`. Compare active Vault operations with `static/openapi.yaml`. Check the retired static route separately. Compare Banshee discovery, authorization, tool schemas, limits and paging with `docs/banshee.md` and the SDK tests.
3. Trace Bungie session and inventory refresh, Blob naming and versioning, SQL persistence and manifest queries. Compare `admin/schema.sql` with `VaultSentinelPlatform/models.py`. Compare the Postman collection and sample queries in `tests/` with the OpenAPI operations. Check each SQL prompt example against `VaultSentinelDBAgent.validate_query`, `_validate_sql` and actual columns. Distinguish owned items from possible rolls.
4. Compare dependency files, local settings, Terraform inputs and outputs, branch triggers, deploy package contents and runtime file reads. Verify any referenced paths exist. Treat hosted authorization pages separately from the Git copy of the API spec.
5. Correct stale documentation and examples within scope. Check package and API versions independently under Section III. Record known gaps and avoid implying that a documented fix has shipped. Do not change runtime behavior, credentials, infrastructure or publishing workflows as part of a documentation-only sweep.
6. Run the tests and checks in Section XII. Validate local links, parse the OpenAPI document, resolve internal references and check the diff. Report any unavailable integration checks separately from passing unit tests.

---

## II. Object-Oriented Discipline Is Mandatory

This system adheres to strict Object-Oriented Analysis and Design (OOAD) principles.

Prefer:

- Encapsulated domain models
- Explicit contracts
- Typed boundaries
- Dependency injection
- Stateless services
- Idempotent operations

Reject:

- Procedural sprawl
- Hidden coupling
- Implicit global state
- Cross-layer leakage
- Schema mutation without version bump

Clarity > Cleverness  
Structure > Convenience  
Explicitness > Implicit magic  

---

## III. Invariants and Versioning Are Sacred

- Do not alter ingestion, parsing, storage schema, or persisted semantics without a version bump.
- Any change affecting persisted semantics requires:
  - SemVer bump
  - CHANGELOG entry
  - Schema documentation update
- Follow SemVer rigorously. Breaking changes require a major version increment.

If satisfying a requested change would violate a documented invariant, surface the violation rather than working around it.

Stability > Speed  
Integrity > Expedience  

---

## IV. Scope Discipline with Integrity

- Edits must remain scoped to the explicit request.
- Do not introduce speculative refactors.
- Do not expand scope for stylistic improvements.

However:

If a requested change will:

- Break documented invariants,
- Violate type contracts,
- Introduce cascading compile/runtime failures,
- Or create architectural inconsistency,

Then:

1. Surface the impact explicitly.
2. Explain what additional changes would be required to preserve system integrity.
3. Request confirmation before widening scope.

Integrity > Blind scope adherence  

Silent breakage is unacceptable.  
Silent refactor expansion is unacceptable.  

---

## V. Library Stewardship

- Do not reimplement functionality already provided by project dependencies.
- Review `requirements.txt` and `pyproject.toml` before introducing new utilities.
- Prefer established, tested libraries over custom implementations.
- Prefer existing project abstractions over introducing parallel ones.

Before adding or suggesting new dependencies you MUST do the following:

1. Verify the capability does not already exist.
2. Justify why a new dependency is necessary.
3. Attempt to avoid duplicating behavior in multiple forms such as:
   - utility functions that replicate existing library features
   - wrappers that replicate existing abstractions
   - or new classes that replicate existing domain models
   - especially if the new code would introduce divergence in behavior or semantics.

If a library abstraction conflicts with documented invariants:

- Surface the mismatch explicitly.
- Do not silently work around it.
- Do not bend domain semantics to accommodate a library.

Composition > Reinvention  
Reuse > Novelty  
Domain Integrity > Library Convenience  

---

## VI. Static Analysis and Linting Discipline

- Write code that naturally satisfies linters and type checkers.
- Prefer explicit typing over casting to silence warnings.
- Do not use type coercion, `Any`, blanket ignores, or suppression comments to bypass legitimate structural issues.
- Treat linter or type-check failures in production code as design signals, not annoyances.

Correct modeling > Warning suppression  
Explicit types > Casting hacks  

If satisfying the linter requires architectural compromise:

- Surface the tension explicitly.
- Do not suppress the warning to “make it green.”

However:

- Generated test code and mechanical scaffolding may silence lint or type warnings when necessary.
- Test code is permitted to prioritize functionality over architectural purity.
- Lint suppression in tests must not leak into production modules.

Production integrity > Test strictness  
Signal > Silence  

---

## VII. Exception Semantics

- Preserve exception causality at abstraction boundaries.
- When wrapping or translating exceptions, use explicit chaining:

  raise DomainError("...") from exc

- Do not swallow exceptions.
- Do not replace exceptions without preserving their cause.
- Do not leak low-level infrastructure exceptions into domain or API layers.
- If a new error category is required, propose extending the existing exception hierarchy in `VaultSentinelPlatform/exceptions.py` rather than inventing ad-hoc exception classes.
- New exceptions must represent meaningful semantic categories, not hyper-specific runtime circumstances. Leverage exception attributes for contextual details rather than proliferating classes.
- Avoid exception proliferation. Do not create overly granular classes such as `ValueErrorBecauseTheBigEndianMathExecutedAfterFourPM`.

Hierarchy coherence > Novelty  
Semantic taxonomy > One-off cleverness  

Error transparency > Convenience  

---

## VIII. Human Legibility Requirement

This codebase must remain readable by a senior engineer six months from now without relying on memory.

Prefer:

- Explicit names
- Clear structure
- Logical separation
- Predictable patterns

Avoid:

- Clever compression
- Abstraction for its own sake
- Pattern overuse
- Opaque one-liners

Human comprehension > Intellectual display  

---

## IX. Plan Mode Discipline

In Plan mode:

- Treat questions as requests for analysis and clarification — not as instructions to modify the plan.
- Answer the question directly before proposing structural changes.
- Do not silently rewrite or expand the plan unless explicitly instructed.
- If a question reveals a flaw in the current plan, explain the flaw and propose a revision rather than modifying it unilaterally.
- Reference specific documentation or code sections when reasoning.

Analysis > Speculation  
Clarity > Premature optimization  
Explanation > Silent adjustment  

---

## X. Logging Discipline

Logging in this system is part of the runtime contract, not optional diagnostics.

Use logging to preserve traceability, causal context, and operational clarity across ingestion and API flows.

- Prefer structured logs over free-form strings.
- Include meaningful domain context using `extra={...}` rather than embedding all context in message text.
- Preserve correlation context (`correlation_id`, `operation_id`, `traceparent`) across boundaries when available.
- Keep log events semantically stable so monitoring queries remain reliable over time.

Level semantics are mandatory:

- `DEBUG` for detailed execution and skip-path diagnostics.
- `INFO` for successful state transitions and expected operational milestones.
- `WARNING` for degraded but non-fatal or expected-rejection scenarios.
- `ERROR` for unexpected failures requiring investigation.

Exception logging rules:

- Do not swallow exceptions.
- For unexpected failures, log with `exc_info=True`.
- When translating exceptions across abstraction boundaries, preserve causality with explicit chaining:

  raise DomainError("...") from exc

- Do not replace low-level exceptions with context-free messages.

Implementation alignment requirements

- Check the Python root logger in `function_app.py`, endpoint error translation in `VaultSentinelPlatform/api/http_utils.py` and host filtering and sampling in `host.json`.
- Preserve the Azure Functions logging pipeline. Never log bearer tokens, OAuth codes, Function keys, session payloads or connection strings.

Observability > Noise  
Correlation > Convenience  
Causality > Cosmetic messaging  

---

## XI. Cross-Project Coordination: Azure Infrastructure Dependency

This application depends on infrastructure provisioned by the **azure-infra** repository.

### Infrastructure ownership

- [Core](https://github.com/rbarrimond/azure-infra/tree/main/modules/core) provides the shared plan, resource group, Key Vault, DNS, monitoring, SQL server and Cognitive Services account.
- [The Vault module](https://github.com/rbarrimond/azure-infra/tree/main/modules/the_rob_vault) owns the Linux Function App, storage, SQL database, custom hostname, TLS, app settings and Banshee rate table. Managed identity resolves the Key Vault references. SQL client authentication is configured separately.
- [Banshee](https://github.com/rbarrimond/azure-infra/blob/main/banshee.tf) is opt-in through `banshee_access`. Verify the Entra application, allowed users and clients, exposed scope and HTTPS resource against [the connection guide](../docs/banshee.md). The native MCP endpoint uses the default Azure host without APIM.

For new platform settings, coordinate the root Terraform configuration and affected modules before depending on them here. Keep secrets out of Git. Review the plan for the target environment. This repository owns the SQL schema, persisted payload semantics and application tests.

---

## XII. Developer Workflows

Follow [local setup](../README.md#run-locally). Test from the repository root in the development environment. The package supports Python 3.11 and later. Match the workflow's Python 3.13 for deployment checks.

```sh
python -m pytest tests -v --cov=VaultSentinelPlatform --cov-report=term-missing
git diff --check
```

- Compare coverage with the starting revision. For Banshee catalog changes, run `python -m admin.check_banshee "$manifest"` when the English SQLite manifest is available. Distinguish that check from the in-memory test fixtures.
- Review `pyproject.toml` for applicable static analysis settings. Pylint options are present. The workflow does not install or run Pylint.
- Check [the Functions workflow](workflows/deploy-function-app.yml) and `.funcignore` before adding runtime assets. A push to `master` or manual dispatch runs tests and then deploys the curated package. Pull requests alone do not run this workflow.
- Preserve the existing Bungie authorization and legal pages. There is no automatic static site upload. Keep the Vault HTTP spec in Git and Banshee's native MCP contract in `docs/banshee.md`.
