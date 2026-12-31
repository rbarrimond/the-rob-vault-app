"""Compare analytical results with independent catalog calls on the same manifest."""
import argparse
from collections import Counter
import json
from pathlib import Path
from time import perf_counter

from VaultSentinelPlatform.manifest import ManifestSQLiteQueryService, analytics, sql_worker
from VaultSentinelPlatform.manifest.banshee import CatalogQuery


class LocalCatalog:
    def __init__(self, path):
        self.service = ManifestSQLiteQueryService(path.read_bytes())

    def analytics_snapshot(self):
        return ("offline", *self.service.analytics_snapshot())


def evaluate(path):
    catalog = LocalCatalog(path)
    try:
        start = perf_counter()
        catalog.service.query_catalog(analytics.SchemaQuery())
        print("Build seconds", round(perf_counter() - start, 3))
        for first, second in [("Heal Clip", "Incandescent"), ("Rapid Hit", "Opening Shot")]:
            # Constants only. Both paths see the same definition rows and order.
            sql = sql_worker.EXAMPLES[0].replace("Heal Clip", first).replace("Incandescent", second)
            sql = sql.removesuffix(" LIMIT 5")
            calls, size, offset = 0, 0, 0
            counts = Counter()
            start = perf_counter()
            while offset is not None:
                args = {"perk": first, "perk2": second, "offset": str(offset)}
                page = catalog.service.query_catalog(CatalogQuery.parse(args))
                counts.update(r["weapon_type"] for r in page["rows"])
                size += len(json.dumps(page).encode())
                calls += 1
                offset = page["nextOffset"]
            elapsed = perf_counter() - start
            start = perf_counter()
            result = analytics.query(catalog, sql, 200)
            duration = perf_counter() - start
            expected = sorted(counts.items(), key=lambda r: (-r[1], r[0] or ""))
            equal = not result["truncated"] and result["rows"] == [list(r) for r in expected]
            print(json.dumps(dict(pair=[first, second], equivalent=equal, definitions=sum(counts.values()),
                                  groups=len(counts), fixedCalls=calls, fixedBytes=size,
                                  fixedMs=round(elapsed*1000, 2), sqlBytes=len(json.dumps(result).encode()),
                                  sqlMs=round(duration*1000, 2), executionMs=result["executionMs"],
                                  snapshotBuilt=result["snapshotBuilt"])))
            if not equal:
                raise SystemExit("Different result. Inspect before release.")
    finally:
        catalog.service.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    evaluate(parser.parse_args().manifest)
