"""Run provider lookups in parallel; one failure must not block others."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable

from enrichment.base import ProviderAdapter
from enrichment.types import EnrichmentResult, EnrichmentStatus, utc_now_iso


LookupJob = tuple[ProviderAdapter, str, str]


def lookup_parallel(
    jobs: Iterable[LookupJob],
    *,
    max_workers: int = 6,
) -> list[EnrichmentResult]:
    """Execute adapter lookups concurrently and collect all results."""
    job_list = list(jobs)
    if not job_list:
        return []

    results: list[EnrichmentResult] = []
    workers = min(max_workers, len(job_list))

    def _run(adapter: ProviderAdapter, indicator: str, indicator_type: str) -> EnrichmentResult:
        try:
            return adapter.lookup(indicator, indicator_type)
        except Exception as exc:  # noqa: BLE001 — isolate provider failures
            return EnrichmentResult(
                provider=getattr(adapter, "name", "unknown"),
                indicator=indicator,
                indicator_type=indicator_type,
                status=EnrichmentStatus.ERROR,
                summary=f"Provider raised an unexpected error: {exc.__class__.__name__}",
                checked_at=utc_now_iso(),
                raw={"error_type": exc.__class__.__name__},
            )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_run, adapter, indicator, indicator_type): (adapter, indicator, indicator_type)
            for adapter, indicator, indicator_type in job_list
        }
        for future in as_completed(futures):
            results.append(future.result())
    return results


def map_parallel(callables: Iterable[Callable[[], EnrichmentResult]], *, max_workers: int = 6) -> list[EnrichmentResult]:
    """Run zero-arg callables that each return EnrichmentResult."""
    fns = list(callables)
    if not fns:
        return []
    out: list[EnrichmentResult] = []
    with ThreadPoolExecutor(max_workers=min(max_workers, len(fns))) as pool:
        futures = [pool.submit(fn) for fn in fns]
        for future in as_completed(futures):
            try:
                out.append(future.result())
            except Exception as exc:  # noqa: BLE001
                out.append(
                    EnrichmentResult(
                        provider="unknown",
                        indicator="",
                        indicator_type="",
                        status=EnrichmentStatus.ERROR,
                        summary=f"Parallel task failed: {exc.__class__.__name__}",
                        checked_at=utc_now_iso(),
                    )
                )
    return out
