#!/usr/bin/env python3
"""Refresh local threat feeds into .cache/feeds (Phase 4)."""

from __future__ import annotations

from enrichment.feeds import LocalFeedStore


def main() -> None:
    store = LocalFeedStore()
    report = store.refresh()
    for name, status in sorted(report.items()):
        print(f"{name}: {status}")


if __name__ == "__main__":
    main()
