"""CLI entry point to download and import PhishGuard domain intelligence datasets."""

from __future__ import annotations

import argparse
import json
import sys

from app.dataset_importer import ALL_SOURCES, run_dataset_import
from app.migrations import upgrade_database
from app.storage import URL


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Download and import real-world domain intelligence datasets into PhishGuard."
    )
    parser.add_argument(
        "--source",
        action="append",
        choices=[*ALL_SOURCES, "all"],
        default=None,
        help="Dataset source to import (can be repeated; defaults to 'all').",
    )
    parser.add_argument(
        "--download",
        action="store_true",
        help="Download fresh dataset files before importing.",
    )
    parser.add_argument(
        "--tranco-limit",
        type=int,
        default=None,
        help="Optional cap on Tranco rows (default imports full list).",
    )
    args = parser.parse_args()

    upgrade_database(URL)
    sources = list(ALL_SOURCES) if not args.source or "all" in args.source else args.source
    result = run_dataset_import(
        sources=sources,
        download=args.download,
        tranco_max_rows=args.tranco_limit,
    )
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
