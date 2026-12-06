"""Train or inspect the optional URL model from an operator-labeled CSV."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from app.url_ml import DEFAULT_URL_MODEL_PATH, train_url_model


def _default_output_dir() -> Path:
    configured_model = os.getenv("PHISHGUARD_URL_MODEL_PATH")
    if configured_model:
        return Path(configured_model).resolve().parent
    configured_dir = os.getenv("PHISHGUARD_URL_ML_DIR")
    if configured_dir:
        return Path(configured_dir).resolve()
    return DEFAULT_URL_MODEL_PATH.parent


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    train_parser = commands.add_parser("train", help="train and evaluate using a grouped held-out split")
    train_parser.add_argument("--dataset", required=True, help="CSV file with url,label columns")
    train_parser.add_argument("--seed", type=int, default=42)
    train_parser.add_argument("--output-dir", type=Path, default=_default_output_dir())
    evaluate_parser = commands.add_parser("evaluate", help="display metrics from the last training run")
    evaluate_parser.add_argument("--output-dir", type=Path, default=_default_output_dir())
    args = parser.parse_args()

    try:
        if args.command == "train":
            result = train_url_model(args.dataset, args.output_dir, args.seed)
        else:
            metrics_path = args.output_dir / "url_metrics.json"
            if not metrics_path.is_file():
                raise ValueError(f"No recorded URL evaluation metrics at {metrics_path}")
            result = json.loads(metrics_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
