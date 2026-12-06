"""Generate, train, evaluate, and run predictions for the PhishGuard text model."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.dataset_generator import DATASET_SIZES, generate_dataset
from app.ml_pipeline import ARTIFACT_DIR, evaluate_model, invalidate_trained_artifacts, train_model
from app.predictor import predict_message

DATASET_PATH = ARTIFACT_DIR / "messages.csv"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command")

    generate = commands.add_parser("generate", help="Create a reproducible synthetic CSV dataset")
    generate.add_argument("--size", type=int, choices=DATASET_SIZES, default=5_000)
    generate.add_argument("--seed", type=int, default=42)
    generate.add_argument("--spam-ratio", type=float, default=0.5)

    train = commands.add_parser("train", help="Train and save the text classifier")
    train.add_argument("--dataset", type=Path, default=DATASET_PATH)
    train.add_argument("--seed", type=int, default=42)

    evaluate = commands.add_parser("evaluate", help="Evaluate the persisted model on held-out data")
    evaluate.add_argument("--dataset", type=Path, default=DATASET_PATH)

    predict = commands.add_parser("predict", help="Predict a raw message")
    predict.add_argument("--text", required=True)

    args = parser.parse_args()
    if args.command == "generate":
        result = generate_dataset(DATASET_PATH, args.size, args.seed, args.spam_ratio)
        invalidate_trained_artifacts(ARTIFACT_DIR)
    elif args.command == "train":
        result = train_model(args.dataset, ARTIFACT_DIR, args.seed)
    elif args.command == "evaluate":
        result = evaluate_model(args.dataset, ARTIFACT_DIR)
    elif args.command == "predict":
        result = predict_message(args.text)
    else:
        if not DATASET_PATH.is_file():
            generate_dataset(DATASET_PATH, 5_000, 42)
        result = train_model(DATASET_PATH, ARTIFACT_DIR, 42)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
