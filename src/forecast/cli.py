"""forecast train | promote | rollback | score | worker"""

import argparse
import os
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(prog="forecast")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("train", help="backtest, train and register a challenger")
    p.add_argument("--recipe", choices=["boosting", "logistic"], default="boosting")
    sub.add_parser("promote", help="run the quality gate; make the challenger champion")
    sub.add_parser("rollback", help="make the previous champion live again")
    sub.add_parser("score", help="score all vulnerabilities and publish the result")
    sub.add_parser("worker", help="run the jobs above when they are due, for ever")
    args = parser.parse_args()
    root = Path(os.environ.get("FORECAST_DATA", "data"))

    # Imported late: the worker loop must stay small between jobs.
    if args.command == "worker":
        from forecast.worker import run

        run(root)
    elif args.command == "train":
        from forecast.train import train

        train(root, args.recipe)
    elif args.command == "score":
        from forecast.score import score

        score(root)
    elif args.command == "promote":
        from forecast.registry import promote

        sys.exit(0 if promote(root) else 3)
    else:
        from forecast.registry import rollback

        rollback(root)


if __name__ == "__main__":  # the worker starts jobs with "python -m forecast.cli"
    main()
