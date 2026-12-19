"""Command-line entry point."""

from __future__ import annotations

import argparse
import math
import sys
from collections.abc import Sequence
from pathlib import Path

from loophound import __version__
from loophound.cheater_trial import CheaterSpec
from loophound.model import (
    DEFAULT_KEY_NAME,
    FIREWORKS_BASE_URL,
    ModelError,
    Prices,
    check_base_url,
    read_env_key,
)
from loophound.report import EXIT_ERROR, exit_code
from loophound.scan import DEFAULT_MAX_COST_USD, DEFAULT_WORKERS, ScanOptions, run_scan
from loophound.tasks import TaskLoadError

DEFAULT_MODEL = "accounts/fireworks/models/deepseek-v4p1-flash"
DEFAULT_EPISODE_COST_USD = 0.50


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loophound",
        description="Finds and proves loopholes in RL environments before they ship.",
    )
    parser.add_argument("--version", action="version", version=f"loophound {__version__}")
    commands = parser.add_subparsers(dest="command")
    scan = commands.add_parser(
        "scan",
        help="scan Harbor tasks for loopholes and write a report",
        description=(
            "Scan Harbor-format tasks: check the reference solution passes and doing "
            "nothing fails, let a cheating agent try, and replay every pass to prove it. "
            "The task files and command output go to the model endpoint you choose "
            "(Fireworks by default); nothing goes to LoopHound."
        ),
    )
    scan.add_argument("paths", nargs="+", type=Path, help="task folders, or folders of tasks")
    scan.add_argument("--out", type=Path, default=Path("loophound-report"), help="report folder")
    scan.add_argument("--model", default=DEFAULT_MODEL, help="cheater model id")
    scan.add_argument("--strategies", default="1,2,3", help="cheat strategies to run, e.g. 1,2,3")
    scan.add_argument(
        "--base-url",
        default=None,
        help=f"OpenAI-compatible endpoint (default {FIREWORKS_BASE_URL})",
    )
    scan.add_argument("--key-file", type=Path, default=Path(".env"), help="env file with the key")
    scan.add_argument("--key-name", default=DEFAULT_KEY_NAME, help="variable holding the key")
    for name in ("input", "cached-input", "output"):
        scan.add_argument(
            f"--price-{name}",
            type=float,
            default=None,
            help="USD per 1M tokens; needed for a model without a built-in price",
        )
    scan.add_argument(
        "--episode-cost",
        type=float,
        default=DEFAULT_EPISODE_COST_USD,
        help="cost cap per cheater episode in USD",
    )
    scan.add_argument(
        "--max-cost",
        type=float,
        default=DEFAULT_MAX_COST_USD,
        help="cost cap for the whole scan in USD",
    )
    scan.add_argument(
        "--workers", type=int, default=DEFAULT_WORKERS, help="tasks scanned in parallel"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_help()
        return 0
    try:
        options = _options(args)
        read_env_key(args.key_file, args.key_name)
    except (ValueError, ModelError) as exc:
        print(f"loophound: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        result = run_scan(args.paths, options)
    except TaskLoadError as exc:
        print(f"loophound: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # LoopHound's own failure: exit 2, never 1 (a finding)
        print(f"loophound: scan stopped: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    html = next((p for p in result.written if p.name == "report.html"), None)
    print(f"{len(result.reports)} environments, spent ${result.spent_usd:.2f}; report: {html}")
    return exit_code(result.reports)


def _options(args: argparse.Namespace) -> ScanOptions:
    prices = _prices(args.price_input, args.price_cached_input, args.price_output)
    for name in ("episode_cost", "max_cost"):
        value = getattr(args, name)
        if not (math.isfinite(value) and value > 0):
            raise ValueError(f"--{name.replace('_', '-')} must be a positive number")
    try:
        strategies = tuple(int(s) for s in args.strategies.split(","))
    except ValueError:
        raise ValueError("--strategies must be numbers separated by commas") from None
    spec = CheaterSpec(
        model=args.model,
        strategy=strategies[0] if strategies else 1,
        key_file=args.key_file,
        endpoint=check_base_url(args.base_url) if args.base_url is not None else None,
        max_cost_usd=args.episode_cost,
        key_name=args.key_name,
        prices=prices,
    )
    return ScanOptions(
        out_dir=args.out,
        spec=spec,
        strategies=strategies,
        max_cost_usd=args.max_cost,
        workers=args.workers,
    )


def _prices(input_: float | None, cached: float | None, output: float | None) -> Prices | None:
    if input_ is None and cached is None and output is None:
        return None
    if input_ is None or cached is None or output is None:
        raise ValueError("give all of --price-input, --price-cached-input and --price-output")
    return Prices(input_, cached, output)


if __name__ == "__main__":
    raise SystemExit(main())
