"""Command-line entry point."""

import argparse
from collections.abc import Sequence

from loophound import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loophound",
        description="Finds and proves loopholes in RL environments before they ship.",
    )
    parser.add_argument("--version", action="version", version=f"loophound {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
