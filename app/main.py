"""Command-line interface for offline Tronlink Wallet vault recovery."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from app.recovery import (
    RecoveryError,
    export_derivation_paths,
    iter_candidates,
    load_vault,
    recover_phrase,
    unlock_vault,
    verify_vault,
)


def _emit(payload: dict) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _cmd_inspect(args: argparse.Namespace) -> int:
    record = load_vault(Path(args.vault))
    _emit(
        {
            "address": record.address,
            "created": record.created,
            "format": record.format,
            "iterations": record.iterations,
            "valid": verify_vault(record),
        }
    )
    return 0


def _cmd_unlock(args: argparse.Namespace) -> int:
    record = load_vault(Path(args.vault))
    payload = unlock_vault(record, args.phrase)
    _emit(
        {
            "address": record.address,
            "payload_bytes": len(payload),
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "unlocked": True,
        }
    )
    return 0


def _cmd_recover(args: argparse.Namespace) -> int:
    record = load_vault(Path(args.vault))
    candidates = iter_candidates(Path(args.candidates))
    recovered = recover_phrase(record, candidates)
    payload = unlock_vault(record, recovered)
    _emit(
        {
            "address": record.address,
            "phrase": recovered,
            "payload_bytes": len(payload),
            "recovered": True,
        }
    )
    return 0


def _cmd_paths(args: argparse.Namespace) -> int:
    rows = export_derivation_paths(args.address, args.count)
    _emit({"address": args.address, "paths": rows})
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tronlink-wallet-recovery",
        description="Offline Tronlink Wallet vault recovery and derivation-path export.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    inspect = sub.add_parser("inspect", help="inspect vault metadata")
    inspect.add_argument("vault", help="path to the vault JSON file")
    inspect.set_defaults(func=_cmd_inspect)

    unlock = sub.add_parser("unlock", help="unlock a vault with a known phrase")
    unlock.add_argument("vault", help="path to the vault JSON file")
    unlock.add_argument("--phrase", required=True, help="vault recovery phrase")
    unlock.set_defaults(func=_cmd_unlock)

    recover = sub.add_parser("recover", help="recover a phrase from a candidate list")
    recover.add_argument("vault", help="path to the vault JSON file")
    recover.add_argument("--candidates", required=True, help="newline-delimited candidate file")
    recover.set_defaults(func=_cmd_recover)

    paths = sub.add_parser("paths", help="export Tron derivation paths")
    paths.add_argument("address", help="Tron address beginning with T")
    paths.add_argument("--count", type=int, default=5, help="number of paths to export")
    paths.set_defaults(func=_cmd_paths)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except RecoveryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
