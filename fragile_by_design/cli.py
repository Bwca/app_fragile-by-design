from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .core import hide_file, recover_file
from .crypto import FragileError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fragile",
        description=(
            "fragile-by-design: hide a file across carrier images with an all-or-nothing guarantee. "
            "All pieces are required for recovery."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    hide = sub.add_parser("hide", help="Encrypt and split a file into carrier images")
    hide.add_argument("-i", "--input", required=True, help="Input file to hide")
    hide.add_argument("-o", "--output", required=True, help="Output directory for carrier PNGs")
    src = hide.add_mutually_exclusive_group(required=True)
    src.add_argument("--images", help="Directory of source carrier images")
    src.add_argument("--generate", type=int, metavar="N", help="Generate N random-noise carrier images")
    hide.add_argument("--chunks", type=int, metavar="N", help="Number of pieces to create (default: carrier/generate count)")
    hide.add_argument("--chunk-size", metavar="BYTES", help="Chunk size (bytes, or K/M/G suffix) to derive piece count")

    recover = sub.add_parser("recover", help="Recover a file from a complete set of carrier images")
    recover.add_argument("-i", "--input", required=True, help="Directory containing carrier images (all pieces required)")
    recover.add_argument("-o", "--output", required=True, help="Output file path or directory")
    recover.add_argument("--force", action="store_true", help="Overwrite existing output file")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "hide":
            written = hide_file(
                input_path=Path(args.input),
                output_dir=Path(args.output),
                images_dir=Path(args.images) if args.images else None,
                generate=args.generate,
                chunks=args.chunks,
                chunk_size=args.chunk_size,
            )
            print(f"Created {len(written)} carrier images in {args.output}")
            for p in written:
                print(f"  - {p.name}")
            return 0

        if args.command == "recover":
            out_arg = args.output
            out_path = Path(out_arg)
            # If user indicated a directory (trailing slash or existing dir), ensure it exists.
            if out_arg.endswith(("/", os.sep)) or (out_path.exists() and out_path.is_dir()):
                out_path.mkdir(parents=True, exist_ok=True)
            out = recover_file(input_dir=Path(args.input), output=out_path, force=args.force)
            print(f"Recovered: {out}")
            return 0

        parser.print_help()
        return 2
    except FragileError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
