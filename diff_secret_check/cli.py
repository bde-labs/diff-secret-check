"""Command-line entry point."""

import argparse
import sys
from typing import BinaryIO, Sequence, TextIO

from .scanner import scan


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, "error: invalid arguments\n")


def main(argv: Sequence[str] | None = None, stdin: TextIO | BinaryIO | None = None) -> int:
    parser = Parser(add_help=False)
    parser.add_argument("file", nargs="?")
    args = parser.parse_args(argv)
    try:
        if args.file is None or args.file == "-":
            stream = stdin if stdin is not None else sys.stdin.buffer
            data = stream.read()
        else:
            with open(args.file, "rb") as stream:
                data = stream.read()
        if isinstance(data, bytes):
            data = data.decode("utf-8", errors="replace")
    except (OSError, ValueError):
        print("error: unable to read input", file=sys.stderr)
        return 2
    result = scan(data)
    for finding in result.findings:
        print(finding)
    print(f"Summary: {len(result.findings)} hit(s), {result.suppressed} suppressed")
    return 1 if result.findings else 0


if __name__ == "__main__":
    sys.exit(main())
