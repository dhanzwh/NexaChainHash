"""Atheris target for NXC's untrusted framing and JSON parsers.

Install the optional fuzzer with: python -m pip install atheris
Run from the repository root:
    python tests/fuzz/fuzz_format.py tests/fuzz/corpus
Unexpected exceptions are intentionally not swallowed: Atheris should report them.
"""
from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    from nxc.format import FormatError, parse_canonical_json, unpack_header, unpack_record
    from nxc.archive import ArchiveError, _validate_manifest


def TestOneInput(data: bytes) -> None:
    for parser in (
        lambda: unpack_header(data),
        lambda: unpack_record(data, 0, 76),
        lambda: parse_canonical_json(data),
        lambda: _validate_manifest(parse_canonical_json(data), bytes(16), []),
    ):
        try:
            parser()
        except (FormatError, ArchiveError):
            pass


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
