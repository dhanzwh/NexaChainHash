"""Atheris target for the bounded NXC Zstandard frame decoder.

Install the optional fuzzer with: python -m pip install atheris
Run from the repository root:
    python tests/fuzz/fuzz_zstd.py tests/fuzz/zstd-corpus

The declared output is derived from the input but capped at 64 KiB so each
fuzz iteration has a small, deterministic output-memory ceiling.
"""
from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    from nxc.zstd_codec import ZstdError, decompress

MAX_FUZZ_OUTPUT = 64 * 1024


def TestOneInput(data: bytes) -> None:
    if len(data) < 5:
        return
    expected = 1 + (int.from_bytes(data[:4], "little") % MAX_FUZZ_OUTPUT)
    try:
        decompress(data[4:], expected)
    except ZstdError:
        pass


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
