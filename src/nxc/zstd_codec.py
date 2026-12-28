"""Small libzstd adapter with explicit single-frame and output bounds."""
from __future__ import annotations
import ctypes
import ctypes.util

class ZstdError(Exception):
    pass

class FrameHeader(ctypes.Structure):
    _fields_ = [
        ("frameContentSize", ctypes.c_ulonglong),
        ("windowSize", ctypes.c_ulonglong),
        ("blockSizeMax", ctypes.c_uint),
        ("frameType", ctypes.c_int),
        ("headerSize", ctypes.c_uint),
        ("dictID", ctypes.c_uint),
        ("checksumFlag", ctypes.c_uint),
        ("_reserved1", ctypes.c_uint),
        ("_reserved2", ctypes.c_uint),
    ]

def _load():
    name = ctypes.util.find_library("zstd")
    try:
        z = ctypes.CDLL(name or "zstd.dll")
    except OSError as exc:
        raise ZstdError("libzstd was not found; install the Zstandard runtime library") from exc
    z.ZSTD_compressBound.argtypes = [ctypes.c_size_t]; z.ZSTD_compressBound.restype = ctypes.c_size_t
    z.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    z.ZSTD_compress.restype = ctypes.c_size_t
    z.ZSTD_decompress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
    z.ZSTD_decompress.restype = ctypes.c_size_t
    z.ZSTD_isError.argtypes = [ctypes.c_size_t]; z.ZSTD_isError.restype = ctypes.c_uint
    z.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]; z.ZSTD_getErrorName.restype = ctypes.c_char_p
    z.ZSTD_findFrameCompressedSize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]; z.ZSTD_findFrameCompressedSize.restype = ctypes.c_size_t
    z.ZSTD_getFrameHeader.argtypes = [ctypes.POINTER(FrameHeader), ctypes.c_void_p, ctypes.c_size_t]; z.ZSTD_getFrameHeader.restype = ctypes.c_size_t
    return z

_Z = None
def _z():
    global _Z
    if _Z is None: _Z = _load()
    return _Z

def _check(code):
    z = _z()
    if z.ZSTD_isError(code): raise ZstdError(z.ZSTD_getErrorName(code).decode("ascii", "replace"))
    return code

def compress(data: bytes, level: int = 3) -> bytes:
    z = _z(); cap = z.ZSTD_compressBound(len(data)); dst = ctypes.create_string_buffer(cap)
    src = ctypes.create_string_buffer(data, len(data))
    size = _check(z.ZSTD_compress(dst, cap, src, len(data), level))
    return dst.raw[:size]

def decompress(frame: bytes, expected_size: int) -> bytes:
    if not frame or expected_size < 0 or expected_size > 16 * 1024 * 1024:
        raise ZstdError("invalid Zstandard input or declared output size")
    z = _z(); src = ctypes.create_string_buffer(frame, len(frame)); fh = FrameHeader()
    rc = _check(z.ZSTD_getFrameHeader(ctypes.byref(fh), src, len(frame)))
    if rc != 0 or fh.frameType != 0 or fh.frameContentSize != expected_size or fh.dictID != 0 or fh.checksumFlag != 0 or fh.windowSize > 16 * 1024 * 1024:
        raise ZstdError("Zstandard frame violates the NXC profile")
    frame_size = _check(z.ZSTD_findFrameCompressedSize(src, len(frame)))
    if frame_size != len(frame): raise ZstdError("concatenated frames or trailing bytes are forbidden")
    dst = ctypes.create_string_buffer(max(1, expected_size))
    size = _check(z.ZSTD_decompress(dst, expected_size, src, len(frame)))
    if size != expected_size: raise ZstdError("Zstandard output length mismatch")
    return dst.raw[:size]
