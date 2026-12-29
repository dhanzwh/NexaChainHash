"""Windows handle-relative directory-open proof of concept.

This module is deliberately isolated from archive operations until its
behavior has been exercised on Windows CI. It uses NtCreateFile to open one
child component relative to an already-open directory handle, then inspects
the returned handle and rejects reparse points before it can be reused.
"""
from __future__ import annotations

import ctypes
import os


_FILE_LIST_DIRECTORY = 0x0001
_FILE_TRAVERSE = 0x0020
_FILE_READ_ATTRIBUTES = 0x0080
_SYNCHRONIZE = 0x00100000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_OPEN = 1
_FILE_DIRECTORY_FILE = 0x00000001
_FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
_FILE_OPEN_REPARSE_POINT = 0x00200000
_OBJ_CASE_INSENSITIVE = 0x00000040
_FILE_ATTRIBUTE_TAG_INFO_CLASS = 9


_API = None


def _load_api():
    global _API
    if _API is not None:
        return _API
    if os.name != "nt":
        raise OSError("Windows handle-relative filesystem APIs are only available on Windows")

    class _UnicodeString(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_ushort),
            ("MaximumLength", ctypes.c_ushort),
            ("Buffer", ctypes.POINTER(ctypes.c_wchar)),
        ]

    class _ObjectAttributes(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_ulong),
            ("RootDirectory", ctypes.c_void_p),
            ("ObjectName", ctypes.POINTER(_UnicodeString)),
            ("Attributes", ctypes.c_ulong),
            ("SecurityDescriptor", ctypes.c_void_p),
            ("SecurityQualityOfService", ctypes.c_void_p),
        ]

    class _IoStatusUnion(ctypes.Union):
        _fields_ = [
            ("Status", ctypes.c_long),
            ("Pointer", ctypes.c_void_p),
        ]

    class _IoStatusBlock(ctypes.Structure):
        _anonymous_ = ("Value",)
        _fields_ = [
            ("Value", _IoStatusUnion),
            ("Information", ctypes.c_size_t),
        ]

    class _FileAttributeTagInfo(ctypes.Structure):
        _fields_ = [
            ("FileAttributes", ctypes.c_ulong),
            ("ReparseTag", ctypes.c_ulong),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")

    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.GetFileInformationByHandleEx.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
    ]
    kernel32.GetFileInformationByHandleEx.restype = ctypes.c_int

    ntdll.NtCreateFile.argtypes = [
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint32,
        ctypes.POINTER(_ObjectAttributes), ctypes.POINTER(_IoStatusBlock),
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
    ]
    ntdll.NtCreateFile.restype = ctypes.c_long
    ntdll.RtlNtStatusToDosError.argtypes = [ctypes.c_long]
    ntdll.RtlNtStatusToDosError.restype = ctypes.c_uint32

    _API = {
        "kernel32": kernel32,
        "ntdll": ntdll,
        "UnicodeString": _UnicodeString,
        "ObjectAttributes": _ObjectAttributes,
        "IoStatusBlock": _IoStatusBlock,
        "FileAttributeTagInfo": _FileAttributeTagInfo,
    }
    return _API


def _win_error(message: str, error_code: int | None = None) -> OSError:
    if error_code is None:
        error_code = ctypes.get_last_error()
    return OSError(error_code, f"{message} (Windows error {error_code})")


def _query_attributes(handle) -> tuple[int, int]:
    api = _load_api()
    info = api["FileAttributeTagInfo"]()
    ok = api["kernel32"].GetFileInformationByHandleEx(
        handle, _FILE_ATTRIBUTE_TAG_INFO_CLASS, ctypes.byref(info), ctypes.sizeof(info)
    )
    if not ok:
        raise _win_error("unable to query opened directory attributes")
    return int(info.FileAttributes), int(info.ReparseTag)


def _validate_directory_handle(handle, context: str) -> None:
    attributes, _tag = _query_attributes(handle)
    if attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError(f"refusing reparse-point directory: {context}")
    if not attributes & _FILE_ATTRIBUTE_DIRECTORY:
        raise NotADirectoryError(f"opened object is not a directory: {context}")


class DirectoryHandle:
    """Owned Windows directory handle with explicit close semantics."""

    __slots__ = ("_handle",)

    def __init__(self, handle):
        self._handle = handle.value if isinstance(handle, ctypes.c_void_p) else handle

    @property
    def value(self):
        if self._handle is None:
            raise ValueError("directory handle is closed")
        return self._handle

    def close(self):
        if self._handle is None:
            return
        handle, self._handle = self._handle, None
        if not _load_api()["kernel32"].CloseHandle(handle):
            raise _win_error("unable to close directory handle")

    def __enter__(self):
        self.value
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        self.close()


def open_directory(path) -> DirectoryHandle:
    """Open an existing directory path without following a reparse point at its leaf.

    This initial-path helper is a POC convenience, not a secure walk of every
    ancestor. Production traversal must start from a verified volume/share
    root and open each component with open_child_directory().
    """
    api = _load_api()
    path = os.fspath(path)
    if not isinstance(path, str) or not path:
        raise ValueError("directory path must be a non-empty string")
    handle = api["kernel32"].CreateFileW(
        path,
        _FILE_LIST_DIRECTORY | _FILE_TRAVERSE | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    invalid_handle = ctypes.c_void_p(-1).value
    if handle is None or handle == invalid_handle:
        raise _win_error("unable to open directory handle")
    try:
        _validate_directory_handle(handle, path)
    except Exception:
        api["kernel32"].CloseHandle(handle)
        raise
    return DirectoryHandle(handle)


def open_child_directory(parent: DirectoryHandle, name: str) -> DirectoryHandle:
    """Open one child directory relative to parent, rejecting reparse points."""
    if not isinstance(parent, DirectoryHandle):
        raise TypeError("parent must be a DirectoryHandle")
    parent_handle = parent.value
    if (
        not isinstance(name, str)
        or not name
        or name in {".", ".."}
        or any(ord(char) < 32 or char in '<>:"/\\\\|?*' for char in name)
        or name.endswith((" ", "."))
    ):
        raise ValueError("child name must be one ordinary Windows path component")

    api = _load_api()
    encoded_length = len(name.encode("utf-16-le"))
    name_buffer = ctypes.create_unicode_buffer(name)
    unicode_name = api["UnicodeString"](
        encoded_length,
        encoded_length + ctypes.sizeof(ctypes.c_wchar),
        ctypes.cast(name_buffer, ctypes.POINTER(ctypes.c_wchar)),
    )
    object_attributes = api["ObjectAttributes"]()
    object_attributes.Length = ctypes.sizeof(object_attributes)
    object_attributes.RootDirectory = parent_handle
    object_attributes.ObjectName = ctypes.pointer(unicode_name)
    object_attributes.Attributes = _OBJ_CASE_INSENSITIVE
    io_status = api["IoStatusBlock"]()
    child_handle = ctypes.c_void_p()

    status = api["ntdll"].NtCreateFile(
        ctypes.byref(child_handle),
        _FILE_LIST_DIRECTORY | _FILE_TRAVERSE | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE,
        ctypes.byref(object_attributes),
        ctypes.byref(io_status),
        None,
        0x00000080,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
        _FILE_OPEN,
        _FILE_DIRECTORY_FILE | _FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT,
        None,
        0,
    )
    if status < 0:
        error_code = int(api["ntdll"].RtlNtStatusToDosError(status))
        raise _win_error(f"unable to open child directory {name!r}", error_code)
    if child_handle.value is None:
        raise OSError(f"NtCreateFile returned no handle for child directory {name!r}")
    try:
        _validate_directory_handle(child_handle.value, name)
    except Exception:
        api["kernel32"].CloseHandle(child_handle.value)
        raise
    return DirectoryHandle(child_handle)
